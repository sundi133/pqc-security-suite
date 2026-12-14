"""Whole-repository discovery with an honest coverage ledger.

The ledger records what was scanned, by which detector, and, as importantly,
what was *not* scanned (excluded dirs, oversized/binary files, unsupported file
types, parse errors, skipped cloud scanners). Auditors need the gaps, not just hits.
"""
from __future__ import annotations

import os
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from src.cbom import binary_scanner, dependencies, outbound, semantic
from src.cbom.ast_scanner import CryptoFinding, scan_python_source
from src.cbom.polyglot_scanner import classify, scan_file, scan_python_pq
from src.cbom.suppressions import apply_repo_policy, load_repo_policy

SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "vendor", "third_party", ".venv", "venv", "env",
    "__pycache__", ".tox", ".mypy_cache", ".pytest_cache", "dist", "build", "target", ".gradle",
    ".idea", ".terraform", "site-packages", "bower_components", ".next", ".nuxt", ".output",
    ".nitro", ".vinxi", ".svelte-kit", ".vercel", ".turbo", ".tanstack", ".claude", "coverage", "audit-pack",
}
MAX_FILE_BYTES = 2 * 1024 * 1024


def iter_repo_files(root: Path, extra_skip: set[Path] | None = None):
    """Yield (path, rel_path) for every file, plus ('dir-skip', rel) markers for excluded directories."""
    extra = {p.resolve() for p in (extra_skip or set())}
    for dirpath, dirnames, filenames in os.walk(root):
        keep = []
        for d in dirnames:
            full = Path(dirpath, d)
            if d in SKIP_DIRS or full.resolve() in extra or full.is_symlink():
                yield "dir-skip", full.relative_to(root).as_posix()
            else:
                keep.append(d)
        dirnames[:] = sorted(keep)
        for f in sorted(filenames):
            full = Path(dirpath, f)
            yield full, full.relative_to(root).as_posix()


def merge_semantic(sem: list[CryptoFinding], regex: list[CryptoFinding]) -> list[CryptoFinding]:
    """Semantic findings win on any line they cover; regex rules still cover lines the parser-based catalog missed."""
    covered = {f.location for f in sem}
    return sem + [f for f in regex if f.location not in covered]


def scan_file_full(path: Path, rel: str) -> tuple[str | None, list[CryptoFinding], semantic.FileModel | None]:
    """Scan one file with every detector that covers it. Returns (language, findings, semantic file model)."""
    suffix = path.suffix.lower()
    if suffix == ".py":
        text = path.read_text(encoding="utf-8")
        ast_hits = scan_python_source(text, rel) + scan_python_pq(text, rel)
        sem_hits, model = semantic.scan_semantic(text, rel, "python")
        return "python", merge_semantic(ast_hits, sem_hits), model
    lang, findings = scan_file(path, rel)
    sem_lang = semantic.EXT_LANG.get(suffix)
    if sem_lang is None or lang in (None, "config", "certificate", "toolchain") or not semantic.available(sem_lang):
        return lang, findings, None
    text = path.read_text(encoding="utf-8", errors="replace")
    sem, model = semantic.scan_semantic(text, rel, sem_lang)
    return lang, merge_semantic(sem, findings), model


def scan_file_any(path: Path, rel: str) -> tuple[str | None, list[CryptoFinding]]:
    """Scan a single file with whichever detectors cover it (Python AST, tree-sitter semantic, regex rules)."""
    lang, findings, _ = scan_file_full(path, rel)
    return lang, findings


def scan_repository(root: str | Path, extra_skip: set[Path] | None = None,
                    policy_file: str | Path | None = None) -> tuple[list[CryptoFinding], dict]:
    root = Path(root).resolve()
    findings: list[CryptoFinding] = []
    by_lang: Counter = Counter()
    unsupported: Counter = Counter()
    skipped_dirs: list[str] = []
    too_large: list[str] = []
    errors: list[dict] = []
    files_seen = 0
    outbound_hits: list[dict] = []
    models: dict[str, semantic.FileModel] = {}
    semantic_files: Counter = Counter()
    no_grammar: Counter = Counter()
    manifests: list[tuple[str, str]] = []

    for item, rel in iter_repo_files(root, extra_skip):
        if item == "dir-skip":
            skipped_dirs.append(rel)
            continue
        path: Path = item
        if path.is_symlink() or not path.is_file():
            continue
        files_seen += 1
        if outbound.is_outbound_candidate(path, rel) and path.stat().st_size <= MAX_FILE_BYTES:
            try:
                outbound_hits += outbound.scan_outbound(path.read_text(encoding="utf-8", errors="ignore"), rel)
            except OSError:
                pass
        if dependencies.is_manifest(path) and path.stat().st_size <= MAX_FILE_BYTES:
            try:
                manifests.append((rel, path.read_text(encoding="utf-8", errors="ignore")))
            except OSError:
                pass
        lang = classify(path)
        if lang is None:
            suf = path.suffix.lower()
            if suf in (".jar", ".war", ".ear", ".whl") and path.stat().st_size <= 10 * 1024 * 1024:
                try:
                    findings.extend(binary_scanner.scan_jar_or_zip_bytes(path.read_bytes(), rel))
                    by_lang["binary-archive"] += 1
                    continue
                except OSError:
                    pass
            elif suf == ".sql" and path.stat().st_size <= MAX_FILE_BYTES:
                try:
                    findings.extend(binary_scanner.scan_data_at_rest_text(path.read_text(encoding="utf-8", errors="ignore"), rel))
                    by_lang["data-at-rest"] += 1
                    continue
                except OSError:
                    pass
            unsupported[suf or "<none>"] += 1
            continue
        if path.stat().st_size > MAX_FILE_BYTES:
            too_large.append(rel)
            continue
        try:
            _, hits, model = scan_file_full(path, rel)
            findings.extend(hits)
            by_lang[lang] += 1
            sem_lang = semantic.EXT_LANG.get(path.suffix.lower())
            if model is not None:
                models[rel] = model
                semantic_files[model.lang] += 1
            elif sem_lang and lang not in ("config", "certificate", "toolchain"):
                no_grammar[sem_lang] += 1
        except (SyntaxError, UnicodeDecodeError, ValueError, OSError) as exc:
            errors.append({"file": rel, "error": f"{type(exc).__name__}: {str(exc)[:120]}"})

    semantic.trace_reachability(models, findings)
    repo_policy = load_repo_policy(root, policy_file)
    policy_summary = apply_repo_policy(findings, repo_policy)
    libraries = dependencies.inventory(manifests)
    dependencies.cross_reference(libraries, models, findings)
    reach = Counter(("entry" if f.context.get("entry_points") else "wrapped" if f.context.get("callers") else "local")
                    for f in findings if f.context and not f.nist_quantum_level)
    scanned = sum(by_lang.values())
    ledger = {
        "generated": datetime.now(timezone.utc).isoformat(),
        "root": str(root),
        "files_seen": files_seen,
        "files_scanned": scanned,
        "coverage_pct": round(100.0 * scanned / files_seen, 1) if files_seen else 100.0,
        "files_scanned_by_language": dict(sorted(by_lang.items())),
        "not_scanned": {
            "excluded_directories": skipped_dirs,
            "oversized_files": too_large,
            "unsupported_extensions": dict(unsupported.most_common()),
            "parse_errors": errors,
        },
        "detectors": {
            "python": "AST (cryptography/hazmat calls, JWT algorithms)",
            "semantic": "tree-sitter parse trees (Java, Kotlin, Go, JS/TS, C#, Rust, C/C++) + Python AST: import/alias "
                        "and constant resolution, standard-library and third-party crypto API catalog, PQC recognition",
            "reachability": "in-repo call graph: wrapper functions, callers and HTTP/RPC entry points per finding",
            "regex": "targeted line rules (fallback for lines the semantic catalog does not cover, and no-grammar files)",
            "dependencies": "crypto libraries declared in package manifests (classical / PQC-capable / PQC)",
            "config": "nginx/OpenSSL/HAProxy TLS groups & protocols, Terraform/CloudFormation KMS & ELB, cert-manager",
            "certificate": "X.509 / PEM / DER public-key algorithm parsing",
            "toolchain": "Go / Java versions and container base images that cannot do ML-KEM (OpenSSL < 3.5)",
            "outbound": "URLs in code/config: endpoints this code connects to (probe with operator opt-in)",
        },
        "outbound_endpoints": outbound.summarize(outbound_hits),
        "semantic": {
            "files_parsed_by_language": dict(sorted(semantic_files.items())),
            "files_without_grammar": dict(sorted(no_grammar.items())),
            "functions_indexed": sum(len(m.functions) for m in models.values()),
            "entry_points_found": sum(1 for m in models.values() for f in m.functions if f.entry),
            "vulnerable_findings_by_reachability": dict(reach),
        },
        "crypto_libraries": libraries,
        "crypto_libraries_summary": dependencies.summarize(libraries),
        "repo_policy": policy_summary,
        "scanners": {"code": {"status": "ok", "findings": len(findings)}},
        "known_limitations": [
            "Algorithms chosen at runtime (config files, environment, reflection) are only resolved when they are "
            "string constants in the repo; the agentic Hunter reviews the rest and its findings are labelled.",
            "Call-graph tracing resolves callees by name within a language family (no type inference); dynamic "
            "dispatch and dependency-injected implementations can hide callers.",
            "Transitive dependencies and compiled binaries are not inspected (declared crypto libraries are listed).",
            "TLS settings inherited from library defaults are only visible to the live red-team probe.",
        ],
    }
    return findings, ledger
