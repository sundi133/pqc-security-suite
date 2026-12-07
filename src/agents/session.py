"""AuditSession: the stateful tool surface shared by the autonomous swarm and the MCP server.

All state lives in the audit-pack directory, so a run can be driven by the built-in Gemini
loop, by Claude Desktop / Cursor over MCP, or resumed later. Every tool call is appended to
agent-trace.jsonl, which is hashed into the ML-DSA-signed proof bundle.

Guardrails enforced here (not left to the model):
  * the target repository is never written; fixes land in <out>/workspace and as patches
  * red-team probes only reach hosts the operator put in scope
  * the test command is fixed by the operator / auto-detection; the agent cannot change it
  * the agent cannot edit test files to make a fix "pass"
  * every fix must pass sandboxed tests AND a re-scan proving the finding is gone and no new
    quantum-vulnerable crypto was introduced, otherwise it is rolled back (never applied)
  * the tests themselves are checked first (the oracle): they must pass on the untouched code and actually
    run (test count > 0), and a mutation of the affected function shows whether they exercise it at all
  * findings the agent reports itself (Hunter) must point at real crypto evidence in the file, are labelled
    as agent-reported, and never count towards the deterministic readiness score
"""
from __future__ import annotations

import fnmatch
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import uuid
import zipfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from src.agents import artifacts as A
from src.agility.engine import CryptoAgileEngine
from src.cbom import semantic
from src.cbom.ast_scanner import CryptoFinding
from src.cbom.repo_scanner import SKIP_DIRS, scan_file_any, scan_repository
from src.cbom.risk_and_bom import build_cyclonedx_1_7_cbom, component_for, fingerprint
from src.redteam.findings import endpoint_findings
from src.redteam.identity_probe import probe_identity
from src.redteam.ssh_probe import probe_ssh_kex
from src.redteam.targets import TargetError, host_matches, parse_target
from src.redteam.tls_probe import probe_endpoint_pqc
from src.remediation import toolchain as T
from src.remediation.sandbox import (DEFAULT_SANDBOX_IMAGE, SANDBOX_IGNORE, docker_available, make_patch,
                                     run_isolated_surgeon_verification)

TEST_FILE_PATTERNS = ("test_*.py", "*_test.py", "*_test.go", "*Test.java", "*Tests.java", "*.spec.ts",
                      "*.spec.js", "*.test.ts", "*.test.js", "conftest.py")
TEST_DIR_NAMES = {"test", "tests", "__tests__", "spec"}
MAX_FIX_ATTEMPTS = 3
MAX_READ_LINES = 400
NON_CODE_SOURCES = ("aws_kms", "k8s", "endpoint")
AGENT_SOURCE = "agent:hunter"
PQ_NAME = semantic.PQ_RE
MAX_SANDBOX_CONFIGS = 6
CRYPTO_VOCAB = re.compile(
    r"(?i)rsa|ecdsa|ecdh|\bec\b|\bdsa\b|\bdh\b|diffie|x25519|ed25519|x448|ed448|eddsa|curve|secp\d|prime\d{3}|p-?256|"
    r"p-?384|p-?521|brainpool|keypair|key_?pair|private_?key|public_?key|sign|verif|encrypt|decrypt|cipher|jw[tsk]|jose|"
    r"tls|ssl|x509|certificate|kem|kyber|dilithium|ml[-_]?kem|ml[-_]?dsa|modulus|exponent|pkcs|oaep|pss|hsm|kms|"
    r"keystore|truststore|crypto|ssh")
FAMILY_VOCAB = {
    "RSA": r"(?i)rsa|rs\d{3}|ps\d{3}|pkcs1|oaep|modulus|exponent",
    "EC": r"(?i)\bec|ecdsa|ecdh|secp|prime\d{3}|p-?\d{3}|curve|es\d{3}|brainpool",
    "DH": r"(?i)\bdh|diffie|ffdhe|modp",
    "DSA": r"(?i)\bdsa",
    "ED": r"(?i)25519|448|eddsa|okp",
}


class ToolError(Exception):
    """An error the agent should see and can recover from."""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def detect_test_command(repo: Path) -> str:
    if (repo / "go.mod").exists():
        return "go test ./..."
    if (repo / "pom.xml").exists():
        return "mvn -q -o test"
    if (repo / "gradlew").exists():
        return "./gradlew test --offline -q"
    pkg = repo / "package.json"
    if pkg.exists():
        try:
            if json.loads(pkg.read_text()).get("scripts", {}).get("test"):
                return "npm test --silent"
        except ValueError:
            pass
    has_py_tests = any(repo.glob("test_*.py")) or any(repo.glob("tests/**/test_*.py")) or (repo / "pytest.ini").exists()
    if has_py_tests:
        return "python -m pytest -q -p no:cacheprovider"
    return ""


class AuditSession:
    def __init__(self, out_dir: str | Path):
        self.out = Path(out_dir).resolve()
        state_path = self.out / "session.json"
        if not state_path.exists():
            raise ToolError(f"No audit session in {self.out}; call start_audit first.")
        self.state = json.loads(state_path.read_text())
        self.repo = Path(self.state["repo"])
        self.workspace = self.out / "workspace"

    # ------------------------------------------------------------------ lifecycle
    @classmethod
    def create(cls, repo: str | Path, out_dir: str | Path, *, allowed_hosts: list[str] | None = None,
               origins: dict[str, str] | None = None, test_cmd: str | None = None, sandbox_image: str | None = None,
               use_docker: bool = True, allow_untested_fixes: bool = False, aws_regions: list[str] | None = None,
               k8s_namespaces: list[str] | None = None, policy_path: str = "config/policy.yaml",
               signing_key: str | None = None, agent: dict | None = None,
               probe_discovered_hosts: bool = False, allow_dependency_fetch: bool = False,
               require_exercised_tests: bool = False, sandbox_timeout: int | None = None) -> "AuditSession":
        repo = Path(repo).resolve()
        if not repo.is_dir():
            raise ToolError(f"Repository not found: {repo}")
        out = Path(out_dir).resolve()
        if out.is_relative_to(repo):
            raise ToolError("The audit output directory must be outside the target repository.")
        out.mkdir(parents=True, exist_ok=True)
        if (out / "session.json").exists():
            raise ToolError(f"{out} already contains an audit; choose an empty output directory.")
        workspace = out / "workspace"
        shutil.copytree(repo, workspace, ignore=SANDBOX_IGNORE, symlinks=True)
        try:
            targets = [parse_target(h) for h in (allowed_hosts or [])]
            origin_targets = {parse_target(k).host: parse_target(v) for k, v in (origins or {}).items()}
        except TargetError as exc:
            raise ToolError(str(exc)) from exc
        hosts = {t.host for t in targets} | {t.host for t in origin_targets.values()}
        origins = {h: (t.hostport if t.explicit_port else t.host) for h, t in origin_targets.items()}
        state = {
            "run_id": f"pqc-{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}-{uuid.uuid4().hex[:6]}",
            "created": _now(),
            "repo": str(repo),
            "allowed_hosts": sorted(hosts),
            "targets": [t.to_dict() for t in targets if not t.wildcard],
            "probe_discovered_hosts": probe_discovered_hosts,
            "discovered_hosts": [],
            "origins": origins,
            "test_cmd": test_cmd if test_cmd is not None else detect_test_command(repo),
            "test_cmd_source": "operator" if test_cmd is not None else "auto-detected",
            "sandbox_image": sandbox_image,
            "toolchains": [t.to_dict() for t in T.detect(repo)],
            "allow_dependency_fetch": allow_dependency_fetch,
            "require_exercised_tests": require_exercised_tests,
            "sandbox_timeout": sandbox_timeout,
            "oracles": {},
            "mutations": {},
            "agent_sandbox": None,
            "sandbox_configs_tried": 0,
            "agent_findings": [],
            "hunter_rejected": [],
            "use_docker": use_docker,
            "allow_untested_fixes": allow_untested_fixes,
            "aws_regions": aws_regions or [],
            "k8s_namespaces": k8s_namespaces or [],
            "policy_path": str(Path(policy_path).resolve()),
            "signing_key": signing_key,
            "agent": agent or {"provider": "external (MCP client)", "model": "unknown"},
            "fixes": [],
            "rejected": [],
            "finalized": False,
        }
        (out / "session.json").write_text(json.dumps(state, indent=2))
        return cls(out)

    def _save(self) -> None:
        (self.out / "session.json").write_text(json.dumps(self.state, indent=2))

    def _trace(self, entry: dict) -> None:
        with open(self.out / "agent-trace.jsonl", "a", encoding="utf-8") as fh:
            fh.write(json.dumps({"ts": _now(), **entry}, default=str) + "\n")

    # ------------------------------------------------------------------ dispatch
    TOOLS = ("discover", "list_findings", "read_file", "search_repo", "probe_endpoint", "report_finding",
             "write_plan", "configure_sandbox", "propose_fix", "finalize")

    def call(self, tool: str, args: dict) -> dict:
        """Single entry point for every agent tool call: validates, executes, traces."""
        if tool not in self.TOOLS:
            raise ToolError(f"Unknown tool {tool!r}")
        logged = {k: (f"<{len(v)} chars sha256:{hashlib.sha256(v.encode()).hexdigest()[:12]}>"
                      if isinstance(v, str) and len(v) > 300 else v) for k, v in args.items()}
        try:
            if self.state["finalized"] and tool not in ("list_findings", "read_file", "search_repo"):
                raise ToolError("Audit already finalized; no further changes allowed.")
            result = getattr(self, tool)(**args)
            if tool == "finalize":
                return result  # finalize traces itself *before* the trace is hashed and signed
            self._trace({"tool": tool, "args": logged, "ok": True,
                         "result": {k: v for k, v in result.items() if k in ("summary", "status", "verdict", "reasons", "patch_file")}})
            return result
        except ToolError as exc:
            self._trace({"tool": tool, "args": logged, "ok": False, "error": str(exc)})
            return {"error": str(exc)}
        except TypeError as exc:
            self._trace({"tool": tool, "args": logged, "ok": False, "error": f"bad arguments: {exc}"})
            return {"error": f"bad arguments: {exc}"}

    # ------------------------------------------------------------------ Cartographer
    def _cloud_findings(self, ledger: dict) -> list:
        from src.cbom import cloud_k8s_scanner as cloud

        findings = []
        for region in self.state["aws_regions"]:
            try:
                hits = cloud.scan_aws_kms(region)
                findings += hits
                ledger["scanners"][f"aws_kms:{region}"] = {"status": "ok", "findings": len(hits)}
            except Exception as exc:  # noqa: BLE001 - missing creds/permissions are coverage gaps, not crashes
                ledger["scanners"][f"aws_kms:{region}"] = {"status": "failed", "note": f"{type(exc).__name__}: {str(exc)[:160]}"}
        for ns in self.state["k8s_namespaces"]:
            try:
                hits = cloud.scan_k8s_mtls_secrets(ns)
                findings += hits
                ledger["scanners"][f"k8s:{ns}"] = {"status": "ok", "findings": len(hits)}
            except Exception as exc:  # noqa: BLE001
                ledger["scanners"][f"k8s:{ns}"] = {"status": "failed", "note": f"{type(exc).__name__}: {str(exc)[:160]}"}
        if not self.state["aws_regions"]:
            ledger["scanners"]["aws_kms"] = {"status": "not requested", "note": "pass --aws-region to include KMS keys"}
        if not self.state["k8s_namespaces"]:
            ledger["scanners"]["k8s"] = {"status": "not requested", "note": "pass --k8s-namespace to include TLS secrets"}
        return findings

    def discover(self) -> dict:
        """Scan the repo (+ requested AWS KMS regions / K8s namespaces); write cbom-before.json + coverage-ledger.json."""
        findings, ledger = scan_repository(self.repo)
        findings += self._cloud_findings(ledger)
        cbom = build_cyclonedx_1_7_cbom(findings)
        for ep in self._endpoints():
            cbom["components"] += self._endpoint_components(ep)
        cbom["components"] += [self._agent_component(a) for a in self.state.get("agent_findings", [])]
        (self.out / "cbom-before.json").write_text(json.dumps(cbom, indent=2))
        (self.out / "coverage-ledger.json").write_text(json.dumps(ledger, indent=2))
        self.state["discovered"] = _now()
        self.state["discovered_hosts"] = sorted(ledger.get("outbound_endpoints", {}))
        self._save()
        prio = Counter(A.props(c)["pqc:hndl-priority"] for c in cbom["components"])
        langs = Counter(A.props(c)["pqc:source"] for c in cbom["components"])
        return {
            "summary": f"{len(cbom['components'])} crypto assets; " + ", ".join(f"{k}={v}" for k, v in sorted(prio.items())),
            "by_priority": dict(prio),
            "by_source": dict(langs),
            "coverage": {k: ledger[k] for k in ("files_seen", "files_scanned", "coverage_pct", "files_scanned_by_language")},
            "unsupported_extensions": dict(list(ledger["not_scanned"]["unsupported_extensions"].items())[:10]),
            "scanners": ledger["scanners"],
            "test_cmd": self.state["test_cmd"] or "(none detected)",
            "outbound_hosts": {h: v for h, v in list(ledger.get("outbound_endpoints", {}).items())[:25]},
            "outbound_hosts_probeable": bool(self.state.get("probe_discovered_hosts")),
            "semantic": ledger.get("semantic", {}),
            "crypto_libraries": ledger.get("crypto_libraries_summary", {}),
            "hunter_leads": {
                "files_importing_crypto_libraries_without_detected_crypto": sorted(
                    {f for lib in ledger.get("crypto_libraries", []) for f in lib.get("imported_without_detected_crypto", [])
                     if lib.get("category") != "pqc"})[:25],
                "files_without_parser": ledger.get("semantic", {}).get("files_without_grammar", {}),
                "how": "read these, plus config/env-driven algorithm choices; report real crypto with report_finding",
            },
            "sandbox_plan": self._sandbox_plan(),
            "next": "Use list_findings to page through findings (highest risk first)."
                    + (" Outbound hosts may be probed with probe_endpoint (operator opted in)."
                       if self.state.get("probe_discovered_hosts") else ""),
        }

    def _cbom(self, name: str = "cbom-before.json") -> dict:
        p = self.out / name
        if not p.exists():
            raise ToolError("Run discover first.")
        return json.loads(p.read_text())

    def _finding(self, finding_id: str) -> dict:
        for c in self._cbom()["components"]:
            if c["bom-ref"] == finding_id:
                return c
        raise ToolError(f"Unknown finding_id {finding_id!r}")

    def _status(self, ref: str) -> str:
        if any(f["finding_id"] == ref for f in self.state["fixes"]):
            return "fixed"
        if sum(r.get("finding_id") == ref for r in self.state["rejected"]) >= MAX_FIX_ATTEMPTS:
            return "gave_up"
        return "open"

    def list_findings(self, priority: str = "", status: str = "", offset: int = 0, limit: int = 25) -> dict:
        """Page through findings sorted by HNDL score. priority e.g. 'P0-CRITICAL'; status 'open'|'fixed'|'gave_up'."""
        comps = sorted(self._cbom()["components"], key=lambda c: -int(A.props(c).get("pqc:hndl-score", 0)))
        rows = []
        for c in comps:
            p = A.props(c)
            st = self._status(c["bom-ref"])
            if priority and p.get("pqc:hndl-priority") != priority:
                continue
            if status and st != status:
                continue
            rows.append({
                "id": c["bom-ref"], "algorithm": c["name"], "location": p.get("pqc:location"),
                "priority": p.get("pqc:hndl-priority"), "score": int(p.get("pqc:hndl-score", 0)),
                "source": p.get("pqc:source"), "evidence": p.get("pqc:evidence", ""),
                "remediation": p.get("pqc:remediation"), "status": st,
                "fixable_in_repo": not p.get("pqc:source", "").startswith(NON_CODE_SOURCES),
                "mosca": p.get("pqc:mosca"), "deadline": p.get("pqc:nist-ir-8547"),
            })
        limit = max(1, min(int(limit), 100))
        page = rows[int(offset): int(offset) + limit]
        return {"summary": f"{len(page)} of {len(rows)} findings", "total": len(rows), "findings": page}

    # ------------------------------------------------------------------ repo inspection
    def _ws_path(self, rel: str) -> Path:
        p = (self.workspace / rel).resolve()
        if not p.is_relative_to(self.workspace):
            raise ToolError(f"Path escapes the repository: {rel!r}")
        return p

    def read_file(self, path: str, start_line: int = 1, end_line: int = 200) -> dict:
        """Read lines [start_line, end_line] of a repository file (current state, including accepted fixes)."""
        p = self._ws_path(path)
        if not p.is_file():
            raise ToolError(f"No such file: {path}")
        lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
        start = max(1, int(start_line))
        end = min(len(lines), int(end_line), start + MAX_READ_LINES - 1)
        body = "\n".join(f"{i:>5}  {lines[i - 1]}" for i in range(start, end + 1))
        return {"summary": f"{path} lines {start}-{end} of {len(lines)}", "path": path, "total_lines": len(lines),
                "content": body}

    def search_repo(self, pattern: str, path_glob: str = "") -> dict:
        """Regex search across repository text files. Returns up to 50 matches with file:line."""
        try:
            rx = re.compile(pattern)
        except re.error as exc:
            raise ToolError(f"Invalid regex: {exc}") from exc
        hits = []
        for f in sorted(self.workspace.rglob("*")):
            if len(hits) >= 50:
                break
            rel = f.relative_to(self.workspace).as_posix()
            if not f.is_file() or any(part in SKIP_DIRS for part in f.relative_to(self.workspace).parts):
                continue
            if path_glob and not fnmatch.fnmatch(rel, path_glob):
                continue
            if f.stat().st_size > 1_000_000:
                continue
            try:
                for n, line in enumerate(f.read_text(encoding="utf-8").splitlines(), 1):
                    if rx.search(line):
                        hits.append(f"{rel}:{n}: {line.strip()[:200]}")
                        if len(hits) >= 50:
                            break
            except (UnicodeDecodeError, OSError):
                continue
        return {"summary": f"{len(hits)} matches", "matches": hits}

    # ------------------------------------------------------------------ Red-Teamer
    def _in_scope(self, host: str) -> bool:
        if any(host_matches(host, h) for h in self.state["allowed_hosts"]):
            return True
        return bool(self.state.get("probe_discovered_hosts")) and \
            host.lower().strip("[]") in self.state.get("discovered_hosts", [])

    def probe_endpoint(self, host: str, port: int = 0, origin: str = "") -> dict:
        """Probe an in-scope endpoint for post-quantum readiness. `host` may be a host, host:port or URL:
        https:// (TLS), smtp:// imap:// ldap:// postgres:// mysql:// ... (STARTTLS), ssh:// (SSH key exchange),
        oidc:// (identity provider token-signing keys). port=0 uses the target's port. With an origin, also checks
        the CDN/LB-to-origin hop (ORIGIN_GAP). Results join the CBOM as live findings."""
        try:
            t = parse_target(host)
        except TargetError as exc:
            raise ToolError(str(exc)) from exc
        if not self._in_scope(t.host):
            raise ToolError(f"{t.host} is not in the authorized scope {self.state['allowed_hosts']}. "
                            "Only operator-approved hosts may be probed.")
        if not t.explicit_scheme and not t.explicit_port:
            # Bare host: use what the operator configured for it (scheme and port), if anything.
            configured = [c for c in self.state.get("targets", []) if c["host"] == t.host]
            if configured:
                t = parse_target(configured[0]["canonical"])
        port = int(port) or t.port
        if t.protocol == "ssh":
            res = probe_ssh_kex(t.host, port, include_transcripts=True)
        elif t.protocol == "oidc":
            res = probe_identity(t.host, port)
        else:
            origin = origin or self.state["origins"].get(t.host, "")
            if origin and not self._in_scope(parse_target(origin).host):
                raise ToolError(f"Origin {origin} is not in the authorized scope.")
            res = probe_endpoint_pqc(t.host, port, origin or None, include_transcripts=True,
                                     starttls=t.starttls, deep=True)
        path = self.out / "endpoint-transcripts.json"
        log = json.loads(path.read_text()) if path.exists() else []
        log.append({"probed": _now(), **res})
        path.write_text(json.dumps(log, indent=2))
        comps = self._endpoint_components(res)
        if (self.out / "cbom-before.json").exists():
            cbom = self._cbom()
            mine = {c["bom-ref"] for c in comps}
            prefix = f"ep-{hashlib.sha256((res.get('protocol', 'tls') + res['target']).encode()).hexdigest()[:8]}-"
            cbom["components"] = [c for c in cbom["components"]
                                  if not c["bom-ref"].startswith(prefix) and c["bom-ref"] not in mine] + comps
            (self.out / "cbom-before.json").write_text(json.dumps(cbom, indent=2))
        slim = {k: v for k, v in res.items() if not k.endswith("_probe") and k not in ("certificate_chain", "kexinit")}
        slim["finding_ids"] = [c["bom-ref"] for c in comps]
        slim["summary"] = f"{res['target']} [{res.get('protocol', 'tls')}]: {res['verdict']}"
        return slim

    @staticmethod
    def _endpoint_components(res: dict) -> list[dict]:
        prefix = f"ep-{hashlib.sha256((res.get('protocol', 'tls') + res['target']).encode()).hexdigest()[:8]}-"
        return [component_for(f, prefix + fingerprint(f)[:6]) for f in endpoint_findings(res)]

    def _endpoints(self) -> list[dict]:
        path = self.out / "endpoint-transcripts.json"
        latest: dict[tuple, dict] = {}
        for e in (json.loads(path.read_text()) if path.exists() else []):
            latest[(e.get("protocol", "tls"), e["target"])] = e
        return list(latest.values())

    # ------------------------------------------------------------------ Hunter (agent-reported findings)
    def _agent_component(self, a: dict) -> dict:
        f = CryptoFinding(**{k: a[k] for k in ("source", "location", "algorithm", "primitive", "nist_quantum_level",
                                                "exposure", "data_ttl_years", "remediation_hint", "detector",
                                                "evidence", "context")})
        return component_for(f, a["id"])

    def report_finding(self, file_path: str, line: int, algorithm: str, primitive: str, reasoning: str,
                       exposure: str = "internal", data_ttl_years: int = 5) -> dict:
        """HUNTER: report quantum-vulnerable crypto the deterministic scanner missed (algorithm chosen via config,
        reflection, a wrapper library, an unsupported language). file_path:line must hold the evidence (the
        algorithm, key spec, curve or crypto call) and `reasoning` must explain the data flow. Checked against
        the file, de-duplicated, labelled agent-reported, and excluded from the deterministic readiness score.
        primitive: pke | kem | key-agree | signature. exposure: external | internal | data_at_rest."""
        if not (self.out / "cbom-before.json").exists():
            raise ToolError("Run discover first.")
        rel = Path(file_path).as_posix()
        p = self._ws_path(rel)
        if not p.is_file():
            raise ToolError(f"No such file: {file_path}")
        if any(part in SKIP_DIRS for part in Path(rel).parts):
            raise ToolError("Findings in vendored / generated directories are out of scope.")
        try:
            lines = p.read_text(encoding="utf-8").splitlines()
        except UnicodeDecodeError as exc:
            raise ToolError("Binary files cannot be reported.") from exc
        line = int(line)
        if not 1 <= line <= len(lines):
            raise ToolError(f"{rel} has {len(lines)} lines; line {line} does not exist.")
        if primitive not in ("pke", "kem", "key-agree", "signature"):
            raise ToolError("primitive must be one of pke, kem, key-agree, signature.")
        if exposure not in ("external", "internal", "data_at_rest"):
            raise ToolError("exposure must be one of external, internal, data_at_rest.")
        algorithm = re.sub(r"[^\w.:+/-]", "", algorithm)[:64]
        if not algorithm or len(reasoning.strip()) < 20:
            raise ToolError("Give the algorithm and at least a sentence of reasoning (where it is chosen, what it protects).")
        window = "\n".join(lines[max(0, line - 4): line + 3])
        evidence = lines[line - 1].strip()[:200]
        reasons = []
        if not CRYPTO_VOCAB.search(window):
            reasons.append(f"no cryptographic evidence within 3 lines of {rel}:{line}")
        fam = next((k for k, rx in (("ED", r"(?i)25519|448|eddsa"), ("RSA", r"(?i)rsa|^(rs|ps)\d"),
                                     ("EC", r"(?i)^ec|ecdsa|ecdh|ecc|secp|^p-?\d{3}|^es\d"), ("DH", r"(?i)^dh|diffie"),
                                     ("DSA", r"(?i)^dsa")) if re.search(rx, algorithm)), None)
        if fam and not re.search(FAMILY_VOCAB[fam], window) and not self._config_value_nearby(rel, window, fam):
            reasons.append(f"nothing near {rel}:{line} indicates {algorithm}; point at the line where it is chosen")
        if PQ_NAME.search(algorithm):
            reasons.append("report quantum-vulnerable crypto only; post-quantum usage is inventoried automatically")
        if self._is_test_file(rel):
            reasons.append("test files are not production crypto")
        existing = [c for c in self._cbom()["components"]
                    if re.sub(r":\d+$", "", A.props(c).get("pqc:location", "")) == rel
                    and abs(int((A.props(c).get("pqc:location", "") + ":0").split(":")[1] or 0) - line) <= 2]
        if existing:
            reasons.append(f"already in the inventory as {existing[0]['bom-ref']} ({existing[0]['name']})")
        entry = {"file": rel, "line": line, "algorithm": algorithm, "reasoning": reasoning[:1000], "at": _now()}
        if reasons:
            self.state["hunter_rejected"].append({**entry, "reasons": reasons})
            self._save()
            return {"status": "rejected", "reasons": reasons, "summary": f"report on {rel}:{line} rejected"}
        aid = f"agent-{len(self.state['agent_findings']) + 1:03d}"
        lang = semantic.EXT_LANG.get(Path(rel).suffix.lower(), "config")
        ttl = max(1, min(int(data_ttl_years), 50))
        hint = {"signature": semantic.SIG_HINT, "pke": semantic.PKE_HINT}.get(primitive, semantic.KEM_HINT)
        finding = {"id": aid, "source": f"{AGENT_SOURCE}:{lang}", "location": f"{rel}:{line}", "algorithm": algorithm,
                   "primitive": primitive, "nist_quantum_level": 0, "exposure": exposure, "data_ttl_years": ttl,
                   "remediation_hint": hint, "detector": "agent-hunter", "evidence": evidence,
                   "context": {"reported_by": self.state["agent"].get("model", "agent"), "reasoning": reasoning[:500],
                               "confidence": "agent-reported, evidence-checked; reviewer must confirm"}}
        self.state["agent_findings"].append(finding)
        self._save()
        cbom = self._cbom()
        cbom["components"].append(self._agent_component(finding))
        (self.out / "cbom-before.json").write_text(json.dumps(cbom, indent=2))
        risk = A.props(cbom["components"][-1])
        return {"status": "accepted", "finding_id": aid, "priority": risk.get("pqc:hndl-priority"),
                "summary": f"{aid}: {algorithm} at {rel}:{line} added (agent-reported, {risk.get('pqc:hndl-priority')})"}

    def _config_value_nearby(self, rel: str, window: str, fam: str) -> bool:
        """The evidence line may name a config key whose value (in a repo config/env file) holds the algorithm."""
        keys = set(re.findall(r"[\"']([\w.\-]{4,60})[\"']", window)) | set(re.findall(r"\b([A-Z][A-Z0-9_]{3,60})\b", window))
        if not keys:
            return False
        for f in list(self.workspace.rglob("*"))[:5000]:
            if not f.is_file() or f.suffix.lower() not in (".yaml", ".yml", ".properties", ".env", ".json", ".toml",
                                                          ".conf", ".ini", ".cfg") and not f.name.startswith(".env"):
                continue
            if any(part in SKIP_DIRS for part in f.relative_to(self.workspace).parts) or f.stat().st_size > 500_000:
                continue
            try:
                text = f.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            for k in keys:
                leaf = k.rsplit(".", 1)[-1]
                for m in re.finditer(rf"(?im)^\s*(?:[\w\-]+[.:_])*{re.escape(leaf)}[\"']?\s*[:=]\s*(.+)$", text):
                    if re.search(FAMILY_VOCAB[fam], m.group(1)):
                        return True
        return False

    # ------------------------------------------------------------------ Test oracle and sandbox toolchains
    def _operator_sandbox(self) -> bool:
        return self.state.get("test_cmd_source") == "operator" or bool(self.state.get("sandbox_image"))

    def _docker(self) -> bool:
        return bool(self.state["use_docker"]) and docker_available()

    def _sandbox_for(self, rel: str) -> dict:
        """Where and how the tests for `rel` run: operator config > agent config > auto toolchain > default."""
        timeout = self.state.get("sandbox_timeout")
        if self._operator_sandbox():
            return {"source": "operator", "image": self.state["sandbox_image"] or DEFAULT_SANDBOX_IMAGE,
                    "test_cmd": self.state["test_cmd"], "workdir": "", "env": {}, "read_only": True,
                    "memory": "2g", "cpus": "2.0", "timeout": timeout or 300}
        if self.state.get("agent_sandbox"):
            a = self.state["agent_sandbox"]
            return {"source": "agent", "image": a["image"], "test_cmd": a["test_cmd"], "workdir": a["workdir"],
                    "env": a.get("env", {}), "read_only": False, "memory": "4g", "cpus": "2.0",
                    "timeout": timeout or 900}
        tc = T.for_file([T.Toolchain(**t) for t in self.state.get("toolchains", [])], rel)
        if tc is not None and not (tc.kind == "python" and not tc.prepare):
            cfg = {"source": f"auto:{tc.kind}", "image": tc.base_image, "test_cmd": tc.test_cmd, "workdir": tc.workdir,
                   "env": {}, "read_only": False, "memory": "4g", "cpus": "2.0", "timeout": timeout or 900,
                   "toolchain": tc.to_dict()}
            if tc.kind == "python":
                cfg.update(read_only=True, memory="2g", timeout=timeout or 300)
            return cfg
        return {"source": "auto:default", "image": DEFAULT_SANDBOX_IMAGE,
                "test_cmd": self.state["test_cmd"], "workdir": "", "env": {}, "read_only": True,
                "memory": "1g", "cpus": "1.0", "timeout": timeout or 300}

    def _sandbox_plan(self) -> list[dict]:
        plan = []
        for t in self.state.get("toolchains", []) or [{"workdir": "", "kind": "default"}]:
            cfg = self._sandbox_for((t["workdir"] + "/x") if t["workdir"] else "x")
            plan.append({"project": t["workdir"] or ".", "kind": t["kind"], "source": cfg["source"],
                         "image": cfg["image"], "test_cmd": cfg["test_cmd"] or "(none)"})
        return plan[:20]

    @staticmethod
    def _cfg_key(cfg: dict) -> str:
        return hashlib.sha256(json.dumps({k: cfg.get(k) for k in ("source", "image", "test_cmd", "workdir", "toolchain")},
                                         sort_keys=True).encode()).hexdigest()[:16]

    def _prepare_image(self, cfg: dict) -> dict:
        """Build the derived toolchain image for an auto config (Docker only). Returns cfg with the final image."""
        if not cfg.get("toolchain") or not self._docker():
            return cfg
        tc = T.Toolchain(**cfg["toolchain"])
        built = T.build_image(self.workspace, tc, fetch=bool(self.state.get("allow_dependency_fetch")))
        if not built.get("image"):
            return {**cfg, "image": None, "image_error": built.get("error")}
        env = {} if built["image"] != tc.base_image else tc.env
        return {**cfg, "image": built["image"], "env": env, "image_built": built.get("built", False)}

    def _run(self, cfg: dict, rel: str | None = None, content: str = "") -> dict:
        return run_isolated_surgeon_verification(
            str(self.workspace), rel, content, test_cmd=cfg["test_cmd"], docker_image=cfg["image"],
            use_docker=self.state["use_docker"], timeout=int(cfg.get("timeout") or 300), workdir=cfg.get("workdir", ""),
            env=cfg.get("env") or {}, read_only=cfg.get("read_only", True), memory=cfg.get("memory", "1g"),
            cpus=cfg.get("cpus", "1.0"))

    def _oracle(self, cfg: dict) -> dict:
        """Baseline: the untouched code must pass and the run must actually execute tests (cached per config)."""
        key = self._cfg_key(cfg)
        if key in self.state["oracles"]:
            return self.state["oracles"][key]
        ready = self._prepare_image(cfg)
        res: dict = {"key": key, "source": cfg["source"], "test_cmd": cfg["test_cmd"], "workdir": cfg.get("workdir", ""),
                     "at": _now()}
        if ready.get("image") is None:
            res.update(valid=False, image=cfg["image"], reason=f"sandbox image unavailable: {ready.get('image_error')}")
        else:
            run = self._run(ready)
            res.update(image=ready["image"], isolation=run["isolation"], returncode=run.get("returncode"),
                       tests=run.get("tests"), output_tail=(run["stdout"] + run["stderr"])[-800:])
            if run.get("returncode") == 127:
                res.update(valid=False, reason="test toolchain not available in the sandbox (exit 127)")
            elif run.get("returncode") is None:
                res.update(valid=False, reason=run["stderr"])
            elif run.get("tests") == 0:
                res.update(valid=False, reason="the test command ran no tests")
            elif run["returncode"] != 0:
                res.update(valid=False, reason=f"tests already fail on the unmodified code (exit {run['returncode']})")
            elif run.get("tests") is None and cfg["source"] == "agent":
                res.update(valid=False, reason="could not count the tests that ran; agent-configured sandboxes must "
                                               "use a runner whose output reports test counts")
            else:
                res.update(valid=True, reason="baseline green" + (f", {run['tests']} tests" if run.get("tests")
                                                                    else ", test count not reported by the runner"))
        res["run_cfg"] = {k: v for k, v in ready.items() if k != "toolchain"} if ready.get("image") else None
        self.state["oracles"][key] = res
        self._save()
        return res

    def _mutation(self, finding_id: str, comp: dict, rel: str, run_cfg: dict) -> dict:
        """Do the tests exercise the code being changed? Make the enclosing function (or file) fail and re-run."""
        target = self._ws_path(rel)
        text = target.read_text(encoding="utf-8")
        key = f"{finding_id}:{hashlib.sha256(text.encode()).hexdigest()[:12]}"
        if key in self.state["mutations"]:
            return self.state["mutations"][key]
        p = A.props(comp)
        line = int(p["pqc:location"].rsplit(":", 1)[1]) if re.search(r":\d+$", p["pqc:location"]) else 0
        ev = p.get("pqc:evidence", "").strip()
        if ev:  # earlier accepted fixes may have shifted lines: relocate by evidence
            hits = [i for i, ln in enumerate(text.splitlines(), 1) if ln.strip() == ev]
            if hits:
                line = min(hits, key=lambda i: abs(i - line))
        mutated = semantic.mutate(text, rel, line) if line else None
        if mutated is None:
            res = {"status": "not-applicable", "detail": "no mutation operator for this file type"}
        else:
            run = self._run(run_cfg, rel, mutated[0])
            exercised = run.get("returncode") not in (0, None, 125, 127)
            res = {"status": "exercised" if exercised else "not-exercised", "scope": mutated[1], "line": line,
                   "detail": (f"breaking the {'enclosing function' if mutated[1] == 'function' else 'file'} at line "
                              f"{line} made the tests fail" if exercised else
                              f"the tests still pass with the {'enclosing function' if mutated[1] == 'function' else 'file'}"
                              f" at line {line} broken: they do not exercise this code")}
        self.state["mutations"][key] = res
        self._save()
        return res

    def configure_sandbox(self, base_image: str, test_cmd: str, workdir: str = "",
                          setup_commands: list[str] | None = None) -> dict:
        """Configure the verification sandbox when auto-provisioning did not produce a working test oracle (see
        discover's sandbox_plan and the oracle errors from propose_fix). base_image: an official image (e.g.
        golang:1.25, maven:3-eclipse-temurin-25, node:22, rust:1, mcr.microsoft.com/dotnet/sdk:10.0).
        test_cmd: ONE test-runner invocation (go test ./..., mvn -B -o test, npm test, cargo test --offline, ...).
        setup_commands run once at image build (network only if the operator allowed dependency fetch). The config
        is accepted only if the tests pass on the unmodified code and report a non-zero test count; it is frozen
        after the first accepted fix. Not available when the operator set the test command or image."""
        if self._operator_sandbox():
            raise ToolError("The operator configured the sandbox (--test-cmd / --sandbox-image); it cannot be changed.")
        if any(f.get("sandbox_source") == "agent" for f in self.state["fixes"]):
            raise ToolError("The sandbox is frozen: fixes were already verified with it.")
        if self.state["sandbox_configs_tried"] >= MAX_SANDBOX_CONFIGS:
            raise ToolError(f"Sandbox configuration attempts exhausted ({MAX_SANDBOX_CONFIGS}); document it for the operator.")
        if not self._docker():
            raise ToolError("Docker is not available, so sandbox images cannot be used; the operator must provide the "
                            "toolchain (--test-cmd on a host that has it, or --allow-untested-fixes).")
        if not T.image_allowed(base_image, os.environ.get("PQC_SANDBOX_IMAGE_ALLOWLIST", "")):
            raise ToolError("base_image must be an official image (e.g. golang:1.25, node:22, "
                            "mcr.microsoft.com/dotnet/sdk:10.0) or match PQC_SANDBOX_IMAGE_ALLOWLIST.")
        if not T.test_cmd_allowed(test_cmd):
            raise ToolError("test_cmd must be a single invocation of a known test runner (go test, mvn, gradle, npm test, "
                            "cargo test, dotnet test, pytest, ...) without pipes, chaining or redirection.")
        workdir = Path(workdir or ".").as_posix().strip("/").removeprefix("./") if workdir not in ("", ".") else ""
        if workdir and not self._ws_path(workdir).is_dir():
            raise ToolError(f"workdir {workdir!r} is not a directory in the repository.")
        setup = [c for c in (setup_commands or []) if c.strip()][:10]
        if any(len(c) > 500 for c in setup):
            raise ToolError("setup commands are limited to 500 characters each.")
        self.state["sandbox_configs_tried"] += 1
        tc = T.Toolchain("agent", workdir, base_image, test_cmd)
        built = T.build_image(self.workspace, tc, fetch=bool(self.state.get("allow_dependency_fetch")), setup=setup)
        if not built.get("image"):
            self._save()
            return {"status": "rejected", "reasons": [built.get("error", "image build failed")],
                    "summary": "sandbox image build failed"}
        cfg = {"source": "agent", "image": built["image"], "test_cmd": test_cmd, "workdir": workdir, "env": {},
               "read_only": False, "memory": "4g", "cpus": "2.0",
               "timeout": self.state.get("sandbox_timeout") or 900}
        self.state["oracles"].pop(self._cfg_key(cfg), None)
        oracle = self._oracle(cfg)
        if not oracle["valid"]:
            self._save()
            return {"status": "rejected", "reasons": [oracle["reason"]], "output_tail": oracle.get("output_tail", ""),
                    "summary": f"sandbox rejected: {oracle['reason']}"}
        self.state["agent_sandbox"] = {"image": built["image"], "base_image": base_image, "test_cmd": test_cmd,
                                       "workdir": workdir, "setup_commands": setup,
                                       "network_at_build": built.get("network_at_build", False),
                                       "baseline_tests": oracle.get("tests"), "at": _now()}
        self._save()
        return {"status": "accepted", "baseline_tests": oracle.get("tests"), "image": built["image"],
                "summary": f"sandbox accepted: {test_cmd} in {base_image} ({oracle.get('tests')} tests green). "
                           "Every fix verified with it must also pass the mutation check."}

    # ------------------------------------------------------------------ Planner
    def write_plan(self, analyst_notes: str = "") -> dict:
        """(Re)write REMEDIATION-PLAN.md from the CBOM, endpoint results and fix status, plus your analysis."""
        ledger_p = self.out / "coverage-ledger.json"
        plan = A.render_plan(self._cbom(), self._endpoints(), self.state["fixes"], self.state["rejected"],
                             json.loads(ledger_p.read_text()) if ledger_p.exists() else None)
        if analyst_notes.strip():
            plan += "\n## Analyst notes (agent)\n\n" + analyst_notes.strip() + "\n"
        (self.out / "REMEDIATION-PLAN.md").write_text(plan)
        self.state["analyst_notes"] = analyst_notes
        self._save()
        return {"summary": f"REMEDIATION-PLAN.md written ({len(plan.splitlines())} lines)", "path": "REMEDIATION-PLAN.md"}

    # ------------------------------------------------------------------ Surgeon
    @staticmethod
    def _is_test_file(rel: str) -> bool:
        parts = Path(rel).parts
        return any(p in TEST_DIR_NAMES for p in parts[:-1]) or any(fnmatch.fnmatch(parts[-1], pat) for pat in TEST_FILE_PATTERNS)

    def propose_fix(self, finding_id: str, file_path: str, new_content: str, rationale: str) -> dict:
        """
        Submit the complete new content of ONE file that remediates finding_id. It is applied in a
        throw-away sandbox copy, the operator's test command runs network-isolated, then the file is
        re-scanned. Accepted only if tests pass, the finding is gone and no new quantum-vulnerable
        crypto appears; otherwise it is rolled back and you get the reasons.
        """
        comp = self._finding(finding_id)
        p = A.props(comp)
        if p.get("pqc:source", "").startswith(NON_CODE_SOURCES):
            raise ToolError("Cloud/K8s/live-endpoint findings are remediated by rotation or infrastructure changes, "
                            "not by editing this file; fix the config in the repo if one exists, else document it.")
        if self._status(finding_id) == "fixed":
            raise ToolError(f"{finding_id} is already fixed.")
        if self._status(finding_id) == "gave_up":
            raise ToolError(f"{finding_id} reached {MAX_FIX_ATTEMPTS} failed attempts; leave it for an engineer.")
        agent_finding = p.get("pqc:source", "").startswith(AGENT_SOURCE)
        finding_file = p["pqc:location"].rsplit(":", 1)[0] if re.search(r":\d+$", p["pqc:location"]) else p["pqc:location"]
        rel = Path(file_path).as_posix()  # normalizes "./x" -> "x"
        target = self._ws_path(rel)
        if self._is_test_file(rel):
            raise ToolError("Editing test files is not allowed: tests are the verification oracle.")
        if rel != finding_file:
            raise ToolError(f"The fix must edit the file that contains the finding ({finding_file}).")
        if len(new_content) > 500_000:
            raise ToolError("new_content too large.")

        before_text = target.read_text(encoding="utf-8") if target.exists() else ""
        reasons: list[str] = []

        # 1. Re-scan: the finding must disappear and nothing new and vulnerable may appear.
        with tempfile.TemporaryDirectory() as td:
            probe = Path(td) / Path(rel).name
            probe.write_text(new_content, encoding="utf-8")
            try:
                _, after_hits = scan_file_any(probe, rel)
            except SyntaxError as exc:
                after_hits = None
                reasons.append(f"new content does not parse: {exc}")
        _, before_hits = scan_file_any(target, rel)
        before_algs = Counter(h.algorithm for h in before_hits if h.nist_quantum_level == 0)
        if after_hits is not None:
            after_algs = Counter(h.algorithm for h in after_hits if h.nist_quantum_level == 0)
            if agent_finding:
                # The deterministic scanner cannot see this finding; the evidence line itself must change.
                ev = p.get("pqc:evidence", "").strip()
                if ev and any(ln.strip() == ev for ln in new_content.splitlines()):
                    reasons.append(f"the reported evidence line is unchanged: `{ev}`")
            elif after_algs[comp["name"]] >= before_algs[comp["name"]]:
                reasons.append(f"re-scan still finds {comp['name']} in {rel} ({after_algs[comp['name']]} occurrence(s))")
            introduced = sorted(set(after_algs) - set(before_algs))
            if introduced:
                reasons.append(f"fix introduces new quantum-vulnerable crypto: {introduced}")
        rescan = {"before": dict(before_algs), "after": dict(after_algs) if after_hits is not None else None}

        # 2. Test oracle, then sandbox tests. The test command comes from the operator, the detected toolchain or a
        #    validated agent sandbox config; the agent cannot point it at something that always passes.
        cfg = self._sandbox_for(rel)
        test_cmd = cfg["test_cmd"]
        sandbox, oracle, mutation = None, None, None
        untested_note = ""
        if not reasons:
            if test_cmd:
                oracle = self._oracle(cfg)
                if not oracle["valid"]:
                    if not self.state["allow_untested_fixes"]:
                        raise ToolError(
                            f"No usable test oracle for {rel} ({cfg['source']}: {oracle['image']} `{test_cmd}`): "
                            f"{oracle['reason']}. "
                            + ("Fix the sandbox with configure_sandbox (pick a toolchain image and test command), "
                               if not self._operator_sandbox() and self._docker() else "")
                            + "or the operator can pass --test-cmd/--sandbox-image, --allow-dependency-fetch, "
                              "or --allow-untested-fixes. Output: " + oracle.get("output_tail", "")[-400:])
                    untested_note = f"NOT RUN (oracle invalid: {oracle['reason']}; operator allowed untested fixes)"
                else:
                    mutation = self._mutation(finding_id, comp, rel, oracle["run_cfg"])
                    if mutation["status"] == "not-exercised" and (self.state.get("require_exercised_tests")
                                                                 or cfg["source"] == "agent"):
                        raise ToolError(f"The tests do not exercise {rel}:{mutation.get('line')} ({mutation['detail']}); "
                                        "a passing run would prove nothing. "
                                        + ("Agent-configured sandboxes require exercised tests. "
                                           if cfg["source"] == "agent" else
                                           "The operator requires exercised tests (--require-exercised-tests). ")
                                        + "Leave this finding for an engineer and document it in the plan.")
                    sandbox = self._run(oracle["run_cfg"], rel, new_content)
                    if not sandbox["verified"]:
                        reasons.append("tests failed in sandbox:\n" + (sandbox["stdout"] + sandbox["stderr"])[-1200:])
                    elif oracle.get("tests") and sandbox.get("tests") is not None and sandbox["tests"] < oracle["tests"]:
                        reasons.append(f"the fix makes fewer tests run ({sandbox['tests']} < baseline {oracle['tests']})")
            elif not self.state["allow_untested_fixes"]:
                reasons.append("no test command available; operator must pass --test-cmd or --allow-untested-fixes")

        attempt = {"finding_id": finding_id, "file": rel, "rationale": rationale, "at": _now(), "rescan": rescan,
                   "isolation": sandbox["isolation"] if sandbox else None, "sandbox_source": cfg["source"]}
        if reasons:
            attempt["reasons"] = reasons
            self.state["rejected"].append(attempt)
            self._save()
            left = MAX_FIX_ATTEMPTS - sum(r["finding_id"] == finding_id for r in self.state["rejected"])
            return {"status": "rejected_rolled_back", "reasons": reasons, "attempts_left": max(left, 0),
                    "summary": f"{finding_id}: rejected ({len(reasons)} reason(s)); workspace unchanged"}

        # 3. Accept: apply to the workspace and emit a reviewable patch.
        target.write_text(new_content, encoding="utf-8")
        n = len(self.state["fixes"]) + 1
        patch_rel = f"patches/{n:03d}-{finding_id}.patch"
        (self.out / "patches").mkdir(exist_ok=True)
        header = (f"From: pqc-surgeon <surgeon@pqc-security-suite>\nSubject: [PATCH] pqc: remediate {finding_id} "
                  f"({comp['name']} in {rel})\n\n{rationale.strip()}\n\nHNDL priority: {p.get('pqc:hndl-priority')}\n"
                  + ("Agent-reported finding: reviewer must confirm.\n" if agent_finding else "") + "---\n")
        (self.out / patch_rel).write_text(header + make_patch(rel, before_text, new_content))
        tested = bool(test_cmd) and sandbox is not None and sandbox["verified"]
        if tested:
            label = f"passed ({sandbox['tests']} tests" if sandbox.get("tests") else "passed (test count not reported"
            label += {"exercised": "; mutating the affected code made them fail)",
                      "not-exercised": "; WARNING: the tests do not exercise the changed code)",
                      }.get((mutation or {}).get("status"), "; exercise not checked)")
        else:
            label = untested_note or "NOT RUN (operator allowed untested fixes)"
        fix = {**attempt, "patch_file": patch_rel, "tests": label,
               "oracle": {"sandbox": cfg["source"], "image": (oracle or {}).get("image"), "test_cmd": test_cmd,
                          "baseline_tests": (oracle or {}).get("tests"), "mutation": (mutation or {}).get("status")},
               **({"review": "agent-reported finding: deterministic re-scan cannot confirm; reviewer must confirm"}
                  if agent_finding else {})}
        self.state["fixes"].append(fix)
        self._save()
        return {"status": "verified_applied", "patch_file": patch_rel, "tests": fix["tests"],
                "isolation": fix["isolation"], "oracle": fix["oracle"],
                "summary": f"{finding_id}: fix verified and applied ({patch_rel}); tests {fix['tests']}"}

    # ------------------------------------------------------------------ Prover + Reporter
    def finalize(self, executive_summary: str = "") -> dict:
        """Re-scan the remediated workspace (cbom-after), sign the proof bundle with ML-DSA, write the executive report and audit-pack.zip."""
        if not (self.out / "cbom-before.json").exists():
            self.discover()
        before = self._cbom()
        after_findings, _ = scan_repository(self.workspace)
        cloud = [c for c in before["components"] if A.props(c).get("pqc:source", "").startswith(NON_CODE_SOURCES)]
        after = build_cyclonedx_1_7_cbom(after_findings)
        after["components"] += cloud  # infrastructure findings are unchanged by code fixes
        fixed_ids = {f["finding_id"] for f in self.state["fixes"]}
        agent_open = [self._agent_component(a) for a in self.state.get("agent_findings", []) if a["id"] not in fixed_ids]
        after["components"] += agent_open  # not re-detectable by the scanner: carried over until fixed
        (self.out / "cbom-after.json").write_text(json.dumps(after, indent=2))

        # Cumulative patch of every accepted change, applicable with `git apply`.
        changed = sorted({f["file"] for f in self.state["fixes"]})
        combined = ""
        for rel in changed:
            orig = self.repo / rel
            combined += make_patch(rel, orig.read_text(encoding="utf-8") if orig.exists() else "",
                                   (self.workspace / rel).read_text(encoding="utf-8"))
        (self.out / "remediation.patch").write_text(combined)
        patch_check = "no changes"
        if combined:
            patch_check = "not checked (git unavailable)"
            if shutil.which("git"):
                chk = subprocess.run(["git", "-c", "safe.directory=*", "apply", "--check", str(self.out / "remediation.patch")],
                                     cwd=self.repo, capture_output=True, text=True)
                patch_check = "applies cleanly" if chk.returncode == 0 else f"DOES NOT APPLY: {chk.stderr[-300:]}"

        self.write_plan(self.state.get("analyst_notes", ""))
        from src.cbom.sarif import cbom_to_sarif
        statuses = {c["bom-ref"]: self._status(c["bom-ref"]) for c in before["components"]}
        (self.out / "findings.sarif").write_text(json.dumps(cbom_to_sarif(before, statuses), indent=2))
        self._trace({"tool": "finalize", "ok": True, "phase": "re-scan done, signing proof bundle"})

        engine = CryptoAgileEngine(self.state["policy_path"])
        pk, sk, persistence = A.load_or_create_signing_key(self.state["signing_key"], engine.sig_alg)
        ledger = json.loads((self.out / "coverage-ledger.json").read_text())
        endpoints = self._endpoints()
        bundle = {
            "run_id": self.state["run_id"],
            "timestamp": _now(),
            "repository": self.state["repo"],
            "policy": {"kem": engine.kem_alg, "sig": engine.sig_alg, "hybrid": engine.hybrid},
            "readiness": A.readiness(*[{**cb, "components": [c for c in cb["components"]
                                                              if not A.props(c).get("pqc:source", "").startswith(AGENT_SOURCE)]}
                                         for cb in (before, after)]),
            "hunter": {"reported": len(self.state.get("agent_findings", [])),
                       "rejected_reports": len(self.state.get("hunter_rejected", [])),
                       "fixed": sum(1 for a in self.state.get("agent_findings", []) if a["id"] in fixed_ids),
                       "open": len(agent_open),
                       "note": "agent-reported findings are excluded from readiness; reviewer must confirm"},
            "oracle": {"sandboxes": [{k: o.get(k) for k in ("source", "image", "test_cmd", "workdir", "valid", "tests",
                                                           "reason")} for o in self.state.get("oracles", {}).values()],
                       "agent_sandbox": self.state.get("agent_sandbox"),
                       "dependency_fetch_at_build": bool(self.state.get("allow_dependency_fetch")),
                       "require_exercised_tests": bool(self.state.get("require_exercised_tests"))},
            "priority_counts_before": dict(Counter(A.props(c)["pqc:hndl-priority"] for c in before["components"])),
            "mosca_at_risk_now": sum(1 for c in before["components"] if A.props(c).get("pqc:mosca") == "AT RISK NOW"),
            "inventory_by_layer": dict(Counter(A.props(c)["pqc:source"].split(":")[0] for c in before["components"])),
            "endpoints": [{"target": e["target"], "protocol": e.get("protocol", "tls"), "verdict": e["verdict"]}
                          for e in endpoints],
            "surgeon": {
                "verified_patches": len(self.state["fixes"]),
                "rejected_attempts": len(self.state["rejected"]),
                "isolation_modes": sorted({f["isolation"] for f in self.state["fixes"] if f.get("isolation")}),
                "test_cmd": self.state["test_cmd"],
                "remediation_patch": patch_check,
                "patches": [{"finding_id": f["finding_id"], "file": f["file"], "patch": f["patch_file"],
                             "tests": f["tests"], "sandbox": f.get("sandbox_source"),
                             "mutation": (f.get("oracle") or {}).get("mutation"),
                             **({"review": f["review"]} if f.get("review") else {})} for f in self.state["fixes"]],
            },
            "coverage": {k: ledger[k] for k in ("files_seen", "files_scanned", "coverage_pct")}
            | {"scanners": {k: v["status"] for k, v in ledger["scanners"].items()}},
            "agent": {**self.state["agent"], "tool_calls": sum(1 for _ in open(self.out / "agent-trace.jsonl"))},
            "signer": {"algorithm": engine.sig_alg, "public_key_sha256": hashlib.sha256(pk).hexdigest(),
                       "key_persistence": persistence},
        }
        report = A.render_executive_report(bundle, endpoints)
        if executive_summary.strip():
            report += "\n## Agent summary\n\n" + executive_summary.strip() + "\n"
        (self.out / "EXECUTIVE-REPORT.md").write_text(report)

        names = [n for n in A.ARTIFACT_FILES + ["EXECUTIVE-REPORT.md", "session.json"] if (self.out / n).exists()]
        names += sorted(p.relative_to(self.out).as_posix() for p in (self.out / "patches").glob("*.patch")) \
            if (self.out / "patches").exists() else []
        self.state["finalized"] = True
        self._save()
        bundle["artifacts"] = {n: A.sha256_file(self.out / n) for n in names}
        meta = A.sign_bundle(self.out, bundle, engine.sig_alg, None, keys=(pk, sk, persistence))

        zip_path = self.out / "audit-pack.zip"
        with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as z:
            for n in names + ["proof-bundle.json", "proof-bundle.sig", "prover-mldsa-pk.hex"]:
                z.write(self.out / n, n)
        r = bundle["readiness"]
        return {
            "status": "finalized",
            "summary": (f"vulnerable assets {r['vulnerable_before']} -> {r['vulnerable_after']}, "
                        f"HNDL risk reduced {r['risk_reduction_pct']}%, {len(self.state['fixes'])} verified patches; "
                        f"signed with {meta['signature_alg']}"),
            "audit_pack": str(zip_path),
            "proof": meta,
        }
