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
"""
from __future__ import annotations

import fnmatch
import hashlib
import json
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
from src.cbom.repo_scanner import SKIP_DIRS, scan_file_any, scan_repository
from src.cbom.risk_and_bom import build_cyclonedx_1_7_cbom, component_for, fingerprint
from src.redteam.findings import endpoint_findings
from src.redteam.identity_probe import probe_identity
from src.redteam.ssh_probe import probe_ssh_kex
from src.redteam.targets import TargetError, host_matches, parse_target
from src.redteam.tls_probe import probe_endpoint_pqc
from src.remediation.sandbox import SANDBOX_IGNORE, make_patch, run_isolated_surgeon_verification

TEST_FILE_PATTERNS = ("test_*.py", "*_test.py", "*_test.go", "*Test.java", "*Tests.java", "*.spec.ts",
                      "*.spec.js", "*.test.ts", "*.test.js", "conftest.py")
TEST_DIR_NAMES = {"test", "tests", "__tests__", "spec"}
MAX_FIX_ATTEMPTS = 3
MAX_READ_LINES = 400
NON_CODE_SOURCES = ("aws_kms", "k8s", "endpoint")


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
               probe_discovered_hosts: bool = False) -> "AuditSession":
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
            "sandbox_image": sandbox_image,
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
    TOOLS = ("discover", "list_findings", "read_file", "search_repo", "probe_endpoint",
             "write_plan", "propose_fix", "finalize")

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
            if after_algs[comp["name"]] >= before_algs[comp["name"]]:
                reasons.append(f"re-scan still finds {comp['name']} in {rel} ({after_algs[comp['name']]} occurrence(s))")
            introduced = sorted(set(after_algs) - set(before_algs))
            if introduced:
                reasons.append(f"fix introduces new quantum-vulnerable crypto: {introduced}")
        rescan = {"before": dict(before_algs), "after": dict(after_algs) if after_hits is not None else None}

        # 2. Sandbox tests (operator-defined command; the agent cannot change it).
        test_cmd = self.state["test_cmd"]
        sandbox = None
        if not reasons:
            if test_cmd:
                sandbox = run_isolated_surgeon_verification(
                    str(self.workspace), rel, new_content, test_cmd=test_cmd,
                    docker_image=self.state["sandbox_image"], use_docker=self.state["use_docker"], timeout=300)
                if sandbox.get("returncode") == 127 and not self.state["allow_untested_fixes"]:
                    reasons.append("test toolchain not available in the sandbox (exit 127); "
                                   "operator must supply --sandbox-image/--test-cmd or --allow-untested-fixes")
                elif not sandbox["verified"] and sandbox.get("returncode") != 127:
                    reasons.append("tests failed in sandbox:\n" + (sandbox["stdout"] + sandbox["stderr"])[-1200:])
            elif not self.state["allow_untested_fixes"]:
                reasons.append("no test command available; operator must pass --test-cmd or --allow-untested-fixes")

        attempt = {"finding_id": finding_id, "file": rel, "rationale": rationale, "at": _now(), "rescan": rescan,
                   "isolation": sandbox["isolation"] if sandbox else None}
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
                  f"({comp['name']} in {rel})\n\n{rationale.strip()}\n\nHNDL priority: {p.get('pqc:hndl-priority')}\n---\n")
        (self.out / patch_rel).write_text(header + make_patch(rel, before_text, new_content))
        tested = bool(test_cmd) and sandbox is not None and sandbox["verified"]
        fix = {**attempt, "patch_file": patch_rel, "tests": "passed" if tested else "NOT RUN (operator allowed untested fixes)"}
        self.state["fixes"].append(fix)
        self._save()
        return {"status": "verified_applied", "patch_file": patch_rel, "tests": fix["tests"],
                "isolation": fix["isolation"], "summary": f"{finding_id}: fix verified and applied ({patch_rel})"}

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
            "readiness": A.readiness(before, after),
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
                             "tests": f["tests"]} for f in self.state["fixes"]],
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
