"""Autonomous PQC swarm: Cartographer → Red-Teamer → Planner → Surgeon → Prover → Reporter.

    export GEMINI_API_KEY=...
    python -m src.agents.swarm --repo /path/to/target-repo --host api.yourdomain.com

The LLM drives the investigation and writes the fixes; every action goes through
AuditSession, which enforces scope, verification and signing. If the model stops early
(or hits the step budget), the runner still finalizes so you always get a signed audit pack.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from src.agents.session import AuditSession, ToolError
from src.agents.tooling import session_tools

SYSTEM_PROMPT = """You are an autonomous Post-Quantum Cryptography (PQC) migration swarm operating on a customer
repository. You play six roles in order and you must keep going until the audit is finalized.

1. CARTOGRAPHER — call `discover` once, then `list_findings` (highest HNDL risk first). Check coverage gaps.
2. RED-TEAMER — call `probe_endpoint` for every in-scope host you were given (only those; others are refused).
   Verdicts: PQC_HYBRID_READY, CLASSICAL_ONLY_FALLBACK, MTU_FRAGMENTATION_DROP, ORIGIN_GAP, TLS13_UNSUPPORTED_OR_UNREACHABLE.
3. PLANNER — call `write_plan` with analyst_notes: your reasoning on sequencing (NIST IR 8547, CNSA 2.0,
   HNDL), false positives you spotted, and infra/config work that code fixes cannot cover.
4. SURGEON — fix findings in priority order (P0 first). For each: `read_file` around the finding (use
   `search_repo` to find callers and tests), then `propose_fix` with the COMPLETE new file content.
   - Make the smallest change that removes the quantum-vulnerable primitive while keeping behaviour and APIs.
   - Never hand-roll crypto. Use vetted PQC: Python liboqs-python (`oqs`) or this project's hybrid
     CryptoAgileEngine pattern (X25519 + ML-KEM-768 + HKDF + AES-256-GCM, ML-DSA-65 signatures);
     Go 1.24+ `crypto/mlkem` and `tls.X25519MLKEM768`; Java 24+ `KEM.getInstance("ML-KEM")` /
     `Signature.getInstance("ML-DSA")` or BouncyCastle; OpenSSL 3.5+ groups "X25519MLKEM768:X25519".
   - For TLS configs, prefer hybrid groups with classical fallback (e.g. `ssl_ecdh_curve X25519MLKEM768:X25519;`).
   - Only import libraries the project already depends on or the standard library provides, or the tests fail.
   - If a fix is rejected, read the reasons, adjust, retry (max 3 attempts), or move on and document it.
   - Do not attempt AWS KMS / K8s findings in code: they need key rotation; document them in the plan.
5. PROVER + REPORTER — when done (or out of useful fixes), call `write_plan` again with final notes, then
   `finalize` with a short executive_summary for a CISO. `finalize` re-scans, signs with ML-DSA and packages
   the audit pack. Stop after finalize.

Ground every statement in tool output. Never claim a fix that `propose_fix` did not accept."""


class GeminiAgent:
    """Manual function-calling loop for google-genai (no 10-call AFC cap, explicit step budget, retries)."""

    def __init__(self, model: str = "gemini-2.5-flash", client=None, max_steps: int = 80, temperature: float = 0.1):
        self.model, self.client, self.max_steps, self.temperature = model, client, max_steps, temperature

    def _generate(self, client, contents, config):
        from google.genai import errors

        for attempt in range(5):
            try:
                return client.models.generate_content(model=self.model, contents=contents, config=config)
            except errors.APIError as exc:
                if getattr(exc, "code", None) in (429, 500, 502, 503, 504) and attempt < 4:
                    time.sleep(2 ** (attempt + 1))
                    continue
                raise

    def run(self, system: str, prompt: str, tools: list[Callable], is_done: Callable[[], bool],
            log: Callable[[str], None] = lambda m: None) -> dict:
        from google import genai
        from google.genai import types

        client = self.client or genai.Client()
        by_name = {t.__name__: t for t in tools}
        config = types.GenerateContentConfig(
            system_instruction=system, tools=tools, temperature=self.temperature,
            automatic_function_calling=types.AutomaticFunctionCallingConfig(disable=True),
        )
        contents = [types.Content(role="user", parts=[types.Part.from_text(text=prompt)])]
        calls_made, nudged, final_text = 0, False, ""
        for step in range(1, self.max_steps + 1):
            resp = self._generate(client, contents, config)
            if resp.candidates and resp.candidates[0].content:
                contents.append(resp.candidates[0].content)
            calls = resp.function_calls or []
            if not calls:
                final_text = resp.text or ""
                if is_done() or nudged:
                    break
                nudged = True
                contents.append(types.Content(role="user", parts=[types.Part.from_text(
                    text="The audit is not finalized yet. Continue with the remaining roles and call `finalize`.")]))
                continue
            parts = []
            for fc in calls:
                calls_made += 1
                args = dict(fc.args or {})
                log(f"[step {step}] {fc.name}({', '.join(f'{k}=' + (repr(v)[:60]) for k, v in args.items())})")
                fn = by_name.get(fc.name)
                try:
                    result = fn(**args) if fn else {"error": f"unknown tool {fc.name}"}
                except TypeError as exc:
                    result = {"error": f"bad arguments: {exc}"}
                kwargs = {"name": fc.name, "response": {"result": result}}
                if fc.id:
                    kwargs["id"] = fc.id
                parts.append(types.Part.from_function_response(**kwargs))
            contents.append(types.Content(role="user", parts=parts))
            if is_done():
                final_text = "finalized"
                break
        return {"steps": step, "tool_calls": calls_made, "final_text": final_text}


class ScriptedAgent:
    """Deterministic agent for tests and dry runs: replays a list of (tool, args)."""

    def __init__(self, script: list[tuple[str, dict]]):
        self.script = script

    def run(self, system, prompt, tools, is_done, log=lambda m: None) -> dict:
        by_name = {t.__name__: t for t in tools}
        results = []
        for name, args in self.script:
            results.append(by_name[name](**args))
            log(f"{name} -> {str(results[-1])[:120]}")
        return {"steps": len(self.script), "tool_calls": len(self.script), "final_text": "script done", "results": results}


def run_audit(repo: str, out_dir: str, hosts: list[str] | None = None, origins: dict[str, str] | None = None,
              agent=None, model: str = "gemini-2.5-flash", max_steps: int = 80,
              log: Callable[[str], None] = lambda m: None, **session_kwargs) -> dict:
    agent = agent or GeminiAgent(model=model, max_steps=max_steps)
    provider = "scripted" if isinstance(agent, ScriptedAgent) else "gemini"
    session = AuditSession.create(repo, out_dir, allowed_hosts=hosts, origins=origins,
                                  agent={"provider": provider, "model": getattr(agent, "model", "n/a")},
                                  **session_kwargs)
    tools = session_tools(lambda: session)
    prompt = (f"Run a full Plan -> Prove -> Report PQC audit of repository '{session.repo.name}'. "
              f"In-scope endpoints: {', '.join(hosts or []) or 'none'}. "
              f"Sandbox test command: {session.state['test_cmd'] or 'none detected'}.")

    def is_done() -> bool:
        return AuditSession(out_dir).state["finalized"]

    try:
        outcome = agent.run(SYSTEM_PROMPT, prompt, tools, is_done, log)
    except Exception as exc:  # noqa: BLE001 - model/API failure must still produce a signed pack
        outcome = {"error": f"{type(exc).__name__}: {exc}"}
        log(f"agent stopped with error: {outcome['error']}")

    session = AuditSession(out_dir)
    result = None
    if not session.state["finalized"]:
        log("agent did not finalize; runner is finalizing the audit pack")
        result = session.call("finalize", {"executive_summary":
                              "Finalized by the runner (agent stopped before finalize)." +
                              (f" Agent error: {outcome['error']}" if "error" in outcome else "")})
    return {"out_dir": str(Path(out_dir).resolve()), "agent": outcome, "finalize": result}


def run_pqc_swarm(repo_path: str, target_host: str | None = None, model: str = "gemini-2.5-flash",
                  out_dir: str = "audit-pack") -> str:
    """Backward-compatible entry point."""
    _require_gemini_credentials()
    res = run_audit(repo_path, out_dir, [target_host] if target_host else [], model=model)
    return json.dumps(res, indent=2, default=str)


def _require_gemini_credentials() -> None:
    if not (os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY")
            or os.environ.get("GOOGLE_GENAI_USE_VERTEXAI", "").lower() in ("1", "true")):
        raise RuntimeError("Set GEMINI_API_KEY (or GOOGLE_API_KEY, or GOOGLE_GENAI_USE_VERTEXAI=true for Vertex AI).")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m src.agents.swarm", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--repo", required=True, help="Target repository (never modified)")
    ap.add_argument("--host", action="append", default=[], help="In-scope TLS endpoint (repeatable)")
    ap.add_argument("--origin", action="append", default=[], metavar="HOST=ORIGIN[:PORT]",
                    help="Origin behind a CDN/LB for an in-scope host, to detect ORIGIN_GAP (repeatable)")
    ap.add_argument("--out", default=None, help="Audit pack directory (default: ./audit-pack-<timestamp>)")
    ap.add_argument("--model", default=os.environ.get("PQC_MODEL", "gemini-2.5-flash"))
    ap.add_argument("--max-steps", type=int, default=80, help="LLM turn budget")
    ap.add_argument("--test-cmd", default=None, help="Command that verifies fixes (default: auto-detect)")
    ap.add_argument("--sandbox-image", default=None, help="Image with the repo's toolchain for fix verification")
    ap.add_argument("--no-docker", action="store_true", help="Force process isolation (not a security boundary)")
    ap.add_argument("--allow-untested-fixes", action="store_true", help="Accept fixes when no tests can run")
    ap.add_argument("--aws-region", action="append", default=[], help="Include AWS KMS keys from region (repeatable)")
    ap.add_argument("--k8s-namespace", action="append", default=[], help="Include K8s TLS secrets (repeatable)")
    ap.add_argument("--signing-key", default=os.environ.get("PQC_SIGNING_KEY"),
                    help="ML-DSA prover key path (created if missing) so auditors can pin your identity")
    ap.add_argument("--policy", default="config/policy.yaml")
    args = ap.parse_args(argv)

    try:
        _require_gemini_credentials()
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    origins = {}
    for o in args.origin:
        host, sep, origin = o.partition("=")
        if not sep:
            ap.error(f"--origin expects HOST=ORIGIN[:PORT], got {o!r}")
        origins[host] = origin
    out = args.out or f"audit-pack-{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}"

    try:
        res = run_audit(
            args.repo, out, args.host, origins, model=args.model, max_steps=args.max_steps,
            log=lambda m: print(m, file=sys.stderr, flush=True),
            test_cmd=args.test_cmd, sandbox_image=args.sandbox_image, use_docker=not args.no_docker,
            allow_untested_fixes=args.allow_untested_fixes, aws_regions=args.aws_region,
            k8s_namespaces=args.k8s_namespace, policy_path=args.policy, signing_key=args.signing_key,
        )
    except ToolError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print((Path(res["out_dir"]) / "EXECUTIVE-REPORT.md").read_text())
    print(f"Audit pack: {res['out_dir']}/audit-pack.zip", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
