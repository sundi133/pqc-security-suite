"""Autonomous PQC swarm: Cartographer → Red-Teamer → Planner → Surgeon → Prover → Reporter.

    export GEMINI_API_KEY=...                       # default provider
    python -m src.agents.swarm --repo /path/to/target-repo --host api.yourdomain.com

    export ANTHROPIC_API_KEY=...                    # Claude (default model claude-opus-5-5)
    python -m src.agents.swarm --provider claude --repo ... --host ...

    export OPENROUTER_API_KEY=...                   # open-weight models via OpenRouter
    python -m src.agents.swarm --provider openrouter --model z-ai/glm-5.3 --repo ... --host ...

The LLM drives the investigation and writes the fixes; every action goes through
AuditSession, which enforces scope, verification and signing. If the model stops early
(or hits the step budget), the runner still finalizes so you always get a signed audit pack.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from src.agents.providers import (  # noqa: F401 - re-exported for callers and tests
    PROVIDERS,
    ClaudeAgent,
    GeminiAgent,
    OpenRouterAgent,
    ScriptedAgent,
    SelfHostedAgent,
    credentials_problem,
)
from src.agents.session import AuditSession, ToolError
from src.agents.tooling import session_tools

SYSTEM_PROMPT = """You are an autonomous Post-Quantum Cryptography (PQC) migration swarm operating on a customer
repository. You play six roles in order and you must keep going until the audit is finalized.

1. CARTOGRAPHER — call `discover` once, then `list_findings` (highest HNDL risk first). Check coverage gaps.
   Discovery is semantic (parse trees, import/constant resolution, a crypto-API catalog, call-graph reachability:
   `pqc:reachability` / `pqc:wrapped-by` tell you which HTTP/RPC handlers reach a primitive through wrappers).
1b. HUNTER — the deterministic scanner cannot see algorithms chosen at runtime (config files, env vars, reflection,
   DI), crypto in wrapper libraries outside its catalog, or languages without a parser. Use discover's
   `hunter_leads` (files importing crypto libraries with nothing detected, files without a parser) and
   `search_repo` to look for them. For each real, quantum-vulnerable use call `report_finding` with the exact
   file:line holding the evidence and your reasoning (data flow, what it protects). Be precise: reports are
   checked against the file, labelled agent-reported, and never inflate the readiness score. Do not report
   test code, comments, or post-quantum usage.
2. RED-TEAMER — call `probe_endpoint` once for every in-scope target you were given, passing the target string
   exactly as listed (it carries the protocol and port; others are refused). Hosts under a wildcard scope may be
   probed when the code or configs reveal them. Live results join the CBOM as findings (ids `ep-...`).
   TLS: PQC_HYBRID_READY, CLASSICAL_ONLY_FALLBACK, TLS12_ONLY_NO_PQC, MTU_FRAGMENTATION_DROP, ORIGIN_GAP,
   TLS13_UNSUPPORTED_OR_UNREACHABLE (plus supported PQ groups and the certificate chain).
   SSH: SSH_PQ_HYBRID_READY, SSH_PQ_NON_NIST, SSH_CLASSICAL_ONLY. Identity: IDP_PQ_SIGNING_AVAILABLE, IDP_CLASSICAL_SIGNING.
   Correlate: if an endpoint is classical and the repo holds its TLS/SSH config, that config is a P0 fix.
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
   - Fixes are checked by a TEST ORACLE: the tests must pass on the untouched code and actually run, and the
     affected function is deliberately broken once to see whether the tests notice. Toolchain images (Go, JVM,
     Node, Rust, .NET, Python) are provisioned automatically (`sandbox_plan` in discover). If propose_fix says
     there is no usable oracle and you may configure one, call `configure_sandbox` once with an official image
     and a single test-runner command; it is accepted only if the baseline is green with a non-zero test count.
   - Do not attempt AWS KMS / K8s findings in code: they need key rotation; document them in the plan.
5. PROVER + REPORTER — when done (or out of useful fixes), call `write_plan` again with final notes, then
   `finalize` with a short executive_summary for a CISO. `finalize` re-scans, signs with ML-DSA and packages
   the audit pack. Stop after finalize.

Ground every statement in tool output. Never claim a fix that `propose_fix` did not accept."""


def run_audit(repo: str, out_dir: str, hosts: list[str] | None = None, origins: dict[str, str] | None = None,
              agent=None, model: str = "gemini-2.5-flash", max_steps: int = 80,
              log: Callable[[str], None] = lambda m: None, **session_kwargs) -> dict:
    agent = agent or GeminiAgent(model=model, max_steps=max_steps)
    session = AuditSession.create(repo, out_dir, allowed_hosts=hosts, origins=origins,
                                  agent={"provider": getattr(agent, "provider", type(agent).__name__),
                                         "model": getattr(agent, "model", "n/a")},
                                  **session_kwargs)
    tools = session_tools(lambda: session)
    targets = [t["canonical"] for t in session.state.get("targets", [])]
    wild = [h for h in session.state["allowed_hosts"] if h.startswith("*.")]
    prompt = (f"Run a full Plan -> Prove -> Report PQC audit of repository '{session.repo.name}'. "
              f"In-scope endpoints: {', '.join(targets) or 'none'}"
              + (f"; wildcard scope: {', '.join(wild)}" if wild else "") + ". "
              f"Sandbox test command: {session.state['test_cmd'] or 'none detected'} "
              f"({session.state.get('test_cmd_source', 'auto-detected')}); toolchain projects: "
              f"{', '.join((t['workdir'] or '.') + ':' + t['kind'] for t in session.state.get('toolchains', [])) or 'none'}.")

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
        why = (f" Agent error: {outcome['error']}" if "error" in outcome else "") + \
              (f" Agent stopped: {outcome['stopped']}." if outcome.get("stopped") else "")
        result = session.call("finalize", {"executive_summary":
                              "Finalized by the runner (agent stopped before finalize)." + why})
    return {"out_dir": str(Path(out_dir).resolve()), "agent": outcome, "finalize": result}


def run_pqc_swarm(repo_path: str, target_host: str | None = None, model: str = "gemini-2.5-flash",
                  out_dir: str = "audit-pack") -> str:
    """Backward-compatible entry point (Gemini)."""
    problem = credentials_problem("gemini")
    if problem:
        raise RuntimeError(problem)
    res = run_audit(repo_path, out_dir, [target_host] if target_host else [], model=model)
    return json.dumps(res, indent=2, default=str)


def build_agent(provider: str, model: str | None, max_steps: int, effort: str = "high",
                claude_fallbacks: bool = True, openrouter_allow_data_collection: bool = False,
                llm_base_url: str | None = None):
    if provider == "self-hosted":
        return SelfHostedAgent(model=model, max_steps=max_steps, base_url=llm_base_url)
    if provider == "claude":
        return ClaudeAgent(model=model, max_steps=max_steps, effort=effort, fallbacks=claude_fallbacks)
    if provider == "openrouter":
        return OpenRouterAgent(model=model, max_steps=max_steps, allow_data_collection=openrouter_allow_data_collection)
    return GeminiAgent(model=model, max_steps=max_steps)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m src.agents.swarm", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--repo", required=True, help="Target repository (never modified)")
    ap.add_argument("--host", action="append", default=[], metavar="TARGET",
                    help="In-scope endpoint (repeatable): host, host:port or URL, e.g. https://api.example.com:8443, "
                         "smtp://mail.example.com, ssh://bastion.example.com, oidc://login.example.com, *.example.com")
    ap.add_argument("--targets-file", default=None,
                    help="File with one in-scope target per line (# comments allowed)")
    ap.add_argument("--origin", action="append", default=[], metavar="HOST=ORIGIN[:PORT]",
                    help="Origin behind a CDN/LB for an in-scope host, to detect ORIGIN_GAP (repeatable)")
    ap.add_argument("--out", default=None, help="Audit pack directory (default: ./audit-pack-<timestamp>)")
    ap.add_argument("--provider", choices=sorted(PROVIDERS), default=os.environ.get("PQC_PROVIDER") or "gemini",
                    help="LLM driving the agent (default: gemini)")
    ap.add_argument("--model", default=os.environ.get("PQC_MODEL") or None,
                    help="Model id (defaults: gemini-2.5-flash, claude-opus-5-5, z-ai/glm-5.3 on OpenRouter)")
    ap.add_argument("--max-steps", type=int, default=80, help="LLM turn budget")
    ap.add_argument("--effort", default="high", choices=["low", "medium", "high", "xhigh", "max"],
                    help="Claude effort level (default: high)")
    ap.add_argument("--no-claude-fallbacks", action="store_true",
                    help="Disable Claude server-side refusal fallbacks")
    ap.add_argument("--openrouter-allow-data-collection", action="store_true",
                    help="Allow OpenRouter to route to providers that may retain prompts (default: deny)")
    ap.add_argument("--llm-base-url", default=os.environ.get("PQC_LLM_BASE_URL"),
                    help="self-hosted provider: OpenAI-compatible endpoint (vLLM, Ollama, LM Studio, LiteLLM, ...)")
    ap.add_argument("--probe-discovered-hosts", action="store_true",
                    help="Also allow probing hosts the code connects to (found during discovery). TLS/SSH handshakes "
                         "only; use when you are authorized to test the outbound dependencies")
    ap.add_argument("--test-cmd", default=None, help="Command that verifies fixes (default: auto-detect)")
    ap.add_argument("--sandbox-image", default=None, help="Image with the repo's toolchain for fix verification")
    ap.add_argument("--no-docker", action="store_true", help="Force process isolation (not a security boundary)")
    ap.add_argument("--allow-untested-fixes", action="store_true", help="Accept fixes when no tests can run")
    ap.add_argument("--allow-dependency-fetch", action="store_true",
                    help="Let auto-provisioned sandbox images download the repo's dependencies at image build time "
                         "(tests still run with --network none). Without it, only offline/vendored builds verify")
    ap.add_argument("--require-exercised-tests", action="store_true",
                    help="Reject fixes whose code the tests do not exercise (mutation check), instead of labelling them")
    ap.add_argument("--sandbox-timeout", type=int, default=None,
                    help="Seconds per sandboxed test run (default 300; 900 for compiled toolchains)")
    ap.add_argument("--aws-region", action="append", default=[], help="Include AWS KMS keys from region (repeatable)")
    ap.add_argument("--k8s-namespace", action="append", default=[], help="Include K8s TLS secrets (repeatable)")
    ap.add_argument("--signing-key", default=os.environ.get("PQC_SIGNING_KEY"),
                    help="ML-DSA prover key path (created if missing) so auditors can pin your identity")
    ap.add_argument("--policy", default="config/policy.yaml")
    args = ap.parse_args(argv)

    if args.llm_base_url:
        os.environ["PQC_LLM_BASE_URL"] = args.llm_base_url
    if args.provider == "self-hosted" and not args.model:
        ap.error("--model is required with --provider self-hosted")
    problem = credentials_problem(args.provider)
    if problem:
        print(f"error: {problem}", file=sys.stderr)
        return 2
    origins = {}
    for o in args.origin:
        host, sep, origin = o.partition("=")
        if not sep:
            ap.error(f"--origin expects HOST=ORIGIN[:PORT], got {o!r}")
        origins[host] = origin
    out = args.out or f"audit-pack-{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}"
    hosts = list(args.host)
    if args.targets_file:
        from src.redteam.targets import load_targets_file
        hosts += load_targets_file(args.targets_file)

    try:
        res = run_audit(
            args.repo, out, hosts, origins,
            agent=build_agent(args.provider, args.model, args.max_steps, args.effort,
                              not args.no_claude_fallbacks, args.openrouter_allow_data_collection,
                              args.llm_base_url),
            probe_discovered_hosts=args.probe_discovered_hosts,
            log=lambda m: print(m, file=sys.stderr, flush=True),
            test_cmd=args.test_cmd, sandbox_image=args.sandbox_image, use_docker=not args.no_docker,
            allow_untested_fixes=args.allow_untested_fixes, aws_regions=args.aws_region,
            allow_dependency_fetch=args.allow_dependency_fetch, require_exercised_tests=args.require_exercised_tests,
            sandbox_timeout=args.sandbox_timeout,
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
