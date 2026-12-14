"""Unified MCP server: connects Claude Desktop, Cursor, Antigravity & external AI agents
to BOTH the guarded Stage 1 audit/remediation workflow AND the live Stage 2/3 Continuous
PQC Control Plane (compliance posture, vendor graph, human-in-the-loop waivers, ML-DSA
attestations, PQC canary rollout, passive shadow-crypto telemetry, and managed agility).

Deployment modes:
  * Local / Air-Gap (default): shares SQLite state directly via `PQC_DB_PATH` (default `/tmp/pqc-platform.db`).
  * Remote Control Plane: set `PQC_CONTROL_PLANE_URL` (and optional `PQC_WEB_API_KEY`) to connect to a
    deployed Railway / Cloud Run / VPC Control Plane over HTTPS with automatic `X-Actor-Type: agent` attribution.

Human-in-the-loop guardrail:
  * Agents can inspect compliance, run canary tests, rotate agility keys, and submit `pending` waivers,
    but CANNOT self-approve waivers — human reviewers approve/revoke them in the Control Plane UI.
"""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.parse
import urllib.request

try:  # mcp >= 2.0 (FastMCP was renamed to MCPServer)
    from mcp.server.mcpserver import MCPServer
except ImportError:  # mcp 1.x
    from mcp.server.fastmcp import FastMCP as MCPServer

from src.agents.session import AuditSession, ToolError
from src.agents.swarm import SYSTEM_PROMPT
from src.platform.evidence_pack import simulate_migration_roadmap
from src.platform.frameworks import (
    evaluate_compliance,
    render_board_report_markdown,
    verify_attestation_record,
)
from src.platform.git_automation import build_remediation_pr_plan, open_github_pull_request
from src.platform.store import PlatformStore
from src.redteam.targets import TargetError, parse_target
from src.runtime.agility_service import ManagedAgilityService
from src.runtime.canary import run_pqc_canary
from src.runtime.pki_lab import run_pki_stress_test
from src.runtime.shadow_sensor import (
    TLSParseError,
    classify_runtime_flow,
    correlate_shadow_status,
    parse_tls_handshake,
)
from src.web.app import _check_probe_policy, _run_target_probe, grade_endpoint

MCP_INSTRUCTIONS = (
    SYSTEM_PROMPT
    + "\n\nControl Plane Collaboration Rules:\n"
    + "- Use get_compliance_posture, list_vendors, and list_runtime_flows to prioritize remediation.\n"
    + "- Before recommending production PQC rollout, run run_canary_rollout(target) to verify hybrid preference, MTU safety & ML-DSA cert sizing.\n"
    + "- When an unfixable legacy dependency requires a temporary exception, call request_waiver(...) — waivers are always created as 'pending' for human security approval.\n"
    + "- Use agility_encrypt / agility_rotate_policy / agility_reencrypt_batch for zero-downtime key/algorithm lifecycle management."
)

mcp = MCPServer("pqc-security-suite", instructions=MCP_INSTRUCTIONS)


def _actor_name() -> str:
    return os.environ.get("PQC_MCP_ACTOR_NAME", "mcp-agent").strip() or "mcp-agent"


def _remote_base() -> str:
    return os.environ.get("PQC_CONTROL_PLANE_URL", "").strip().rstrip("/")


def _local_store() -> PlatformStore:
    return PlatformStore()


def _remote_request(method: str, path: str, body: dict | None = None, *, accept_text: bool = False):
    url = _remote_base() + path
    headers = {
        "X-Actor-Type": "agent",
        "X-Actor-Name": _actor_name(),
    }
    api_key = os.environ.get("PQC_WEB_API_KEY", "").strip()
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            raw = resp.read().decode("utf-8")
            return raw if accept_text else json.loads(raw)
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        try:
            err_obj = json.loads(detail)
        except Exception:  # noqa: BLE001
            err_obj = {"error": f"HTTP {exc.code}: {detail[:300]}"}
        return err_obj if not accept_text else json.dumps(err_obj)
    except Exception as exc:  # noqa: BLE001
        err_obj = {"error": f"Control Plane request failed: {exc}"}
        return err_obj if not accept_text else json.dumps(err_obj)


def _json(obj) -> str:
    return json.dumps(obj, indent=1, default=str)


def _call(output_dir: str, tool: str, **kwargs) -> str:
    try:
        result = AuditSession(output_dir).call(tool, kwargs)
    except ToolError as exc:
        result = {"error": str(exc)}
    return _json(result)


# ================================================================== STAGE 1: GUARDED AUDIT & REMEDIATION
@mcp.tool()
def start_audit(repo_path: str, output_dir: str, allowed_hosts: list[str] | None = None,
                test_cmd: str | None = None, aws_regions: list[str] | None = None,
                k8s_namespaces: list[str] | None = None, probe_discovered_hosts: bool = False,
                allow_dependency_fetch: bool = False, require_exercised_tests: bool = False) -> str:
    """Create an audit session. allowed_hosts is the ONLY set of endpoints that may be probed: hosts, host:port or
    URLs (https://, smtp://, imap://, ldap://, postgres://, ssh://, oidc://) and *.domain wildcards.
    test_cmd verifies fixes (auto-detected, with per-project toolchain images, if omitted). allow_dependency_fetch
    lets sandbox images download dependencies at build time. The repo itself is never modified."""
    try:
        s = AuditSession.create(repo_path, output_dir, allowed_hosts=allowed_hosts, test_cmd=test_cmd,
                                aws_regions=aws_regions, k8s_namespaces=k8s_namespaces,
                                probe_discovered_hosts=probe_discovered_hosts,
                                allow_dependency_fetch=allow_dependency_fetch,
                                require_exercised_tests=require_exercised_tests)
    except ToolError as exc:
        return json.dumps({"error": str(exc)})
    return json.dumps({"output_dir": str(s.out), "run_id": s.state["run_id"], "test_cmd": s.state["test_cmd"],
                       "allowed_hosts": s.state["allowed_hosts"],
                       "targets": [t["canonical"] for t in s.state["targets"]],
                       "toolchains": [f"{t['workdir'] or '.'}:{t['kind']}" for t in s.state["toolchains"]],
                       "next": "call discover"})


@mcp.tool()
def discover(output_dir: str) -> str:
    """CARTOGRAPHER: scan code/configs/certs (+ requested KMS/K8s) and write cbom-before.json + coverage-ledger.json."""
    return _call(output_dir, "discover")


@mcp.tool()
def list_findings(output_dir: str, priority: str = "", status: str = "", offset: int = 0, limit: int = 25) -> str:
    """Page through findings by HNDL risk. priority: P0-CRITICAL|P1-HIGH|P2-MEDIUM|P3-LOW; status: open|fixed|gave_up."""
    return _call(output_dir, "list_findings", priority=priority, status=status, offset=offset, limit=limit)


@mcp.tool()
def read_file(output_dir: str, path: str, start_line: int = 1, end_line: int = 200) -> str:
    """Read a repository file (current state including accepted fixes)."""
    return _call(output_dir, "read_file", path=path, start_line=start_line, end_line=end_line)


@mcp.tool()
def search_repo(output_dir: str, pattern: str, path_glob: str = "") -> str:
    """Regex search across the repository (max 50 matches)."""
    return _call(output_dir, "search_repo", pattern=pattern, path_glob=path_glob)


@mcp.tool()
def probe_endpoint(output_dir: str, host: str, port: int = 0, origin: str = "") -> str:
    """RED-TEAMER: probe an in-scope target (host, host:port or URL: https/smtp/imap/ldap/postgres/ssh/oidc) for
    post-quantum key exchange, PQ groups, certificate chain, SSH KEX or IdP signing keys; logs transcripts."""
    return _call(output_dir, "probe_endpoint", host=host, port=port, origin=origin)


@mcp.tool()
def report_finding(output_dir: str, file_path: str, line: int, algorithm: str, primitive: str, reasoning: str,
                   exposure: str = "internal", data_ttl_years: int = 5) -> str:
    """HUNTER: report quantum-vulnerable crypto the scanner missed (runtime config, reflection, wrapper libraries).
    file:line must hold the evidence; checked, labelled agent-reported, excluded from the readiness score.
    primitive: pke|kem|key-agree|signature; exposure: external|internal|data_at_rest."""
    return _call(output_dir, "report_finding", file_path=file_path, line=line, algorithm=algorithm,
                 primitive=primitive, reasoning=reasoning, exposure=exposure, data_ttl_years=data_ttl_years)


@mcp.tool()
def configure_sandbox(output_dir: str, base_image: str, test_cmd: str, workdir: str = "",
                      setup_commands: list[str] | None = None) -> str:
    """Set the verification sandbox when auto-provisioning gave no usable test oracle: an official toolchain image
    and ONE test-runner command. Accepted only if the untouched code passes with a non-zero test count."""
    return _call(output_dir, "configure_sandbox", base_image=base_image, test_cmd=test_cmd, workdir=workdir,
                 setup_commands=setup_commands or [])


@mcp.tool()
def write_plan(output_dir: str, analyst_notes: str = "") -> str:
    """PLANNER: write REMEDIATION-PLAN.md (P0-P3 by HNDL / NIST IR 8547) with your analyst notes."""
    return _call(output_dir, "write_plan", analyst_notes=analyst_notes)


@mcp.tool()
def propose_fix(output_dir: str, finding_id: str, file_path: str, new_content: str, rationale: str) -> str:
    """SURGEON: submit the full new content of the file containing finding_id. Verified by sandboxed tests
    plus a re-scan; applied only if both pass, otherwise rolled back with reasons."""
    return _call(output_dir, "propose_fix", finding_id=finding_id, file_path=file_path,
                 new_content=new_content, rationale=rationale)


@mcp.tool()
def finalize(output_dir: str, executive_summary: str = "") -> str:
    """PROVER + REPORTER: re-scan (cbom-after), ML-DSA-sign the proof bundle, write EXECUTIVE-REPORT.md + audit-pack.zip."""
    return _call(output_dir, "finalize", executive_summary=executive_summary)


# ================================================================== STAGE 2: CONTINUOUS COMPLIANCE & GOVERNANCE
@mcp.tool()
def get_compliance_posture() -> str:
    """Read live NIST IR 8547, NSA CNSA 2.0, EU DORA Art. 9 & PCI-DSS/HIPAA compliance posture from the Control Plane."""
    if _remote_base():
        return _json(_remote_request("GET", "/api/v1/compliance"))
    store = _local_store()
    posture = evaluate_compliance(store)
    return _json({
        **posture,
        "endpoints": store.list_endpoints(),
        "recent_scans": store.list_scans(limit=10),
        "attestations": store.list_attestations(limit=5),
    })


@mcp.tool()
def list_vendors(only_referenced: bool = False) -> str:
    """List third-party SaaS/Cloud/AI/Payment vendors in the PQC Vendor Intelligence Graph."""
    if _remote_base():
        q = "true" if only_referenced else "false"
        return _json(_remote_request("GET", f"/api/v1/vendors?only_referenced={q}"))
    return _json({"vendors": _local_store().list_vendors(only_referenced=only_referenced)})


@mcp.tool()
def probe_vendor(vendor_id: str) -> str:
    """Probe a tracked third-party vendor's live TLS endpoint and update its PQC readiness grade."""
    if _remote_base():
        vid = urllib.parse.quote(vendor_id, safe="")
        return _json(_remote_request("POST", f"/api/v1/vendors/{vid}/probe", {}))
    store = _local_store()
    vendor = store.get_vendor(vendor_id)
    if vendor is None:
        return _json({"error": f"Unknown vendor {vendor_id!r}."})
    res, err, _code = _run_target_probe(vendor["primary_host"])
    if err:
        store.record_activity(
            actor_type="agent", actor_name=_actor_name(), channel="mcp",
            action="probe_vendor", target=vendor["primary_host"], status="blocked", summary=err,
        )
        return _json({"error": err})
    grade = grade_endpoint(res)
    updated = store.update_vendor_probe(vendor_id, res, grade)
    store.record_activity(
        actor_type="agent", actor_name=_actor_name(), channel="mcp",
        action="probe_vendor", target=vendor["primary_host"], status="ok",
        summary=f"Probed vendor {vendor['name']}: grade {grade['letter']} ({res.get('verdict')})",
    )
    return _json({"vendor": updated, "probe": res, "grade": grade})


@mcp.tool()
def request_waiver(
    fingerprint: str,
    reason: str,
    algorithm: str = "",
    location: str = "",
    compensating_control: str = "",
    owner: str = "",
    expires_at: str = "",
) -> str:
    """Submit a cryptographic waiver request for human security reviewer approval.
    Guardrail: agent-submitted waivers are ALWAYS created with status='pending' (agents cannot self-approve)."""
    if _remote_base():
        return _json(_remote_request("POST", "/api/v1/waivers", {
            "fingerprint": fingerprint, "reason": reason, "algorithm": algorithm,
            "location": location, "compensating_control": compensating_control,
            "owner": owner or _actor_name(), "expires_at": expires_at, "status": "pending",
        }))
    store = _local_store()
    try:
        rec = store.create_waiver(
            fingerprint=fingerprint, reason=reason, algorithm=algorithm, location=location,
            compensating_control=compensating_control, owner=owner or _actor_name(),
            expires_at=expires_at, status="pending",
        )
    except ValueError as exc:
        return _json({"error": str(exc)})
    store.record_activity(
        actor_type="agent", actor_name=_actor_name(), channel="mcp",
        action="request_waiver", target=location or fingerprint, status="pending_approval",
        summary=f"Submitted pending waiver {rec['id']} for human review: {reason[:120]}",
        details={"waiver_id": rec["id"], "fingerprint": fingerprint},
    )
    return _json({"waiver": rec, "human_approval_required": True})


@mcp.tool()
def list_waivers() -> str:
    """List cryptographic waivers and their human approval / expiry status."""
    if _remote_base():
        return _json(_remote_request("GET", "/api/v1/waivers"))
    return _json({"waivers": _local_store().list_waivers()})


@mcp.tool()
def list_attestations() -> str:
    """List ML-DSA signed quarterly compliance attestations."""
    if _remote_base():
        return _json(_remote_request("GET", "/api/v1/attestations"))
    return _json({"attestations": _local_store().list_attestations(limit=25)})


@mcp.tool()
def verify_attestation(attestation_id: str, pinned_pubkey_hex: str = "") -> str:
    """Cryptographically verify a FIPS 204 ML-DSA signed compliance attestation by ID."""
    if _remote_base():
        aid = urllib.parse.quote(attestation_id, safe="")
        qs = f"?pubkey={urllib.parse.quote(pinned_pubkey_hex, safe='')}" if pinned_pubkey_hex else ""
        return _json(_remote_request("GET", f"/api/v1/attestations/{aid}/verify{qs}"))
    att = _local_store().get_attestation(attestation_id)
    if att is None:
        return _json({"error": f"Attestation {attestation_id!r} not found."})
    return _json(verify_attestation_record(att, pinned_pubkey_hex=pinned_pubkey_hex or None))


# ================================================================== STAGE 3: RUNTIME AGILITY, SHADOW TELEMETRY & CANARY
@mcp.tool()
def run_canary_rollout(target: str) -> str:
    """Execute the 6-profile PQC Canary Rollout interop matrix against a target host (e.g. 'cloudflare.com')
    to verify X25519MLKEM768 preference, MTU safety, legacy X25519 fallback, latency delta, and ML-DSA-65 cert sizing."""
    if _remote_base():
        return _json(_remote_request("POST", "/api/v1/canary/run", {"target": target}))
    store = _local_store()
    try:
        t = parse_target(target)
    except TargetError as exc:
        return _json({"error": str(exc)})
    if t.wildcard:
        return _json({"error": "Wildcard targets cannot be canary-tested directly."})
    if policy_err := _check_probe_policy(t.host):
        store.record_activity(
            actor_type="agent", actor_name=_actor_name(), channel="mcp",
            action="run_canary_rollout", target=target, status="blocked", summary=policy_err,
        )
        return _json({"error": policy_err})
    result = run_pqc_canary(t.host, t.port)
    run_meta = store.record_canary_run(result)
    store.record_activity(
        actor_type="agent", actor_name=_actor_name(), channel="mcp",
        action="run_canary_rollout", target=result["target"], status="ok",
        summary=f"Canary {result['verdict']}: {result['summary'][:180]}",
        details={"run_id": run_meta["id"], "verdict": result["verdict"]},
    )
    return _json({"run": run_meta, "canary": result})


@mcp.tool()
def list_runtime_flows(only_shadow: bool = False) -> str:
    """Inspect passive K8s/VPC runtime TLS handshake telemetry and uncover shadow cryptography."""
    if _remote_base():
        q = "true" if only_shadow else "false"
        return _json(_remote_request("GET", f"/api/v1/runtime/flows?only_shadow={q}"))
    store = _local_store()
    all_flows = store.list_runtime_flows(limit=200, only_shadow=False)
    flows = [f for f in all_flows if f["shadow"]] if only_shadow else all_flows[:50]
    return _json({
        "flows": flows,
        "summary": {
            "total": len(all_flows),
            "shadow": sum(1 for f in all_flows if f["shadow"]),
            "pqc_hybrid": sum(1 for f in all_flows if f["pqc_status"] == "PQC_HYBRID"),
            "classical_hndl": sum(1 for f in all_flows if f["pqc_status"] == "CLASSICAL_HNDL"),
            "deprecated_draft": sum(1 for f in all_flows if f["pqc_status"] == "DEPRECATED_DRAFT"),
            "tls12_legacy": sum(1 for f in all_flows if f["pqc_status"] == "TLS12_LEGACY"),
        },
    })


@mcp.tool()
def ingest_runtime_flow(
    src_workload: str,
    dst_host: str = "",
    dst_port: int = 443,
    tls_version: str = "TLSv1.3",
    negotiated_group: str = "",
    cipher: str = "",
    handshake_hex: str = "",
) -> str:
    """Ingest a passive runtime TLS flow (or raw RFC 8446 ClientHello/ServerHello handshake_hex) for shadow-crypto correlation."""
    if _remote_base():
        payload = {
            "src_workload": src_workload, "dst_host": dst_host, "dst_port": dst_port,
            "tls_version": tls_version, "negotiated_group": negotiated_group,
            "cipher": cipher, "handshake_hex": handshake_hex,
        }
        return _json(_remote_request("POST", "/api/v1/runtime/flows", payload))
    store = _local_store()
    parsed: dict = {}
    if handshake_hex.strip():
        try:
            parsed = parse_tls_handshake(bytes.fromhex(handshake_hex.strip()))
        except (ValueError, TLSParseError) as exc:
            return _json({"error": f"Invalid handshake_hex: {exc}"})
    sni = parsed.get("sni") or ""
    host = (dst_host or sni).strip()
    if not host:
        return _json({"error": "Provide dst_host or a TLS ClientHello containing SNI."})
    tver = parsed.get("tls_version") or tls_version
    grp = negotiated_group or parsed.get("negotiated_group") or (parsed.get("supported_groups")[0] if parsed.get("supported_groups") else "X25519")
    cip = cipher or parsed.get("selected_cipher") or (parsed.get("ciphers")[0] if parsed.get("ciphers") else "TLS_AES_128_GCM_SHA256")
    status, cnsa = classify_runtime_flow(tver, grp, cip)
    if parsed.get("pqc_status") and not negotiated_group:
        status = parsed["pqc_status"]
    shadow = correlate_shadow_status(host, store.known_inventory_hosts())
    rec = store.record_runtime_flow(
        src_workload=src_workload, dst_host=host, dst_port=dst_port, protocol="tls",
        tls_version=tver, negotiated_group=grp, cipher=cip, sni=sni or host,
        pqc_status=status, symmetric_cnsa2=cnsa, shadow=shadow,
        record_bytes=int(parsed.get("record_bytes") or 0),
    )
    store.record_activity(
        actor_type="agent", actor_name=_actor_name(), channel="mcp",
        action="ingest_runtime_flow", target=f"{host}:{dst_port}", status="ok",
        summary=f"Ingested {status} flow from {src_workload} ({'SHADOW' if shadow else 'tracked'})",
    )
    return _json({"flow": rec})


@mcp.tool()
def list_agility_policies() -> str:
    """List managed hybrid crypto-agility policies (e.g. pii-15y, payments-cnsa2) and recent re-encryption jobs."""
    if _remote_base():
        return _json(_remote_request("GET", "/api/v1/agility/policies"))
    svc = ManagedAgilityService(_local_store())
    return _json({
        "policies": svc.store.list_agility_policies(),
        "reencrypt_jobs": svc.store.list_reencrypt_jobs(limit=20),
    })


@mcp.tool()
def agility_encrypt(policy: str, plaintext: str) -> str:
    """Encrypt a UTF-8 record under a named hybrid ML-KEM + AES-256-GCM policy."""
    if _remote_base():
        return _json(_remote_request("POST", "/api/v1/agility/encrypt", {"policy": policy, "plaintext": plaintext}))
    svc = ManagedAgilityService(_local_store())
    try:
        res = svc.encrypt(policy, plaintext.encode("utf-8"))
    except Exception as exc:  # noqa: BLE001
        return _json({"error": str(exc)})
    return _json(res)


@mcp.tool()
def agility_rotate_policy(policy: str, new_kem_alg: str = "") -> str:
    """Atomically rotate a crypto-agility policy's active key_id and optionally upgrade KEM (e.g. 'ML-KEM-1024') with zero downtime."""
    if _remote_base():
        p = urllib.parse.quote(policy, safe="")
        body = {"kem_alg": new_kem_alg} if new_kem_alg else {}
        return _json(_remote_request("POST", f"/api/v1/agility/policies/{p}/rotate", body))
    store = _local_store()
    svc = ManagedAgilityService(store)
    try:
        pol = svc.rotate_policy(policy, new_kem_alg=new_kem_alg or None)
    except Exception as exc:  # noqa: BLE001
        return _json({"error": str(exc)})
    store.record_activity(
        actor_type="agent", actor_name=_actor_name(), channel="mcp",
        action="agility_rotate_policy", target=pol["name"], status="ok",
        summary=f"Rotated policy {pol['name']} -> {pol['active_key_id']} ({pol['kem_alg']})",
    )
    return _json({"policy": pol})


@mcp.tool()
def agility_reencrypt_batch(policy: str, envelopes: list[str]) -> str:
    """Upgrade stale encrypted envelopes in batch to the policy's active key_id & ML-KEM parameter set with zero downtime."""
    if _remote_base():
        return _json(_remote_request("POST", "/api/v1/agility/reencrypt-batch", {
            "policy": policy, "envelopes": envelopes,
        }))
    store = _local_store()
    svc = ManagedAgilityService(store)
    try:
        res = svc.reencrypt_batch(policy, envelopes)
    except Exception as exc:  # noqa: BLE001
        return _json({"error": str(exc)})
    job = res["job"]
    store.record_activity(
        actor_type="agent", actor_name=_actor_name(), channel="mcp",
        action="agility_reencrypt_batch", target=policy, status="ok",
        summary=f"Re-encryption {job['id']}: {job['upgraded']} upgraded, {job['already_current']} current, {job['failed']} failed",
    )
    return _json(res)


# ================================================================== STAGE 6: PKI LAB, ROI SIMULATOR & GITHUB PR BOT
@mcp.tool()
def run_pki_stress_test_lab(domain: str = "pqc-lab.internal", algorithm: str = "ML-DSA-65", chain_depth: int = 3) -> str:
    """Generate a real FIPS 204 ML-DSA X.509 certificate chain and run a live full-PQC TLS 1.3 handshake stress test."""
    if _remote_base():
        return _json(_remote_request("POST", "/api/v1/pki/stress-test", {
            "domain": domain, "algorithm": algorithm, "chain_depth": chain_depth, "run_live_handshake": True,
        }))
    try:
        res = run_pki_stress_test(domain=domain, algorithm=algorithm, chain_depth=chain_depth, run_live_handshake=True)
    except Exception as exc:  # noqa: BLE001
        return _json({"error": str(exc)})
    _local_store().record_activity(
        actor_type="agent", actor_name=_actor_name(), channel="mcp",
        action="pki_stress_test", target=res["domain"], status="ok",
        summary=f"PKI lab {res['algorithm']} ({res['sizing']['presented_wire_bytes']} B presented)",
    )
    return _json(res)


@mcp.tool()
def simulate_pqc_roadmap(crqc_year: int = 2035, eng_day_rate: int = 1200, team_size: int = 3) -> str:
    """Simulate Mosca HNDL exposure, engineering sprints, budget ($), and 3-wave PQC migration roadmap."""
    if _remote_base():
        return _json(_remote_request(
            "GET", f"/api/v1/roadmap/simulate?crqc_year={int(crqc_year)}&eng_day_rate={int(eng_day_rate)}&team_size={int(team_size)}"
        ))
    return _json(simulate_migration_roadmap(_local_store(), crqc_year=crqc_year, eng_day_rate=eng_day_rate, team_size=team_size))


@mcp.tool()
def plan_github_remediation_pr(repo: str, base_branch: str = "main", execute: bool = False) -> str:
    """Compute Before -> After compliance score delta and generate (or open if execute=True) a GitHub PQC remediation PR."""
    if _remote_base():
        return _json(_remote_request("POST", "/api/v1/integrations/github/pr", {
            "repo": repo, "base_branch": base_branch, "execute": execute,
        }))
    try:
        plan = build_remediation_pr_plan(_local_store(), repo=repo, base_branch=base_branch)
        out = open_github_pull_request(plan, execute=execute)
    except Exception as exc:  # noqa: BLE001
        return _json({"error": str(exc)})
    return _json(out)


# ================================================================== MCP RESOURCES (ATTACHABLE LIVE CONTEXT)
@mcp.resource("pqc://compliance/posture")
def resource_compliance_posture() -> str:
    """Live regulatory compliance posture JSON across NIST IR 8547, CNSA 2.0, EU DORA & PCI/HIPAA."""
    return get_compliance_posture()


@mcp.resource("pqc://compliance/report")
def resource_compliance_report() -> str:
    """Executive Board Compliance Report in Markdown."""
    if _remote_base():
        return str(_remote_request("GET", "/api/v1/compliance/report", accept_text=True))
    return render_board_report_markdown(evaluate_compliance(_local_store()))


@mcp.resource("pqc://agility/policies")
def resource_agility_policies() -> str:
    """Managed hybrid crypto-agility policies & active key versions."""
    return list_agility_policies()


@mcp.resource("pqc://runtime/shadow-flows")
def resource_shadow_flows() -> str:
    """Passive runtime shadow-crypto TLS flows not found in scanned repos."""
    return list_runtime_flows(only_shadow=True)


@mcp.resource("pqc://activity/recent")
def resource_recent_activity() -> str:
    """Recent unified Human + AI Agent Control Plane activity feed."""
    if _remote_base():
        return _json(_remote_request("GET", "/api/v1/activity"))
    return _json({"events": _local_store().list_activity(limit=30)})


if __name__ == "__main__":
    mcp.run()
