"""Stage 4 tests: Unified Human + AI Agent Control Plane (MCP Stages 1-3, OpenAPI 3.1, llms.txt,
human-in-the-loop waiver guardrails, shared activity audit trail, and remote MCP mode)."""
from __future__ import annotations

import asyncio
import json

from starlette.testclient import TestClient

from src.mcp import pqc_mcp_server as mcp_srv
from src.runtime.shadow_sensor import build_tls_client_hello
from src.web import app as web_mod


def test_mcp_exposes_stage2_and_stage3_tools_and_resources():
    tool_names = {t.name for t in asyncio.run(mcp_srv.mcp.list_tools())}
    expected = {
        "start_audit", "discover", "propose_fix", "finalize",
        "get_compliance_posture", "list_vendors", "probe_vendor",
        "request_waiver", "list_waivers", "list_attestations", "verify_attestation",
        "run_canary_rollout", "list_runtime_flows", "ingest_runtime_flow",
        "list_agility_policies", "agility_encrypt", "agility_rotate_policy", "agility_reencrypt_batch",
    }
    assert expected.issubset(tool_names)

    res_uris = {str(r.uri) for r in asyncio.run(mcp_srv.mcp.list_resources())}
    assert {
        "pqc://compliance/posture",
        "pqc://compliance/report",
        "pqc://agility/policies",
        "pqc://runtime/shadow-flows",
        "pqc://activity/recent",
    }.issubset(res_uris)


def test_shared_human_agent_loop_local_db(tmp_path, monkeypatch):
    """Agent uses MCP tools directly; Human interacts via Control Plane Web API on the SAME SQLite DB."""
    db_path = tmp_path / "shared.db"
    monkeypatch.setenv("PQC_DB_PATH", str(db_path))
    monkeypatch.delenv("PQC_CONTROL_PLANE_URL", raising=False)
    monkeypatch.delenv("PQC_WEB_API_KEY", raising=False)
    monkeypatch.delenv("PQC_WEB_ALLOW_PRIVATE", raising=False)
    monkeypatch.setenv("PQC_MCP_ACTOR_NAME", "cursor-pqc-agent")

    app = web_mod.create_app(db_path=db_path)
    client = TestClient(app)

    # 1. Agent submits waiver via MCP -> MUST be 'pending' (human approval required)
    w_res = json.loads(mcp_srv.request_waiver(
        fingerprint="fp-legacy-sdk-123",
        reason="Third-party ERP SDK lacks ML-KEM until Q3",
        algorithm="RSA-2048",
        location="billing/erp_client.py:42",
        expires_at="2027-06-30",
    ))
    assert w_res["human_approval_required"] is True
    assert w_res["waiver"]["status"] == "pending"
    wid = w_res["waiver"]["id"]

    # Human immediately sees the agent's pending waiver AND audit event in the Control Plane!
    waivers_ui = client.get("/api/v1/waivers").json()["waivers"]
    assert any(w["id"] == wid and w["effective_status"] == "pending" for w in waivers_ui)

    act_before = client.get("/api/v1/activity?actor_type=agent").json()
    assert act_before["summary"]["pending_approval"] >= 1
    assert any(e["actor_name"] == "cursor-pqc-agent" and e["action"] == "request_waiver" for e in act_before["events"])

    # 2. Agent CANNOT self-approve even via REST API (human-in-the-loop guardrail -> 403)
    self_approve = client.patch(
        f"/api/v1/waivers/{wid}",
        json={"status": "approved"},
        headers={"X-Actor-Type": "agent", "X-Actor-Name": "cursor-pqc-agent"},
    )
    assert self_approve.status_code == 403

    # 3. Human approves waiver via Control Plane API -> Agent immediately sees approved status via MCP
    approved = client.patch(
        f"/api/v1/waivers/{wid}",
        json={"status": "approved", "reviewer": "ciso@acme.test"},
    )
    assert approved.status_code == 200
    assert approved.json()["waiver"]["effective_status"] == "approved"

    mcp_waivers = json.loads(mcp_srv.list_waivers())["waivers"]
    assert any(w["id"] == wid and w["effective_status"] == "approved" for w in mcp_waivers)

    # 4. Agent runs canary rollout via MCP (SSRF blocks loopback, mocked external host succeeds & persists)
    blocked = json.loads(mcp_srv.run_canary_rollout("127.0.0.1:443"))
    assert "error" in blocked

    monkeypatch.setattr(
        mcp_srv,
        "run_pqc_canary",
        lambda host, port: {
            "target": f"{host}:{port}", "verdict": "ROLLOUT_GO", "summary": "hybrid ready",
            "latency": {"hybrid_ms": 38.0, "classical_ms": 32.0, "overhead_ms": 6.0},
            "certificate_sizing": {"cert_count": 2, "chain_der_bytes": 2200, "ml_dsa_65_projected_bytes": 12722, "middlebox_size_risk": "medium"},
            "profiles": [],
        },
    )
    cn = json.loads(mcp_srv.run_canary_rollout("edge.acme.test"))
    assert cn["canary"]["verdict"] == "ROLLOUT_GO"
    assert len(client.get("/api/v1/canary").json()["runs"]) == 1

    # 5. Agent uses Managed Crypto-Agility via MCP (encrypt -> rotate+upgrade -> batch re-encrypt)
    enc = json.loads(mcp_srv.agility_encrypt("pii-15y", "patient-record-42"))
    rot = json.loads(mcp_srv.agility_rotate_policy("pii-15y", "ML-KEM-1024"))
    assert rot["policy"]["kem_alg"] == "ML-KEM-1024"
    batch = json.loads(mcp_srv.agility_reencrypt_batch("pii-15y", [enc["envelope_json"]]))
    assert batch["job"]["upgraded"] == 1
    assert any(p["name"] == "pii-15y" and p["kem_alg"] == "ML-KEM-1024" for p in client.get("/api/v1/agility/policies").json()["policies"])

    # 6. Agent ingests raw RFC 8446 ClientHello via MCP -> shadow flow visible via MCP resource & Control Plane API
    ch_hex = build_tls_client_hello("shadow-partner.example", [0x001D], [0x1302], key_share_group=0x001D).hex()
    ing = json.loads(mcp_srv.ingest_runtime_flow("checkout/pod-1", handshake_hex=ch_hex))
    assert ing["flow"]["shadow"] is True
    assert ing["flow"]["pqc_status"] == "CLASSICAL_HNDL"

    shadow_res = json.loads(mcp_srv.resource_shadow_flows())
    assert shadow_res["summary"]["shadow"] == 1

    # 7. Human signs ML-DSA quarterly attestation -> Agent verifies it cryptographically via MCP
    att = client.post("/api/v1/attestations", json={"org_name": "Acme Corp"}).json()["attestation"]
    ver = json.loads(mcp_srv.verify_attestation(att["id"]))
    assert ver["valid"] is True

    # Unified activity trail includes both human and agent events
    all_act = client.get("/api/v1/activity").json()
    assert all_act["summary"]["agent"] >= 4
    assert all_act["summary"]["human"] >= 2


def test_discovery_endpoints_openapi_llms_and_mcp_manifest(tmp_path, monkeypatch):
    monkeypatch.delenv("PQC_WEB_API_KEY", raising=False)
    app = web_mod.create_app(db_path=tmp_path / "disc.db")
    client = TestClient(app)

    # /openapi.json
    oa = client.get("/openapi.json")
    assert oa.status_code == 200
    spec = oa.json()
    assert spec["openapi"] == "3.1.0"
    assert "/api/v1/compliance" in spec["paths"]
    assert "/api/v1/canary/run" in spec["paths"]
    assert "/api/v1/agility/reencrypt-batch" in spec["paths"]
    assert "/api/v1/activity" in spec["paths"]
    assert "BearerAuth" in spec["components"]["securitySchemes"]

    # /llms.txt
    llms = client.get("/llms.txt")
    assert llms.status_code == 200
    assert "pqc-security-suite" in llms.text
    assert "request_waiver" in llms.text
    assert "run_canary_rollout" in llms.text
    assert "X-Actor-Type: agent" in llms.text

    # /.well-known/mcp.json
    mf = client.get("/.well-known/mcp.json")
    assert mf.status_code == 200
    data = mf.json()
    assert data["name"] == "pqc-security-suite"
    assert len(data["tools"]) >= 24
    assert len(data["resources"]) >= 5

    # /api/v1/activity enforces API key when configured
    monkeypatch.setenv("PQC_WEB_API_KEY", "topsecret")
    assert client.get("/api/v1/activity").status_code == 401
    assert client.get("/api/v1/activity", headers={"Authorization": "Bearer topsecret"}).status_code == 200
    # Agent creating waiver via REST cannot bypass human approval even if sending status='approved'
    w = client.post(
        "/api/v1/waivers",
        json={"fingerprint": "fp-rest-agent", "reason": "needs migration", "status": "approved"},
        headers={"Authorization": "Bearer topsecret", "X-Actor-Type": "agent", "X-Actor-Name": "ci-bot"},
    )
    assert w.status_code == 201
    assert w.json()["waiver"]["status"] == "pending"


def test_mcp_remote_control_plane_mode(monkeypatch):
    """When PQC_CONTROL_PLANE_URL is set, MCP forwards Stage 2/3 tools over HTTP with agent attribution."""
    calls: list[tuple[str, str, dict | None]] = []

    def fake_remote(method, path, body=None, *, accept_text=False):
        calls.append((method, path, body))
        if accept_text:
            return "# Board Report"
        return {"ok": True, "path": path}

    monkeypatch.setenv("PQC_CONTROL_PLANE_URL", "https://pqc.example.com")
    monkeypatch.setattr(mcp_srv, "_remote_request", fake_remote)

    assert json.loads(mcp_srv.get_compliance_posture())["path"] == "/api/v1/compliance"
    assert json.loads(mcp_srv.request_waiver("fp1", "legacy"))["path"] == "/api/v1/waivers"
    assert json.loads(mcp_srv.run_canary_rollout("cloudflare.com"))["path"] == "/api/v1/canary/run"
    assert mcp_srv.resource_compliance_report() == "# Board Report"
    # Verify request_waiver always forces pending even in remote mode
    waiver_call = next(c for c in calls if c[1] == "/api/v1/waivers")
    assert waiver_call[2]["status"] == "pending"
