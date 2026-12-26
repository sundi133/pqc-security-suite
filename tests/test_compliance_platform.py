"""Tests for Stage 2 — Continuous PQC Compliance Platform ("Vanta for PQC"):
SQLite persistence, multi-framework controls (NIST IR 8547, CNSA 2.0, EU DORA, PCI/HIPAA),
waiver governance lifecycle, Third-Party Vendor PQC Graph, and ML-DSA signed attestations."""
from starlette.testclient import TestClient

from src.platform.frameworks import (
    create_signed_attestation,
    evaluate_compliance,
    render_board_report_markdown,
    verify_attestation_record,
)
from src.platform.store import PlatformStore
from src.web import app as web_mod


def test_store_waivers_lifecycle_and_auto_expiry(tmp_path):
    store = PlatformStore(tmp_path / "pqc.db")
    w1 = store.create_waiver(
        fingerprint="fp-active-01", algorithm="RSA", location="tests/k.py:4",
        reason="Test fixture keygen", owner="eng@acme.com", expires_at="2099-01-01",
    )
    assert w1["effective_status"] == "pending"
    approved = store.update_waiver_status(w1["id"], "approved", reviewer="ciso@acme.com")
    assert approved["effective_status"] == "approved" and approved["reviewer"] == "ciso@acme.com"
    assert "fp-active-01" in store.active_waiver_fingerprints()

    # Expired waiver is automatically marked expired and dropped from active fingerprints
    w2 = store.create_waiver(
        fingerprint="fp-expired-02", reason="Temporary waiver", expires_at="2020-01-01", status="approved",
    )
    assert w2["effective_status"] == "expired"
    assert "fp-expired-02" not in store.active_waiver_fingerprints()


def test_vendor_graph_seeding_linking_and_probing(tmp_path, monkeypatch):
    store = PlatformStore(tmp_path / "pqc.db")
    vendors = store.list_vendors()
    assert len(vendors) >= 15
    assert any(v["vendor_id"] == "supabase" for v in vendors)

    # Linking outbound hosts from a repo attaches known vendors & registers unknown ones
    linked = store.link_outbound_vendors("billing-svc", ["abc.supabase.co", "api.stripe.com", "custom.partner.io"])
    assert linked == 3
    supa = store.get_vendor("supabase")
    assert "billing-svc" in supa["discovered_in_repos"] and "abc.supabase.co" in supa["referenced_hosts"]
    custom = store.get_vendor("host-custom-partner-io")
    assert custom is not None and custom["discovered_in_repos"] == ["billing-svc"]

    # API probe updates vendor status
    app = web_mod.create_app(tmp_path / "pqc.db")
    client = TestClient(app)
    monkeypatch.delenv("PQC_WEB_API_KEY", raising=False)
    monkeypatch.setattr(web_mod, "_check_probe_policy", lambda host, *_a: None)
    monkeypatch.setattr(web_mod, "probe_endpoint_pqc", lambda *a, **kw: {
        "target": "api.stripe.com:443", "protocol": "tls", "verdict": "PQC_HYBRID_READY",
        "key_exchange": "X25519MLKEM768", "cipher": "TLS_AES_256_GCM_SHA384",
        "symmetric_cnsa2_compliant": True, "remediation": "ok",
    })
    r = client.post("/api/v1/vendors/stripe/probe")
    assert r.status_code == 200
    assert r.json()["vendor"]["last_grade"] == "A"
    assert r.json()["vendor"]["last_verdict"] == "PQC_HYBRID_READY"


def test_multi_framework_compliance_and_signed_attestations(tmp_path, monkeypatch):
    repo = tmp_path / "svc"
    repo.mkdir()
    (repo / "app.py").write_text(
        'from cryptography.hazmat.primitives.asymmetric import rsa\n'
        'API = "https://api.stripe.com/v1/charges"\n'
        'rsa.generate_private_key(65537, 2048)\n'
    )
    app = web_mod.create_app(tmp_path / "pqc.db")
    client = TestClient(app)
    monkeypatch.delenv("PQC_WEB_API_KEY", raising=False)
    monkeypatch.setenv("PQC_WEB_SCAN_ROOT", str(repo))
    monkeypatch.setattr(web_mod, "_check_probe_policy", lambda host, *_a: None)
    monkeypatch.setattr(web_mod, "probe_endpoint_pqc", lambda *a, **kw: {
        "target": "api.acme.com:443", "protocol": "tls", "verdict": "PQC_HYBRID_READY",
        "key_exchange": "X25519MLKEM768", "cipher": "TLS_AES_256_GCM_SHA384",
        "symmetric_cnsa2_compliant": True, "remediation": "ok",
    })

    # 1. Scan repo (persisted + links stripe in vendor graph)
    sr = client.post("/api/v1/scan", json={})
    assert sr.status_code == 200
    fp = next(p["value"] for p in sr.json()["cbom"]["components"][0]["properties"] if p["name"] == "pqc:fingerprint")

    # 2. Probe and save monitored endpoint
    pr = client.post("/api/v1/probe", json={"target": "api.acme.com", "save": True})
    assert pr.status_code == 200

    # 3. Check 4 regulatory frameworks
    cr = client.get("/api/v1/compliance")
    assert cr.status_code == 200
    data = cr.json()
    fw_ids = [f["id"] for f in data["frameworks"]]
    assert fw_ids == ["nist-ir-8547", "cnsa-2.0", "eu-dora", "pci-hipaa"]
    assert data["overview"]["repos_monitored"] == 1
    assert data["overview"]["endpoints_monitored"] == 1
    assert data["overview"]["vendors_referenced"] >= 1

    # 4. Approve a waiver for the RSA finding -> active_vulnerable drops to 0
    wr = client.post("/api/v1/waivers", json={"fingerprint": fp, "reason": "Scheduled Q3 cutover", "expires_at": "2099-01-01"})
    assert wr.status_code == 201
    wid = wr.json()["waiver"]["id"]
    assert client.patch(f"/api/v1/waivers/{wid}", json={"status": "approved", "reviewer": "sec@acme.com"}).status_code == 200
    cr2 = client.get("/api/v1/compliance").json()
    assert cr2["overview"]["waived_assets"] == 1 and cr2["overview"]["active_vulnerable"] == 0

    # 5. Board report markdown download
    rep = client.get("/api/v1/compliance/report?org=AcmeCorp")
    assert rep.status_code == 200 and "AcmeCorp" in rep.text and "EU DORA" in rep.text

    # 6. Issue and cryptographically verify ML-DSA signed quarterly attestation
    ar = client.post("/api/v1/attestations", json={"org_name": "AcmeCorp", "period": "2026-Q4"})
    assert ar.status_code == 201
    att = ar.json()["attestation"]
    assert att["signature_alg"] == "ML-DSA-65"
    vr = client.get(f"/api/v1/attestations/{att['id']}/verify")
    assert vr.status_code == 200 and vr.json()["valid"] is True

    # Tampering with payload invalidates ML-DSA signature
    tampered = {**att, "payload": {**att["payload"], "overall_compliance_pct": 100.0}}
    assert verify_attestation_record(tampered)["valid"] is False
