"""Stage 6 tests: All 5 10x Breakthroughs:
  1. Public Verifiable PQC Trust Center & Embeddable SVG Badge
  2. Live PQC PKI & FIPS 204 ML-DSA Certificate Stress-Test Lab (real OpenSSL 3.5 chain + full-PQC TLS 1.3 handshake)
  3. Binary (ELF), JAR, OCI Container Image (.tar) & Data-at-Rest Crypto Scanner
  4. Zero-Touch GitHub PR Automation Engine & HMAC Webhook Receiver
  5. ML-DSA Signed Auditor Evidence Pack (.zip) + Migration ROI & Sprint Simulator
"""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import io
import json
import tarfile
import zipfile

from starlette.testclient import TestClient

from src.cbom.binary_scanner import scan_artifact_bytes
from src.mcp import pqc_mcp_server as mcp_srv
from src.platform.evidence_pack import verify_evidence_pack_zip
from src.web import app as web_mod


def _make_fake_jar() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\nImplementation-Title: BouncyCastle\nImplementation-Version: 1.70\n")
        zf.writestr("com/acme/Crypto.class", b"\xca\xfe\xba\xbe...RSA/ECB/PKCS1Padding...SHA256withRSA...ML-KEM-768")
    return buf.getvalue()


def _make_fake_oci_tar() -> bytes:
    layer_buf = io.BytesIO()
    with tarfile.open(fileobj=layer_buf, mode="w") as ltf:
        os_rel = b'PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\n'
        info = tarfile.TarInfo("etc/os-release")
        info.size = len(os_rel)
        ltf.addfile(info, io.BytesIO(os_rel))

        elf = b"\x7fELF\x02\x01\x01\x00...OpenSSL 3.0.13 30 Jan 2024...RSA_public_encrypt...DES_ecb_encrypt"
        binfo = tarfile.TarInfo("usr/bin/legacy-daemon")
        binfo.size = len(elf)
        ltf.addfile(binfo, io.BytesIO(elf))
    layer_bytes = layer_buf.getvalue()

    img_buf = io.BytesIO()
    with tarfile.open(fileobj=img_buf, mode="w") as tf:
        manifest = json.dumps([{"Layers": ["layer0.tar"]}]).encode("utf-8")
        mi = tarfile.TarInfo("manifest.json")
        mi.size = len(manifest)
        tf.addfile(mi, io.BytesIO(manifest))

        li = tarfile.TarInfo("layer0.tar")
        li.size = len(layer_bytes)
        tf.addfile(li, io.BytesIO(layer_bytes))
    return img_buf.getvalue()


# ------------------------------------------------------------------ 1. Public PQC Trust Center & SVG Badge
def test_trust_center_html_svg_and_live_mldsa_verify(tmp_path, monkeypatch):
    monkeypatch.delenv("PQC_WEB_API_KEY", raising=False)
    monkeypatch.delenv("PQC_RBAC_KEYS", raising=False)
    monkeypatch.setenv("PQC_TRUST_PUBLIC", "true")

    client = TestClient(web_mod.create_app(db_path=tmp_path / "trust.db"))

    # Sign an attestation so Trust Center displays ML-DSA Verified status
    att = client.post("/api/v1/attestations", json={"org_name": "Acme Bank"}).json()["attestation"]
    assert att["signature_alg"].startswith("ML-DSA")

    summary = client.get("/api/v1/trust").json()
    assert summary["org_name"] == "Acme Bank"
    assert summary["ml_dsa_attested"] is True
    assert summary["latest_attestation"]["id"] == att["id"]

    # Live public ML-DSA verification endpoint
    ver = client.get("/api/v1/trust/verify").json()
    assert ver["valid"] is True

    # Public HTML page (100% air-gap, zero CDN links)
    page = client.get("/trust")
    assert page.status_code == 200
    assert "Acme Bank" in page.text
    assert "Verify ML-DSA Signature" in page.text
    assert "cdn.jsdelivr" not in page.text

    # Embeddable SVG Trust Badge
    svg = client.get("/trust/badge.svg")
    assert svg.status_code == 200
    assert "image/svg+xml" in svg.headers["content-type"]
    assert "<svg" in svg.text
    assert "PQC Verified" in svg.text


# ------------------------------------------------------------------ 2. Live PQC PKI & ML-DSA Cert Lab
def test_live_pki_mldsa_chain_and_full_pqc_tls13_handshake(tmp_path, monkeypatch):
    monkeypatch.delenv("PQC_WEB_API_KEY", raising=False)
    monkeypatch.delenv("PQC_RBAC_KEYS", raising=False)

    client = TestClient(web_mod.create_app(db_path=tmp_path / "pki.db"))
    r = client.post("/api/v1/pki/stress-test", json={
        "domain": "api.pqc-lab.internal",
        "algorithm": "ML-DSA-65",
        "chain_depth": 3,
        "run_live_handshake": True,
    })
    assert r.status_code == 200
    data = r.json()
    assert data["algorithm"] == "ML-DSA-65"
    assert data["chain_verified_openssl"] is True
    assert data["sizing"]["presented_wire_bytes"] > 9000
    assert data["sizing"]["mtu_1460_segments"] >= 7
    assert "BEGIN CERTIFICATE" in data["bundle"]["leaf_pem"]
    assert "BEGIN CERTIFICATE" in data["bundle"]["intermediate_pem"]
    assert "BEGIN CERTIFICATE" in data["bundle"]["root_pem"]

    # Real OpenSSL 3.5 loopback full-PQC TLS 1.3 handshake (X25519MLKEM768 + ML-DSA-65 cert!)
    hs = data["live_full_pqc_handshake"]
    assert hs["executed"] is True
    assert hs["connected"] is True
    assert hs["verified_chain"] is True
    assert "MLKEM" in hs["negotiated_group"].upper()


# ------------------------------------------------------------------ 3. Binary, JAR, OCI & Data-at-Rest Scanner
def test_binary_jar_oci_and_data_at_rest_scanning(tmp_path, monkeypatch):
    monkeypatch.delenv("PQC_WEB_API_KEY", raising=False)
    monkeypatch.delenv("PQC_RBAC_KEYS", raising=False)

    # Direct JAR scan
    jar_res = scan_artifact_bytes(_make_fake_jar(), "payments-service.jar")
    assert jar_res["artifact_kind"] == "jvm-or-archive"
    jar_algs = {f["algorithm"] for f in jar_res["findings"]}
    assert "BouncyCastle-1.70" in jar_algs
    assert "RSA" in jar_algs
    assert "ML-KEM-768" in jar_algs
    assert jar_res["schema_valid"] is True

    # Direct OCI container image (.tar) scan
    oci_res = scan_artifact_bytes(_make_fake_oci_tar(), "legacy-app.tar")
    assert oci_res["artifact_kind"] == "oci-image"
    oci_algs = {f["algorithm"] for f in oci_res["findings"]}
    assert any("Debian GNU/Linux 12" in a for a in oci_algs)
    assert "OpenSSL-3.0.13" in oci_algs
    assert "RSA" in oci_algs
    assert "DES" in oci_algs

    # Data-at-rest SQL/IaC scan via multipart REST API
    client = TestClient(web_mod.create_app(db_path=tmp_path / "art.db"))
    sql_bytes = b"SELECT pgp_pub_encrypt(ssn, dearmor(pubkey)) FROM patients;\n"
    resp = client.post("/api/v1/scan/artifact?save=true", files={"file": ("migrate.sql", sql_bytes, "text/plain")})
    assert resp.status_code == 200
    body = resp.json()
    assert body["artifact_kind"] == "data-at-rest-config"
    assert body["vulnerable_count"] >= 1
    assert body["findings"][0]["exposure"] == "data_at_rest"


# ------------------------------------------------------------------ 4. Zero-Touch GitHub PR Bot & Webhook
def test_github_pr_bot_and_hmac_webhook(tmp_path, monkeypatch):
    monkeypatch.delenv("PQC_WEB_API_KEY", raising=False)
    monkeypatch.delenv("PQC_RBAC_KEYS", raising=False)
    monkeypatch.setenv("PQC_GITHUB_WEBHOOK_SECRET", "gh-secret-2026")

    client = TestClient(web_mod.create_app(db_path=tmp_path / "gh.db"))

    # Dry-run remediation PR plan with compliance score delta
    pr = client.post("/api/v1/integrations/github/pr", json={
        "repo": "acme/payments",
        "base_branch": "main",
        "execute": False,
    })
    assert pr.status_code == 200
    data = pr.json()
    assert data["mode"] == "dry_run"
    assert data["plan"]["repo"] == "acme/payments"
    assert "Compliance Impact" in data["plan"]["body_markdown"]
    assert data["plan"]["compliance_delta"]["score_delta_pct"] >= 0

    # GitHub webhook rejects bad HMAC signature with 401
    payload = json.dumps({"action": "opened", "pull_request": {"number": 42}, "repository": {"full_name": "acme/payments"}, "sender": {"login": "octocat"}}).encode()
    assert client.post("/api/v1/integrations/github/webhook", content=payload, headers={"X-GitHub-Event": "pull_request", "X-Hub-Signature-256": "sha256=bad"}).status_code == 401

    # Valid HMAC signature succeeds & logs activity
    sig = "sha256=" + hmac.new(b"gh-secret-2026", payload, hashlib.sha256).hexdigest()
    ok = client.post("/api/v1/integrations/github/webhook", content=payload, headers={"X-GitHub-Event": "pull_request", "X-Hub-Signature-256": sig})
    assert ok.status_code == 200
    assert ok.json()["accepted"] is True
    assert ok.json()["repository"] == "acme/payments"


# ------------------------------------------------------------------ 5. Auditor Evidence Pack (.zip) & ROI Simulator
def test_auditor_evidence_pack_zip_and_roi_simulator(tmp_path, monkeypatch):
    monkeypatch.delenv("PQC_WEB_API_KEY", raising=False)
    monkeypatch.delenv("PQC_RBAC_KEYS", raising=False)

    client = TestClient(web_mod.create_app(db_path=tmp_path / "ev.db"))

    # ROI & Sprint simulator responds across different CRQC horizons
    sim_30 = client.get("/api/v1/roadmap/simulate?crqc_year=2030&eng_day_rate=1500&team_size=4").json()
    assert sim_30["assumptions"]["crqc_year"] == 2030
    assert sim_30["estimated_budget_usd"] > 0
    assert len(sim_30["waves"]) == 3

    # Download ML-DSA signed Auditor Evidence Pack (.zip) and verify every hash + signature offline
    zresp = client.get("/api/v1/compliance/evidence-pack.zip?org=Acme+Corp")
    assert zresp.status_code == 200
    assert "application/zip" in zresp.headers["content-type"]

    ver = verify_evidence_pack_zip(zresp.content)
    assert ver["valid"] is True
    assert ver["organization"] == "Acme Corp"
    assert ver["artifacts_checked"] >= 10

    # Tampering with any file inside the zip MUST fail verification
    tampered = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(zresp.content), "r") as zin, zipfile.ZipFile(tampered, "w") as zout:
        for item in zin.infolist():
            content = zin.read(item.filename)
            if item.filename == "BOARD-REPORT.md":
                content += b"\nTAMPERED"
            zout.writestr(item.filename, content)
    ver_bad = verify_evidence_pack_zip(tampered.getvalue())
    assert ver_bad["valid"] is False
    assert any("SHA-256 mismatch" in p for p in ver_bad["problems"])

    # Verify new Stage 6 MCP tools are registered
    mcp_tools = {t.name for t in asyncio.run(mcp_srv.mcp.list_tools())}
    assert {"run_pki_stress_test_lab", "simulate_pqc_roadmap", "plan_github_remediation_pr"}.issubset(mcp_tools)
