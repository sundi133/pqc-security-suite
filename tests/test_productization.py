"""Tests for productization features: strict CycloneDX 1.7 CBOM schema compliance,
.pqc.yaml policy/suppressions, encrypted ML-DSA prover keys, multi-cloud KMS/Vault
and PKCS#12/SSH disk discovery, and the Web Control Plane & REST API."""
import io
import json
import sys
import types
import zipfile
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID
from starlette.testclient import TestClient

from src.agents.artifacts import load_or_create_signing_key, verify_audit_pack
from src.agents.session import AuditSession
from src.cbom import cloud_k8s_scanner as cloud
from src.cbom.ast_scanner import CryptoFinding
from src.cbom.repo_scanner import scan_repository
from src.cbom.risk_and_bom import build_cyclonedx_1_7_cbom, fingerprint, validate_cyclonedx_cbom
from src.cbom.sarif import cbom_to_sarif, gate
from src.cbom.suppressions import apply_repo_policy
from src.web import app as web_mod


# --------------------------------------------------------------------------- strict CycloneDX 1.7 schema
def test_cyclonedx_1_7_schema_compliance_and_evidence(tmp_path):
    (tmp_path / "svc.py").write_text("from cryptography.hazmat.primitives.asymmetric import rsa\nrsa.generate_private_key(65537, 2048)\n")
    (tmp_path / "pq.py").write_text('import oqs\ns = oqs.Signature("ML-DSA-87")\n')
    findings, _ = scan_repository(tmp_path)
    cbom = build_cyclonedx_1_7_cbom(findings)
    assert validate_cyclonedx_cbom(cbom) == []
    for comp in cbom["components"]:
        ap = comp["cryptoProperties"]["algorithmProperties"]
        assert "algorithmFamily" not in ap, "non-standard field must live in properties, not algorithmProperties"
        assert "classicalSecurityLevel" in ap
        assert comp["evidence"]["occurrences"][0]["line"] == 2
    mldsa = next(c for c in cbom["components"] if c["name"] == "ML-DSA-87")
    assert mldsa["cryptoProperties"]["oid"] == "2.16.840.1.101.3.4.3.19"
    assert mldsa["cryptoProperties"]["algorithmProperties"]["parameterSetIdentifier"] == "87"

    # Validator catches non-standard fields
    bad = json.loads(json.dumps(cbom))
    bad["components"][0]["cryptoProperties"]["algorithmProperties"]["algorithmFamily"] = "RSA"
    assert any("non-standard algorithmProperties" in e for e in validate_cyclonedx_cbom(bad))


# --------------------------------------------------------------------------- .pqc.yaml policy & suppressions
def test_repo_policy_ttl_overrides_and_audited_suppressions(tmp_path):
    (tmp_path / "payments").mkdir()
    (tmp_path / "payments" / "k.py").write_text("from cryptography.hazmat.primitives.asymmetric import rsa\nrsa.generate_private_key(65537, 2048)\n")
    (tmp_path / "probes").mkdir()
    (tmp_path / "probes" / "jwt_test.py").write_text("from cryptography.hazmat.primitives.asymmetric import rsa\nrsa.generate_private_key(65537, 2048)\n")
    (tmp_path / "old.py").write_text("from cryptography.hazmat.primitives.asymmetric import rsa\nrsa.generate_private_key(65537, 2048)\n")
    (tmp_path / ".pqc.yaml").write_text(
        "data_ttl_overrides:\n"
        "  - path: 'payments/**'\n"
        "    data_ttl_years: 20\n"
        "suppressions:\n"
        "  - path: 'probes/**'\n"
        "    reason: 'DAST synthetic keygen probe'\n"
        "    reviewer: 'appsec@example.com'\n"
        "    expires: '2099-01-01'\n"
        "  - path: 'old.py'\n"
        "    reason: 'expired exception'\n"
        "    expires: '2020-01-01'\n"
    )
    findings, ledger = scan_repository(tmp_path)
    assert ledger["repo_policy"]["loaded"] is True
    assert ledger["repo_policy"]["ttl_overrides_applied"] == 1
    assert ledger["repo_policy"]["suppressed"] == 1
    assert ledger["repo_policy"]["expired_suppressions"] == 1

    by_loc = {f.location.split(":")[0]: f for f in findings}
    assert by_loc["payments/k.py"].data_ttl_years == 20
    assert by_loc["probes/jwt_test.py"].context.get("suppressed") is True
    assert not by_loc["old.py"].context.get("suppressed"), "expired suppression must re-open"

    cbom = build_cyclonedx_1_7_cbom(findings)
    sarif = cbom_to_sarif(cbom)
    sup_res = next(r for r in sarif["runs"][0]["results"] if r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "probes/jwt_test.py")
    assert sup_res["suppressions"][0]["justification"] == "DAST synthetic keygen probe"
    # CI gate excludes suppressed findings but still fails on active + expired ones
    failing = gate(cbom["components"], "P1-HIGH")
    failing_locs = {next(p["value"] for p in c["properties"] if p["name"] == "pqc:location").split(":")[0] for c in failing}
    assert "probes/jwt_test.py" not in failing_locs
    assert {"payments/k.py", "old.py"} <= failing_locs


def test_suppression_by_fingerprint():
    f = CryptoFinding("code", "a.py:10", "RSA", "pke", 0, evidence="rsa.generate_private_key(65537, 2048)")
    fp = fingerprint(f)
    stats = apply_repo_policy([f], {"suppressions": [{"fingerprint": fp, "reason": "approved waiver"}]}, today=date(2026, 6, 1))
    assert stats["suppressed"] == 1 and f.context["suppressed"] is True


# --------------------------------------------------------------------------- encrypted ML-DSA prover keys
def test_encrypted_signing_key_roundtrip_and_wrong_passphrase(tmp_path):
    key_path = tmp_path / "keys" / "prover.key"
    pk1, sk1, mode1 = load_or_create_signing_key(str(key_path), "ML-DSA-65", passphrase="correct-horse-battery")
    assert mode1 == "persistent-encrypted"
    raw = json.loads(key_path.read_text())
    assert raw["format"] == "pqc-key-v1" and raw["kdf"] == "scrypt"

    # Reload with same passphrase succeeds
    pk2, sk2, mode2 = load_or_create_signing_key(str(key_path), "ML-DSA-65", passphrase="correct-horse-battery")
    assert (pk2, sk2, mode2) == (pk1, sk1, "persistent-encrypted")

    # Missing passphrase rejected
    with pytest.raises(ValueError, match="PQC_SIGNING_KEY_PASSPHRASE"):
        load_or_create_signing_key(str(key_path), "ML-DSA-65", passphrase="")

    # Wrong passphrase fails AES-GCM tag check
    with pytest.raises(InvalidTag):
        load_or_create_signing_key(str(key_path), "ML-DSA-65", passphrase="wrong-password")


# --------------------------------------------------------------------------- multi-cloud KMS, Vault, PKCS#12 & SSH keys
def test_vault_transit_scanner_and_multicloud_iac(tmp_path, monkeypatch):
    # Mock Vault Transit HTTP API
    responses = {
        "/v1/transit/keys": {"data": {"keys": ["sign-rsa", "wrap-aes256", "legacy-aes128"]}},
        "/v1/transit/keys/sign-rsa": {"data": {"type": "rsa-2048"}},
        "/v1/transit/keys/wrap-aes256": {"data": {"type": "aes256-gcm96"}},
        "/v1/transit/keys/legacy-aes128": {"data": {"type": "aes128-gcm96"}},
    }

    class _FakeResp:
        def __init__(self, payload):
            self._b = json.dumps(payload).encode()

        def read(self):
            return self._b

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    monkeypatch.setattr("urllib.request.urlopen", lambda req, timeout=8.0: _FakeResp(responses[req.selector]))
    v_hits = cloud.scan_vault_transit("https://vault.internal:8200", "tok")
    by_alg = {f.algorithm: f.nist_quantum_level for f in v_hits}
    assert by_alg == {"Vault-RSA-2048": 0, "Vault-AES256-GCM96": 5, "AES-128-GCM": 0}

    # Multi-cloud Terraform IaC rules
    (tmp_path / "kms.tf").write_text(
        'resource "google_kms_crypto_key" "g" { version_template { algorithm = "RSA_SIGN_PSS_2048_SHA256" } }\n'
        'resource "azurerm_key_vault_key" "a" { key_type = "RSA-HSM" }\n'
        'resource "vault_transit_secret_backend_key" "v" {\n  type = "ecdsa-p256"\n}\n'
    )
    findings, _ = scan_repository(tmp_path)
    algs = {f.algorithm for f in findings}
    assert {"GCP-KMS-RSA_SIGN_PSS_2048_SHA256", "Azure-KV-RSA-HSM", "Vault-ecdsa-p256"} <= algs, algs


def test_pkcs12_and_openssh_key_disk_discovery(tmp_path):
    # Generate an unprotected PKCS#12 bundle
    key = rsa.generate_private_key(65537, 2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "app.internal")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(now).not_valid_after(now + timedelta(days=30)).sign(key, hashes.SHA256()))
    (tmp_path / "bundle.p12").write_bytes(pkcs12.serialize_key_and_certificates(b"app", key, cert, None, serialization.NoEncryption()))
    (tmp_path / "locked.pfx").write_bytes(b"not-decryptable-without-password")
    (tmp_path / "authorized_keys").write_text("ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQDummyKeyMaterial1234567890 user@host\n")
    (tmp_path / "id_ed25519").write_text("-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n")

    findings, _ = scan_repository(tmp_path)
    by_loc = {f.location.split(":")[0]: f.algorithm for f in findings}
    assert by_loc["bundle.p12"] == "RSA-2048"
    assert by_loc["locked.pfx"] == "PKCS12-Keystore"
    assert by_loc["authorized_keys"] == "SSH-ssh-rsa"
    assert by_loc["id_ed25519"] == "SSH-PRIVATE-KEY"


# --------------------------------------------------------------------------- Web Control Plane & REST API
def test_web_dashboard_health_and_auth(tmp_path, monkeypatch):
    client = TestClient(web_mod.create_app(tmp_path / "pqc.db"))
    r = client.get("/")
    assert r.status_code == 200 and "PQC Security Suite" in r.text
    h = client.get("/api/v1/health")
    assert h.status_code == 200 and h.json()["status"] == "ok"

    monkeypatch.setenv("PQC_WEB_API_KEY", "super-secret-token")
    assert client.post("/api/v1/probe", json={"target": "example.com"}).status_code == 401
    assert client.post("/api/v1/cbom/analyze", json={"bomFormat": "CycloneDX", "specVersion": "1.7",
                                                     "serialNumber": "urn:uuid:00000000-0000-0000-0000-000000000001",
                                                     "version": 1, "components": []},
                       headers={"Authorization": "Bearer super-secret-token"}).status_code == 200


def test_web_probe_ssrf_allowlist_and_grading(tmp_path, monkeypatch):
    client = TestClient(web_mod.create_app(tmp_path / "pqc.db"))
    monkeypatch.delenv("PQC_WEB_API_KEY", raising=False)
    monkeypatch.delenv("PQC_WEB_ALLOW_PRIVATE", raising=False)
    monkeypatch.delenv("PQC_WEB_ALLOWED_HOSTS", raising=False)

    # SSRF protection blocks loopback / RFC1918 / metadata IPs by default
    for private in ("127.0.0.1", "10.0.0.5", "169.254.169.254", "localhost"):
        r = client.post("/api/v1/probe", json={"target": private})
        assert r.status_code == 403 and "private" in r.json()["error"].lower() or "internal" in r.json()["error"].lower()

    # Mock probe for public host
    monkeypatch.setattr(web_mod, "_check_probe_policy", lambda host, *_a: None)
    monkeypatch.setattr(web_mod, "probe_endpoint_pqc", lambda *a, **kw: {
        "target": "example.com:443", "protocol": "tls", "verdict": "PQC_HYBRID_READY",
        "key_exchange": "X25519MLKEM768", "cipher": "TLS_AES_256_GCM_SHA384",
        "symmetric_cnsa2_compliant": True, "pq_groups_supported": ["X25519MLKEM768"],
        "remediation": "ok",
    })
    r = client.post("/api/v1/probe", json={"target": "https://example.com"})
    assert r.status_code == 200
    body = r.json()
    assert body["grade"]["letter"] == "A"
    assert body["probe"]["key_exchange"] == "X25519MLKEM768"
    assert web_mod.grade_endpoint({"verdict": "PQC_HYBRID_READY", "symmetric_cnsa2_compliant": False})["letter"] == "B"
    assert web_mod.grade_endpoint({"verdict": "ORIGIN_GAP"})["letter"] == "C"
    assert web_mod.grade_endpoint({"verdict": "CLASSICAL_ONLY_FALLBACK"})["letter"] == "D"
    assert web_mod.grade_endpoint({"verdict": "TLS12_ONLY_NO_PQC"})["letter"] == "F"


def test_web_scan_cbom_analyze_and_verify_pack(tmp_path, monkeypatch):
    client = TestClient(web_mod.create_app(tmp_path / "pqc.db"))
    monkeypatch.delenv("PQC_WEB_API_KEY", raising=False)
    monkeypatch.delenv("PQC_WEB_SCAN_ROOT", raising=False)
    assert client.post("/api/v1/scan", json={}).status_code == 403

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("from cryptography.hazmat.primitives.asymmetric import rsa\nrsa.generate_private_key(65537, 2048)\n")
    monkeypatch.setenv("PQC_WEB_SCAN_ROOT", str(repo))

    # Path traversal blocked
    assert client.post("/api/v1/scan", json={"subpath": "../../etc"}).status_code == 400

    # Real scan returns schema-valid CBOM + SARIF
    res = client.post("/api/v1/scan", json={})
    assert res.status_code == 200
    data = res.json()
    assert data["schema_valid"] is True and data["summary"]["vulnerable"] == 1
    assert data["sarif"]["version"] == "2.1.0"

    # Create a real ML-DSA signed audit-pack.zip and verify it via /api/v1/verify
    out_dir = tmp_path / "audit-out"
    sess = AuditSession.create(repo, out_dir, use_docker=False)
    sess.call("discover", {})
    sess.call("finalize", {})
    zip_bytes = (out_dir / "audit-pack.zip").read_bytes()
    pub_hex = (out_dir / "prover-mldsa-pk.hex").read_text()

    vr = client.post("/api/v1/verify", files={"pack": ("audit-pack.zip", zip_bytes, "application/zip")}, data={"pubkey": pub_hex})
    assert vr.status_code == 200
    assert vr.json()["valid"] is True and vr.json()["identity_pinned"] is True

    # Zip-slip upload rejected
    evil_buf = io.BytesIO()
    with zipfile.ZipFile(evil_buf, "w") as z:
        z.writestr("../evil.txt", "boom")
    bad_vr = client.post("/api/v1/verify", files={"pack": ("evil.zip", evil_buf.getvalue(), "application/zip")})
    assert bad_vr.status_code == 400 and "unsafe path" in bad_vr.json()["error"].lower()
