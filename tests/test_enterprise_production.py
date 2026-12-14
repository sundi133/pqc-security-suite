"""Stage 5 tests: Enterprise RBAC & OIDC JWT Auth, AES-256-GCM Keyring Vault,
Proactive Drift Monitor + Slack/HMAC Webhooks, and Live AF_PACKET / Envoy Tap Collector."""
from __future__ import annotations

import base64
import json
import sqlite3
import struct
import time
from datetime import datetime, timedelta, timezone

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from starlette.testclient import TestClient

from src.platform import monitor as monitor_mod
from src.platform.store import PlatformStore
from src.runtime.agility_service import ManagedAgilityService
from src.runtime.live_collector import extract_tls_from_ethernet_frame, parse_envoy_tap_record
from src.runtime.shadow_sensor import build_tls_client_hello, build_tls_server_hello
from src.web import app as web_mod


def _b64url(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def _sign_rs256_jwt(priv_key, claims: dict, header: dict | None = None) -> str:
    hdr = header or {"alg": "RS256", "typ": "JWT", "kid": "idp-key-1"}
    p1 = _b64url(json.dumps(hdr, separators=(",", ":")).encode("utf-8"))
    p2 = _b64url(json.dumps(claims, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{p1}.{p2}".encode("ascii")
    sig = priv_key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    return f"{p1}.{p2}.{_b64url(sig)}"


def _build_eth_vlan_ipv4_tcp_frame(
    src_ip: bytes, dst_ip: bytes, src_port: int, dst_port: int, payload: bytes
) -> bytes:
    # Ethernet header (14B) + 802.1Q VLAN tag (4B) -> EtherType 0x0800 (IPv4)
    eth = b"\xaa" * 6 + b"\xbb" * 6 + struct.pack(">HHH", 0x8100, 100, 0x0800)
    # Minimal 20-byte IPv4 header with proto=6 (TCP)
    ip_total = 20 + 20 + len(payload)
    ipv4 = struct.pack(">BBHHHBBH4s4s", 0x45, 0, ip_total, 1, 0, 64, 6, 0, src_ip, dst_ip)
    # Minimal 20-byte TCP header (data offset = 5 -> 20 bytes)
    tcp = struct.pack(">HHIIBBHHH", src_port, dst_port, 1, 1, 0x50, 0x18, 65535, 0, 0)
    return eth + ipv4 + tcp + payload


# ------------------------------------------------------------------ 1. RBAC Multi-Role Keys
def test_rbac_role_enforcement(tmp_path, monkeypatch):
    monkeypatch.delenv("PQC_WEB_API_KEY", raising=False)
    monkeypatch.delenv("PQC_OIDC_JWKS_URL", raising=False)
    monkeypatch.delenv("PQC_OIDC_PUBLIC_KEY_PEM", raising=False)
    monkeypatch.setenv(
        "PQC_RBAC_KEYS",
        "tok-view:viewer:auditor@acme.test,tok-op:operator:ci-runner,tok-app:approver:ciso@acme.test,tok-adm:admin:root@acme.test",
    )

    client = TestClient(web_mod.create_app(db_path=tmp_path / "rbac.db"))

    # Unauthenticated -> 401
    assert client.get("/api/v1/compliance").status_code == 401

    # Viewer: read OK, operational write -> 403
    h_view = {"Authorization": "Bearer tok-view"}
    who_v = client.get("/api/v1/auth/whoami", headers=h_view)
    assert who_v.status_code == 200
    assert who_v.json()["principal"]["role"] == "viewer"
    assert client.post("/api/v1/waivers", json={"fingerprint": "fp1", "reason": "test"}, headers=h_view).status_code == 403
    assert client.post("/api/v1/monitor/run", json={}, headers=h_view).status_code == 403

    # Operator: can submit waiver, CANNOT approve waiver or sign attestation or manage webhooks
    h_op = {"Authorization": "Bearer tok-op"}
    w = client.post("/api/v1/waivers", json={"fingerprint": "fp1", "reason": "legacy sdk"}, headers=h_op)
    assert w.status_code == 201
    wid = w.json()["waiver"]["id"]
    assert client.patch(f"/api/v1/waivers/{wid}", json={"status": "approved"}, headers=h_op).status_code == 403
    assert client.post("/api/v1/attestations", json={"org_name": "Acme"}, headers=h_op).status_code == 403
    assert client.post("/api/v1/webhooks", json={"name": "s", "url": "https://hooks.slack.com/test"}, headers=h_op).status_code == 403

    # Approver: can approve waiver & sign ML-DSA attestation, CANNOT create admin webhooks
    h_app = {"Authorization": "Bearer tok-app"}
    assert client.patch(f"/api/v1/waivers/{wid}", json={"status": "approved"}, headers=h_app).status_code == 200
    att = client.post("/api/v1/attestations", json={"org_name": "Acme"}, headers=h_app)
    assert att.status_code == 201
    assert client.post("/api/v1/webhooks", json={"name": "s", "url": "https://hooks.slack.com/test"}, headers=h_app).status_code == 403

    # Admin: can create & delete webhooks
    h_adm = {"Authorization": "Bearer tok-adm"}
    wh = client.post("/api/v1/webhooks", json={"name": "secops", "url": "https://hooks.slack.com/services/T/B/X", "format": "slack"}, headers=h_adm)
    assert wh.status_code == 201
    assert client.delete(f"/api/v1/webhooks/{wh.json()['webhook']['id']}", headers=h_adm).status_code == 200


# ------------------------------------------------------------------ 2. OIDC RS256 JWT Auth
def test_oidc_rs256_jwt_verification(tmp_path, monkeypatch):
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub_pem = priv.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("ascii")

    monkeypatch.delenv("PQC_WEB_API_KEY", raising=False)
    monkeypatch.delenv("PQC_RBAC_KEYS", raising=False)
    monkeypatch.delenv("PQC_OIDC_JWKS_URL", raising=False)
    monkeypatch.setenv("PQC_OIDC_PUBLIC_KEY_PEM", pub_pem)
    monkeypatch.setenv("PQC_OIDC_ISSUER", "https://idp.acme.test")
    monkeypatch.setenv("PQC_OIDC_AUDIENCE", "pqc-control-plane")

    client = TestClient(web_mod.create_app(db_path=tmp_path / "oidc.db"))
    now = int(time.time())

    # Valid approver token
    tok_ok = _sign_rs256_jwt(priv, {
        "iss": "https://idp.acme.test", "aud": "pqc-control-plane", "sub": "u-42",
        "email": "ciso@acme.test", "roles": ["pqc-approver"], "exp": now + 300,
    })
    who = client.get("/api/v1/auth/whoami", headers={"Authorization": f"Bearer {tok_ok}"})
    assert who.status_code == 200
    assert who.json()["principal"]["role"] == "approver"
    assert who.json()["principal"]["auth_mode"] == "oidc_jwt"
    assert who.json()["principal"]["email"] == "ciso@acme.test"
    assert client.post("/api/v1/attestations", json={"org_name": "Acme"}, headers={"Authorization": f"Bearer {tok_ok}"}).status_code == 201

    # Expired token -> 401
    tok_exp = _sign_rs256_jwt(priv, {
        "iss": "https://idp.acme.test", "aud": "pqc-control-plane", "sub": "u-42", "exp": now - 120,
    })
    assert client.get("/api/v1/compliance", headers={"Authorization": f"Bearer {tok_exp}"}).status_code == 401

    # Wrong audience -> 401
    tok_aud = _sign_rs256_jwt(priv, {
        "iss": "https://idp.acme.test", "aud": "wrong-app", "sub": "u-42", "exp": now + 300,
    })
    assert client.get("/api/v1/compliance", headers={"Authorization": f"Bearer {tok_aud}"}).status_code == 401

    # alg: none bypass attempt -> 401
    alg_none = f"{_b64url(b'{\"alg\":\"none\"}')}.{_b64url(b'{\"sub\":\"admin\",\"roles\":[\"admin\"]}')}."
    assert client.get("/api/v1/compliance", headers={"Authorization": f"Bearer {alg_none}"}).status_code == 401


# ------------------------------------------------------------------ 3. AES-256-GCM Keyring Vault
def test_keyring_vault_encrypts_private_keys_at_rest(tmp_path, monkeypatch):
    db_path = tmp_path / "vault.db"
    monkeypatch.setenv("PQC_MASTER_KEY", "enterprise-super-secret-master-key-2026")

    store = PlatformStore(db_path)
    svc = ManagedAgilityService(store)

    pols = {p["name"]: p for p in store.list_agility_policies()}
    assert pols["pii-15y"]["keyring_encrypted"] is True
    assert pols["pii-15y"]["keyring_backend"] == "local-master-key"

    # Inspect raw SQLite row directly: must be pqc-vault-v1 ciphertext, zero plaintext private keys
    conn = sqlite3.connect(str(db_path))
    raw_blob = conn.execute("SELECT keyring_json FROM agility_policies WHERE name = 'pii-15y'").fetchone()[0]
    conn.close()
    assert '"format": "pqc-vault-v1"' in raw_blob
    assert "pqc_sk" not in raw_blob
    assert "x25519_sk" not in raw_blob

    # Encrypt -> Rotate -> Decrypt old envelope works seamlessly through vault
    enc = svc.encrypt("pii-15y", b"vault-protected-record")
    svc.rotate_policy("pii-15y", new_kem_alg="ML-KEM-1024")
    dec = svc.decrypt("pii-15y", enc["envelope_json"])
    assert dec["plaintext_utf8"] == "vault-protected-record"
    assert dec["needs_reencryption"] is True

    # Removing PQC_MASTER_KEY prevents decryption of sealed vault
    monkeypatch.delenv("PQC_MASTER_KEY", raising=False)
    with pytest.raises(ValueError, match="PQC_MASTER_KEY"):
        store.get_agility_policy("pii-15y", include_keyring=True)


# ------------------------------------------------------------------ 4. Proactive Drift Monitor & Webhooks
def test_drift_monitor_alerts_dedup_and_webhook_ssrf(tmp_path, monkeypatch):
    monkeypatch.delenv("PQC_WEB_API_KEY", raising=False)
    monkeypatch.delenv("PQC_RBAC_KEYS", raising=False)
    monkeypatch.delenv("PQC_OIDC_JWKS_URL", raising=False)
    monkeypatch.delenv("PQC_OIDC_PUBLIC_KEY_PEM", raising=False)
    monkeypatch.delenv("PQC_WEB_ALLOW_PRIVATE", raising=False)

    app = web_mod.create_app(db_path=tmp_path / "drift.db")
    client = TestClient(app)
    store = app.state.store

    # SSRF protection blocks metadata IP webhook
    ssrf = client.post("/api/v1/webhooks", json={"name": "bad", "url": "http://169.254.169.254/latest/meta-data"})
    assert ssrf.status_code == 403

    # Register Slack webhook
    wh = client.post("/api/v1/webhooks", json={
        "name": "secops-slack", "url": "https://hooks.slack.com/services/T1/B1/X1", "format": "slack", "secret": "s3cr3t"
    })
    assert wh.status_code == 201

    # Seed drift signals: expired waiver, expiring-soon waiver, and shadow-crypto flow
    yesterday = (datetime.now(timezone.utc).date() - timedelta(days=1)).isoformat()
    in_5_days = (datetime.now(timezone.utc).date() + timedelta(days=5)).isoformat()
    store.create_waiver(fingerprint="fp-old", reason="expired test", status="approved", expires_at=yesterday)
    store.create_waiver(fingerprint="fp-soon", reason="expiring test", status="approved", expires_at=in_5_days)
    store.record_runtime_flow(
        src_workload="billing/pod-1", dst_host="rogue-erp.example", tls_version="TLSv1.2",
        negotiated_group="secp256r1", cipher="TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
        pqc_status="TLS12_LEGACY", shadow=True,
    )

    delivered: list[tuple[str, str]] = []
    monkeypatch.setattr(
        monitor_mod,
        "deliver_webhook",
        lambda webhook, alert: delivered.append((webhook["name"], alert["category"])) or True,
    )

    run1 = client.post("/api/v1/monitor/run", json={}).json()
    assert run1["new_alerts"] == 3
    assert run1["webhooks_delivered"] == 3
    assert {cat for _, cat in delivered} == {"waiver_expired", "waiver_expiring", "shadow_crypto"}

    # Re-running immediately produces 0 duplicate alerts while alerts remain open
    run2 = client.post("/api/v1/monitor/run", json={}).json()
    assert run2["new_alerts"] == 0

    # Acknowledge one alert -> open count drops from 3 to 2
    alerts = client.get("/api/v1/alerts?only_open=true").json()["alerts"]
    assert len(alerts) == 3
    ack = client.post(f"/api/v1/alerts/{alerts[0]['id']}/ack")
    assert ack.status_code == 200
    assert ack.json()["alert"]["acknowledged"] is True
    assert client.get("/api/v1/alerts?only_open=true").json()["open_count"] == 2


# ------------------------------------------------------------------ 5. Live AF_PACKET & Envoy Tap Collector
def test_live_collector_ethernet_and_envoy_tap():
    # Ethernet + 802.1Q VLAN + IPv4 + TCP + TLS 1.3 ClientHello (X25519MLKEM768)
    ch = build_tls_client_hello("payments.acme.test", [0x11EC, 0x001D], [0x1302], key_share_group=0x11EC)
    frame = _build_eth_vlan_ipv4_tcp_frame(b"\x0a\x00\x01\x05", b"\x5d\xb8\xd8\x22", 51234, 443, ch)
    flow = extract_tls_from_ethernet_frame(frame, node_label="k8s-node-1")
    assert flow is not None
    assert flow["src_workload"] == "k8s-node-1/10.0.1.5"
    assert flow["dst_host"] == "payments.acme.test"
    assert flow["dst_port"] == 443
    assert flow["negotiated_group"] == "X25519MLKEM768"
    assert flow["tls_version"] == "TLSv1.3"

    # Non-TLS TCP packet is ignored cleanly
    non_tls = _build_eth_vlan_ipv4_tcp_frame(b"\x0a\x00\x01\x05", b"\x5d\xb8\xd8\x22", 51234, 80, b"GET / HTTP/1.1\r\n\r\n")
    assert extract_tls_from_ethernet_frame(non_tls) is None

    # Envoy Socket Tap JSON trace with deprecated Kyber ServerHello
    sh_draft = build_tls_server_hello(0x6399, cipher=0x1301, tls13=True)
    tap = {
        "socket_buffered_trace": {
            "connection": {
                "local_address": {"socket_address": {"address": "10.2.3.4", "port_value": 44010}},
                "remote_address": {"socket_address": {"address": "legacy-api.partner.test", "port_value": 443}},
            },
            "events": [
                {"read": {"data": {"as_bytes": base64.b64encode(sh_draft).decode("ascii")}}},
            ],
        }
    }
    parsed = parse_envoy_tap_record(tap, node_label="envoy-mesh")
    assert len(parsed) == 1
    assert parsed[0]["dst_host"] == "legacy-api.partner.test"
    assert parsed[0]["negotiated_group"] == "X25519Kyber768Draft00"
    assert parsed[0]["cipher"] == "TLS_AES_128_GCM_SHA256"
