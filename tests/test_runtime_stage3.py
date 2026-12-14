"""Stage 3 tests: Managed Crypto-Agility, Passive Shadow-Crypto Sensor, and PQC Canary Rollout."""
from __future__ import annotations

import base64
import pytest
from starlette.testclient import TestClient

from src.platform.store import PlatformStore
from src.runtime import canary as canary_mod
from src.runtime.agility_service import ManagedAgilityService
from src.runtime.shadow_sensor import (
    TLSParseError,
    build_tls_client_hello,
    build_tls_server_hello,
    correlate_shadow_status,
    parse_tls_handshake,
)
from src.web import app as web_mod


def _fake_pem(der_size: int = 1100) -> str:
    b64 = base64.b64encode(b"\x30" * der_size).decode("ascii")
    return f"-----BEGIN CERTIFICATE-----\n{b64}\n-----END CERTIFICATE-----"


# ------------------------------------------------------------------ 1. Managed Runtime Crypto-Agility
def test_managed_agility_encrypt_rotate_upgrade_and_reencrypt(tmp_path):
    store = PlatformStore(tmp_path / "agility.db")
    svc = ManagedAgilityService(store)

    policies = {p["name"]: p for p in store.list_agility_policies()}
    assert "pii-15y" in policies
    assert "payments-cnsa2" in policies
    assert policies["pii-15y"]["kem_alg"] == "ML-KEM-768"
    assert policies["payments-cnsa2"]["kem_alg"] == "ML-KEM-1024"
    # Private keys must never be exposed in list_agility_policies
    assert "keyring" not in policies["pii-15y"]

    # Encrypt v1 record under pii-15y (ML-KEM-768)
    enc1 = svc.encrypt("pii-15y", b"ssn=123-45-6789")
    old_key_id = enc1["active_key_id"]
    dec1 = svc.decrypt("pii-15y", enc1["envelope_json"])
    assert dec1["plaintext_utf8"] == "ssn=123-45-6789"
    assert dec1["needs_reencryption"] is False

    # Atomically rotate AND upgrade ML-KEM-768 -> ML-KEM-1024
    rotated = svc.rotate_policy("pii-15y", new_kem_alg="ML-KEM-1024")
    assert rotated["kem_alg"] == "ML-KEM-1024"
    assert rotated["version"] == 2
    assert rotated["key_count"] == 2
    assert rotated["active_key_id"] != old_key_id

    # Zero downtime: old ML-KEM-768 envelope STILL decrypts cleanly, flagged for re-encryption
    dec1_after = svc.decrypt("pii-15y", enc1["envelope_json"])
    assert dec1_after["plaintext_utf8"] == "ssn=123-45-6789"
    assert dec1_after["needs_reencryption"] is True

    # New record uses ML-KEM-1024 immediately
    enc2 = svc.encrypt("pii-15y", b"ssn=987-65-4321")
    assert enc2["active_key_id"] == rotated["active_key_id"]
    assert "ML-KEM-1024" in enc2["envelope"]["alg"]

    # Batch re-encrypt upgrades ONLY the stale record and leaves the current one untouched
    batch = svc.reencrypt_batch("pii-15y", [enc1["envelope_json"], enc2["envelope_json"]])
    assert batch["job"]["total"] == 2
    assert batch["job"]["upgraded"] == 1
    assert batch["job"]["already_current"] == 1
    assert batch["job"]["failed"] == 0

    upgraded_env = batch["envelopes_json"][0]
    dec_upgraded = svc.decrypt("pii-15y", upgraded_env)
    assert dec_upgraded["plaintext_utf8"] == "ssn=123-45-6789"
    assert dec_upgraded["needs_reencryption"] is False
    assert batch["envelopes"][0]["key_id"] == rotated["active_key_id"]
    assert "ML-KEM-1024" in batch["envelopes"][0]["alg"]


# ------------------------------------------------------------------ 2. Passive Runtime Shadow-Crypto Sensor
def test_shadow_sensor_parses_rfc8446_handshakes_and_detects_shadow():
    # ClientHello offering FIPS 203 X25519MLKEM768 + SNI
    ch_pq = build_tls_client_hello("api.cloudflare.com", [0x11EC, 0x001D], [0x1302, 0x1301], key_share_group=0x11EC)
    p_pq = parse_tls_handshake(ch_pq)
    assert p_pq["handshake_type"] == "ClientHello"
    assert p_pq["tls_version"] == "TLSv1.3"
    assert p_pq["sni"] == "api.cloudflare.com"
    assert "X25519MLKEM768" in p_pq["supported_groups"]
    assert p_pq["negotiated_group"] == "X25519MLKEM768"
    assert p_pq["pqc_status"] == "PQC_HYBRID"

    # ServerHello negotiating deprecated Kyber draft (0x6399)
    sh_draft = build_tls_server_hello(0x6399, cipher=0x1301, tls13=True)
    p_draft = parse_tls_handshake(sh_draft)
    assert p_draft["handshake_type"] == "ServerHello"
    assert p_draft["negotiated_group"] == "X25519Kyber768Draft00"
    assert p_draft["selected_cipher"] == "TLS_AES_128_GCM_SHA256"
    assert p_draft["pqc_status"] == "DEPRECATED_DRAFT"

    # Classical TLS 1.3 ClientHello (HNDL vulnerable)
    ch_cls = build_tls_client_hello("shadow.partner.example", [0x001D, 0x0017], [0x1302], key_share_group=0x001D)
    p_cls = parse_tls_handshake(ch_cls)
    assert p_cls["pqc_status"] == "CLASSICAL_HNDL"

    # Legacy TLS 1.2 ClientHello
    ch_12 = build_tls_client_hello("legacy.erp.local", [0x0017], [0xC02F], tls13=False)
    p_12 = parse_tls_handshake(ch_12)
    assert p_12["tls_version"] == "TLSv1.2"
    assert p_12["pqc_status"] == "TLS12_LEGACY"

    # Truncated payload raises TLSParseError
    with pytest.raises(TLSParseError):
        parse_tls_handshake(b"\x16\x03\x01\x00\x50abc")

    # Shadow correlation
    known = {"api.cloudflare.com", "github.com"}
    assert correlate_shadow_status("api.cloudflare.com", known) is False
    assert correlate_shadow_status("shadow.partner.example", known) is True


# ------------------------------------------------------------------ 3. PQC Canary Rollout Matrix
def test_canary_rollout_go_caution_and_blocked(monkeypatch):
    def fake_go(host, port, group, **kwargs):
        if group == "X25519MLKEM768:X25519":
            return {"group_offered": group, "connected": True, "negotiated_group": "X25519MLKEM768",
                    "cipher": "TLS_AES_256_GCM_SHA384", "latency_ms": 48.0, "timeout": False,
                    "hrr_detected": False, "unsupported_locally": False,
                    "certificates_pem": [_fake_pem(1200), _fake_pem(1100)]}
        if group == "X25519MLKEM768":
            return {"group_offered": group, "connected": True, "negotiated_group": "X25519MLKEM768",
                    "cipher": "TLS_AES_256_GCM_SHA384", "latency_ms": 47.0, "timeout": False,
                    "hrr_detected": False, "unsupported_locally": False, "certificates_pem": []}
        if group == "X25519":
            return {"group_offered": group, "connected": True, "negotiated_group": "X25519",
                    "cipher": "TLS_AES_256_GCM_SHA384", "latency_ms": 42.0, "timeout": False,
                    "hrr_detected": False, "unsupported_locally": False, "certificates_pem": []}
        return {"group_offered": group, "connected": False, "negotiated_group": "NONE",
                "cipher": "NONE", "latency_ms": 40.0, "timeout": False,
                "hrr_detected": False, "unsupported_locally": False, "certificates_pem": []}

    monkeypatch.setattr(canary_mod, "_run_canary_profile", fake_go)
    res_go = canary_mod.run_pqc_canary("edge.example.com", 443)
    assert res_go["verdict"] == "ROLLOUT_GO"
    assert res_go["latency"]["overhead_ms"] == 6.0
    assert res_go["certificate_sizing"]["cert_count"] == 2
    assert res_go["certificate_sizing"]["chain_der_bytes"] == 2300
    assert res_go["certificate_sizing"]["ml_dsa_65_projected_bytes"] == 2300 + 2 * canary_mod.ML_DSA_65_OVERHEAD_PER_CERT

    # Caution: AES-128 cipher + draft Kyber accepted
    def fake_caution(host, port, group, **kwargs):
        r = fake_go(host, port, group, **kwargs)
        if group == "X25519MLKEM768:X25519":
            r["cipher"] = "TLS_AES_128_GCM_SHA256"
        if group == "X25519Kyber768Draft00":
            r["connected"] = True
            r["negotiated_group"] = "X25519Kyber768Draft00"
            r["cipher"] = "TLS_AES_128_GCM_SHA256"
        return r

    monkeypatch.setattr(canary_mod, "_run_canary_profile", fake_caution)
    res_caution = canary_mod.run_pqc_canary("caution.example.com", 443)
    assert res_caution["verdict"] == "ROLLOUT_CAUTION"
    assert len(res_caution["warnings"]) >= 2

    # Blocked: MTU fragmentation timeout on strict hybrid
    def fake_blocked(host, port, group, **kwargs):
        if group == "X25519MLKEM768":
            return {"group_offered": group, "connected": False, "negotiated_group": "NONE",
                    "cipher": "NONE", "latency_ms": 8000.0, "timeout": True,
                    "hrr_detected": False, "unsupported_locally": False, "certificates_pem": []}
        return fake_go(host, port, group, **kwargs)

    monkeypatch.setattr(canary_mod, "_run_canary_profile", fake_blocked)
    res_blocked = canary_mod.run_pqc_canary("mtu-drop.example.com", 443)
    assert res_blocked["verdict"] == "ROLLOUT_BLOCKED"
    assert any("MTU" in b for b in res_blocked["blockers"])


# ------------------------------------------------------------------ 4. Stage 3 REST APIs & Air-Gap UI
def test_stage3_rest_apis_end_to_end(tmp_path, monkeypatch):
    monkeypatch.delenv("PQC_WEB_API_KEY", raising=False)
    monkeypatch.delenv("PQC_WEB_ALLOW_PRIVATE", raising=False)
    app = web_mod.create_app(db_path=tmp_path / "stage3.db")
    client = TestClient(app)

    # UI check: 6th tab present & 100% air-gap (no external CDN URLs)
    html = client.get("/").text
    assert "Runtime &amp; Rollout" in html
    assert "cdn.jsdelivr" not in html
    assert "fonts.googleapis" not in html
    assert "unpkg.com" not in html

    # Agility REST flow: list -> encrypt -> rotate+upgrade -> reencrypt-batch
    pols = client.get("/api/v1/agility/policies").json()["policies"]
    assert {p["name"] for p in pols} >= {"pii-15y", "payments-cnsa2"}

    enc = client.post("/api/v1/agility/encrypt", json={"policy": "pii-15y", "plaintext": "hello-pqc"}).json()
    assert enc["kem_alg"] == "ML-KEM-768"

    rot = client.post("/api/v1/agility/policies/pii-15y/rotate", json={"kem_alg": "ML-KEM-1024"}).json()["policy"]
    assert rot["kem_alg"] == "ML-KEM-1024"

    dec = client.post("/api/v1/agility/decrypt", json={"policy": "pii-15y", "envelope": enc["envelope_json"]}).json()
    assert dec["plaintext_utf8"] == "hello-pqc"
    assert dec["needs_reencryption"] is True

    reenc = client.post(
        "/api/v1/agility/reencrypt-batch",
        json={"policy": "pii-15y", "envelopes": [enc["envelope_json"]]},
    ).json()
    assert reenc["job"]["upgraded"] == 1
    assert reenc["envelopes"][0]["key_id"] == rot["active_key_id"]

    # Shadow-crypto telemetry: register one monitored endpoint, then ingest binary ClientHello + shadow flow
    app.state.store.record_probe(
        "known.example.com",
        {"protocol": "tls", "verdict": "PQC_HYBRID_READY", "key_exchange": "X25519MLKEM768", "cipher": "TLS_AES_256_GCM_SHA384"},
        {"letter": "A"},
        save_monitored=True,
    )
    ch_hex = build_tls_client_hello("known.example.com", [0x11EC, 0x001D], [0x1302], key_share_group=0x11EC).hex()
    parsed = client.post("/api/v1/runtime/parse-hello", json={"handshake_hex": ch_hex}).json()["parsed"]
    assert parsed["pqc_status"] == "PQC_HYBRID"

    ing = client.post("/api/v1/runtime/flows", json={"flows": [
        {"src_workload": "api/pod-1", "handshake_hex": ch_hex},
        {"src_workload": "batch/pod-2", "dst_host": "rogue-legacy.example.net", "tls_version": "TLSv1.2",
         "negotiated_group": "secp256r1", "cipher": "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"},
    ]})
    assert ing.status_code == 201
    flows_all = client.get("/api/v1/runtime/flows").json()
    assert flows_all["summary"]["total"] == 2
    assert flows_all["summary"]["shadow"] == 1
    assert flows_all["summary"]["pqc_hybrid"] == 1
    assert flows_all["summary"]["tls12_legacy"] == 1

    shadow_only = client.get("/api/v1/runtime/flows?only_shadow=true").json()["flows"]
    assert len(shadow_only) == 1
    assert shadow_only[0]["dst_host"] == "rogue-legacy.example.net"

    # Canary SSRF protection blocks loopback
    ssrf = client.post("/api/v1/canary/run", json={"target": "127.0.0.1:443"})
    assert ssrf.status_code == 403

    # Canary run persists history
    monkeypatch.setattr(
        web_mod,
        "run_pqc_canary",
        lambda host, port: {
            "target": f"{host}:{port}", "verdict": "ROLLOUT_GO", "summary": "ok",
            "latency": {"hybrid_ms": 35.0, "classical_ms": 31.0, "overhead_ms": 4.0},
            "certificate_sizing": {"cert_count": 2, "chain_der_bytes": 2400, "ml_dsa_65_projected_bytes": 12922, "middlebox_size_risk": "medium"},
            "profiles": [],
        },
    )
    cn = client.post("/api/v1/canary/run", json={"target": "edge.example.com"})
    assert cn.status_code == 200
    assert cn.json()["canary"]["verdict"] == "ROLLOUT_GO"
    assert len(client.get("/api/v1/canary").json()["runs"]) == 1

    # API key auth enforcement
    monkeypatch.setenv("PQC_WEB_API_KEY", "secret-stage3")
    assert client.get("/api/v1/agility/policies").status_code == 401
    assert client.get("/api/v1/runtime/flows").status_code == 401
    assert client.get("/api/v1/canary").status_code == 401
    assert client.get("/api/v1/agility/policies", headers={"Authorization": "Bearer secret-stage3"}).status_code == 200
