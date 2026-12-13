"""Tests for PQC hardening: hybrid downgrade prevention, bound KDF + AAD, keyring rotation,
hybrid composite signatures, CNSA 2.0 Level-5 compliance, pre-standard draft PQC flagging,
SLH-DSA/LMS levels, signature-vs-kem tagging, Grover symmetric/hash discovery, Python semantic
parity, and TLS/SSH probe enhancements."""
import json
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidTag

from src.agility.engine import CryptoAgileEngine
from src.agility.envelopes import VersionedEnvelopeManager
from src.cbom import semantic
from src.cbom.ast_scanner import CryptoFinding, scan_python_source
from src.cbom.repo_scanner import scan_repository
from src.cbom.risk_and_bom import compliance, score_hndl_risk
from src.redteam import ssh_probe, tls_probe

POLICY = "config/policy.yaml"


# --------------------------------------------------------------------------- engine + envelope hardening
def test_hybrid_downgrade_rejected():
    engine = CryptoAgileEngine(POLICY)
    keys = engine.generate_kem_keypair()
    bundle = engine.hybrid_encrypt(keys, b"classified")
    downgraded = {**bundle, "hybrid": False}
    with pytest.raises(ValueError, match="refusing non-hybrid ciphertext downgrade"):
        engine.hybrid_decrypt(keys, downgraded)


def test_kdf_binds_ephemeral_key_and_pqc_ciphertext():
    engine = CryptoAgileEngine(POLICY)
    keys = engine.generate_kem_keypair()
    bundle = engine.hybrid_encrypt(keys, b"classified")
    # Flipping a byte in ephemeral_x_pk changes both KDF binding and GCM AAD
    tampered = {**bundle, "ephemeral_x_pk": bytes([bundle["ephemeral_x_pk"][0] ^ 1]) + bundle["ephemeral_x_pk"][1:]}
    with pytest.raises(InvalidTag):
        engine.hybrid_decrypt(keys, tampered)


def test_envelope_aad_rejects_header_tampering_and_supports_keyring():
    engine = CryptoAgileEngine(POLICY)
    k1 = engine.generate_kem_keypair()
    k2 = engine.generate_kem_keypair()
    mgr1 = VersionedEnvelopeManager(engine, "key-2025", k1)
    env_json = mgr1.encrypt_v2(b"secret payload")

    # Tampering with key_id in the envelope header must fail GCM AAD verification
    # even if the keyring maps both key_ids to the exact same underlying keypair
    tampered = json.loads(env_json)
    tampered["key_id"] = "key-2026"
    same_key_mgr = VersionedEnvelopeManager(engine, "key-2026", k1, keyring={"key-2025": k1, "key-2026": k1})
    with pytest.raises(InvalidTag):
        same_key_mgr.decrypt(json.dumps(tampered))

    mgr2 = VersionedEnvelopeManager(engine, "key-2026", k2, keyring={"key-2025": k1, "key-2026": k2})
    with pytest.raises(InvalidTag):
        mgr2.decrypt(json.dumps(tampered))

    # Legitimate key rotation: old key-2025 decrypts via keyring and is flagged for re-encryption to key-2026
    assert mgr2.decrypt(env_json) == b"secret payload"
    assert mgr2.needs_reencryption(env_json) is True
    rotated, upgraded = mgr2.reencrypt_if_needed(env_json)
    assert upgraded is True
    assert json.loads(rotated)["key_id"] == "key-2026"
    assert mgr2.needs_reencryption(rotated) is False
    assert mgr2.decrypt(rotated) == b"secret payload"


def test_hybrid_composite_signature():
    engine = CryptoAgileEngine(POLICY)
    keys = engine.generate_hybrid_sig_keypair()
    sig = engine.hybrid_sign(b"release-manifest", keys)
    assert sig["alg"] == "ML-DSA-65+Ed25519"
    assert engine.hybrid_verify(b"release-manifest", sig, keys) is True
    assert engine.hybrid_verify(b"release-manifest!", sig, keys) is False
    bad_ed = {**sig, "ed25519_sig": bytes([sig["ed25519_sig"][0] ^ 1]) + sig["ed25519_sig"][1:]}
    assert engine.hybrid_verify(b"release-manifest", bad_ed, keys) is False


def test_slh_dsa_nist_name_policy_swap(tmp_path):
    p = tmp_path / "slh.yaml"
    p.write_text('crypto_policy:\n  hybrid_mode: true\n  kem_algorithm: "ML-KEM-768"\n  sig_algorithm: "SLH-DSA-SHA2-128f"\n')
    engine = CryptoAgileEngine(str(p))
    pk, sk = engine.generate_sig_keypair()
    sig = engine.sign(b"firmware-v1", sk)
    assert engine.verify(b"firmware-v1", sig, pk) is True
    assert engine.verify(b"firmware-v2", sig, pk) is False


# --------------------------------------------------------------------------- standards, CNSA 2.0, drafts, primitive tags
def test_cnsa2_requires_level5_and_drafts_flagged():
    assert compliance(CryptoFinding("code", "a:1", "ML-KEM-1024", "kem", 5))["cnsa2"] == "compliant"
    assert compliance(CryptoFinding("code", "a:1", "ML-DSA-87", "signature", 5))["cnsa2"] == "compliant"
    assert "Level 5" in compliance(CryptoFinding("code", "a:1", "ML-KEM-768", "kem", 3))["cnsa2"]
    assert "Level 5" in compliance(CryptoFinding("code", "a:1", "ML-DSA-65", "signature", 3))["cnsa2"]
    draft = compliance(CryptoFinding("code", "a:1", "Draft-Kyber768", "kem", 0))
    assert "pre-standard PQC draft" in draft["nist_ir_8547"]
    aes128 = compliance(CryptoFinding("code", "a:1", "AES-128-GCM", "block-cipher", 0))
    assert "AES-256" in aes128["cnsa2"]
    assert score_hndl_risk(CryptoFinding("code", "a:1", "AES-128-GCM", "block-cipher", 0, "data_at_rest", 10))["priority"] == "P1-HIGH"


def test_pqc_signatures_tagged_as_signature_and_slh_dsa_levels():
    cases = [
        ("S.java", 'class S { void f() { new MLDsaSigner(); new SLHDSASigner(); } }', "signature"),
        ("s.go", 'package p\nimport "example/mldsa87"\nfunc f() { mldsa87.Sign() }\n', "signature"),
        ("s.ts", 'import { ml_dsa65, slh_dsa_sha2_256f } from "@noble/post-quantum/ml-dsa";\nml_dsa65.sign(); slh_dsa_sha2_256f.sign();\n', "signature"),
        ("S.cs", 'class S { void F() { MLDsa.GenerateKey(); SlhDsa.GenerateKey(); } }', "signature"),
        ("s.rs", 'fn f() { let _ = MlDsa87::generate(); }', "signature"),
        ("s.c", 'void f() { OQS_SIG_new(OQS_SIG_alg_ml_dsa_87); }', "signature"),
    ]
    for rel, code, expected_prim in cases:
        lang = semantic.EXT_LANG["." + rel.rsplit(".", 1)[1]]
        findings, _ = semantic.scan_semantic(code, rel, lang)
        assert findings, rel
        assert all(f.primitive == expected_prim for f in findings), (rel, [(f.algorithm, f.primitive) for f in findings])
    assert semantic._pq_level("SLH-DSA-SHA2-128f") == 1
    assert semantic._pq_level("SLH-DSA-SHA2-192f") == 3
    assert semantic._pq_level("SLH-DSA-SHA2-256f") == 5
    assert semantic._pq_level("LMS") == 5


def test_draft_kyber_and_dilithium_flagged_as_vulnerable(tmp_path):
    (tmp_path / "draft.py").write_text('import oqs\nk = oqs.KeyEncapsulation("Kyber768")\ns = oqs.Signature("Dilithium3")\n')
    findings, _ = scan_repository(tmp_path)
    by_alg = {f.algorithm: f for f in findings}
    assert "Draft-Kyber768" in by_alg and by_alg["Draft-Kyber768"].nist_quantum_level == 0
    assert "Draft-Dilithium3" in by_alg and by_alg["Draft-Dilithium3"].nist_quantum_level == 0


# --------------------------------------------------------------------------- Grover symmetric/hash + Python semantic parity
def test_grover_symmetric_and_hash_detection(tmp_path):
    (tmp_path / "sym.js").write_text('const crypto = require("crypto");\ncrypto.createCipheriv("aes-128-gcm", k, iv);\ncrypto.createHash("sha1");\n')
    (tmp_path / "sym.go").write_text('package p\nimport ("crypto/md5"; "crypto/des")\nfunc f() { md5.New(); des.NewTripleDESCipher(nil) }\n')
    (tmp_path / "sym.py").write_text('import hashlib\nhashlib.md5(b"x")\nhashlib.sha1(b"y")\n')
    (tmp_path / "Sym.java").write_text('import java.security.MessageDigest;\nclass Sym { void f() throws Exception { MessageDigest.getInstance("MD5"); javax.crypto.Cipher.getInstance("DESede/CBC/PKCS5Padding"); } }\n')
    findings, _ = scan_repository(tmp_path)
    algs = {f.algorithm for f in findings if f.nist_quantum_level == 0}
    assert {"AES-128-GCM", "SHA-1", "MD5"} <= algs, algs
    assert any("DES" in a for a in algs), algs


def test_python_semantic_and_ast_parity(tmp_path):
    code = '''from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from Crypto.PublicKey import RSA as PyCryptoRSA
import nacl.signing
import jwt

ALG = "PS384"
k1 = X25519PrivateKey.generate()
k2 = Ed25519PrivateKey.generate()
k3 = PyCryptoRSA.generate(2048)
k4 = nacl.signing.SigningKey.generate()
jwt.decode("tok", "pub", algorithms=[ALG])
'''
    (tmp_path / "py_crypto.py").write_text(code)
    ast_algs = {f.algorithm for f in scan_python_source(code, "py_crypto.py")}
    assert {"X25519", "Ed25519", "JWT-PS384"} <= ast_algs, ast_algs
    repo_findings, _ = scan_repository(tmp_path)
    repo_algs = {f.algorithm for f in repo_findings}
    assert {"X25519", "Ed25519", "RSA", "JWT-PS384"} <= repo_algs, repo_algs


# --------------------------------------------------------------------------- TLS + SSH probe enhancements
def test_tls_probe_reports_symmetric_cnsa2_status(monkeypatch):
    import subprocess

    def fake(cmd, **_kw):
        grp = cmd[cmd.index("-groups") + 1] if "-groups" in cmd else None
        if grp == "X25519MLKEM768":
            return subprocess.CompletedProcess(
                cmd, 0, stdout="Negotiated TLS1.3 group: X25519MLKEM768\nNew, TLSv1.3, Cipher is TLS_AES_128_GCM_SHA256\n", stderr=""
            )
        return subprocess.CompletedProcess(cmd, 1, stdout="New, (NONE), Cipher is (NONE)\n", stderr="")

    monkeypatch.setattr(tls_probe.subprocess, "run", fake)
    res = tls_probe.probe_endpoint_pqc("aes128.example.test", deep=False)
    assert res["verdict"] == "PQC_HYBRID_READY"
    assert res["cipher"] == "TLS_AES_128_GCM_SHA256"
    assert res["symmetric_cnsa2_compliant"] is False


def test_ssh_probe_checks_pq_preference_and_weak_ciphers():
    import socket
    import threading

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)

    def serve():
        conn, _ = srv.accept()
        with conn:
            conn.sendall(b"SSH-2.0-OpenSSH_10.0\r\n")
            conn.recv(256)
            payload = ssh_probe.build_kexinit(
                ["curve25519-sha256", "mlkem768x25519-sha256"],
                ["ssh-ed25519"],
                ciphers=["aes128-ctr", "aes256-gcm@openssh.com"],
            )
            conn.sendall(ssh_probe.frame_packet(payload))
            conn.recv(16)
        srv.close()

    threading.Thread(target=serve, daemon=True).start()
    port = srv.getsockname()[1]
    res = ssh_probe.probe_ssh_kex("127.0.0.1", port, timeout=5)
    assert res["verdict"] == "SSH_PQ_HYBRID_READY"
    assert res["pq_preferred"] is False
    assert "AFTER classical" in res["remediation"]
    assert "aes128-ctr" in res["weak_symmetric_offered"]


# --------------------------------------------------------------------------- scanner hygiene: SKIP_DIRS, *.Dockerfile, Node < 24, auth SDKs
def test_skip_dirs_excludes_worktrees_and_build_outputs(tmp_path):
    (tmp_path / ".claude" / "worktrees" / "wt").mkdir(parents=True)
    (tmp_path / ".claude" / "worktrees" / "wt" / "a.js").write_text('crypto.generateKeyPairSync("rsa", {});\n')
    (tmp_path / ".output" / "server").mkdir(parents=True)
    (tmp_path / ".output" / "server" / "bundle.mjs").write_text('crypto.generateKeyPairSync("rsa", {});\n')
    (tmp_path / "app.js").write_text('const ok = 1;\n')
    findings, ledger = scan_repository(tmp_path)
    assert findings == []
    assert ".claude" in ledger["not_scanned"]["excluded_directories"]
    assert ".output" in ledger["not_scanned"]["excluded_directories"]


def test_case_insensitive_dockerfile_and_node_runtime_blocker(tmp_path):
    (tmp_path / "runner.Dockerfile").write_text("FROM node:22-trixie-slim\n")
    (tmp_path / "modern.Dockerfile").write_text("FROM node:24-trixie-slim\n")
    findings, _ = scan_repository(tmp_path)
    by_loc = {(f.location, f.algorithm) for f in findings}
    assert ("runner.Dockerfile:1", "Node-22 (bundled OpenSSL < 3.5)") in by_loc, by_loc
    assert not any(loc.startswith("modern.Dockerfile") for loc, _ in by_loc)


def test_auth_sdk_dependencies_inventoried(tmp_path):
    (tmp_path / "package.json").write_text(json.dumps({
        "dependencies": {"@supabase/supabase-js": "^2.49.0", "jwks-rsa": "^3.1.0", "react": "^19.0.0"}
    }))
    (tmp_path / "auth.ts").write_text('import { createClient } from "@supabase/supabase-js";\nexport const s = createClient("u", "k");\n')
    _, ledger = scan_repository(tmp_path)
    libs = {lib["name"]: lib for lib in ledger["crypto_libraries"]}
    assert libs["@supabase/supabase-js"]["category"] == "classical"
    assert libs["@supabase/supabase-js"]["hidden_usage_lead"] is True
    assert libs["jwks-rsa"]["category"] == "classical"
    assert "react" not in libs

