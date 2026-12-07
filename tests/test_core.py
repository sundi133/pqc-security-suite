"""Unit + integration tests for the crypto engine, CBOM pipeline, red-team prober,
sandbox guardrails and MCP surface."""
import asyncio
import json
import shutil
import socket
import subprocess
import time
from pathlib import Path

import oqs
import pytest
from cryptography.exceptions import InvalidTag

from src.agility.engine import CryptoAgileEngine
from src.agility.envelopes import VersionedEnvelopeManager
from src.cbom.ast_scanner import CryptoFinding, scan_directory_ast
from src.cbom.risk_and_bom import build_cyclonedx_1_7_cbom, score_hndl_risk
from src.redteam import tls_probe
from src.remediation.sandbox import run_isolated_surgeon_verification

POLICY = "config/policy.yaml"


def _write_policy(tmp_path: Path, kem: str, sig: str, hybrid: bool = True) -> str:
    p = tmp_path / "policy.yaml"
    p.write_text(
        "crypto_policy:\n"
        f"  hybrid_mode: {str(hybrid).lower()}\n"
        f'  kem_algorithm: "{kem}"\n'
        f'  sig_algorithm: "{sig}"\n'
        '  symmetric_cipher: "AES-256-GCM"\n'
    )
    return str(p)


# --------------------------------------------------------------------------- liboqs
def test_liboqs_and_wrapper_versions_match():
    lib = oqs.oqs_version().split(".")[:2]
    py = oqs.oqs_python_version().split(".")[:2]
    assert lib == py, f"liboqs {oqs.oqs_version()} vs liboqs-python {oqs.oqs_python_version()}"


# --------------------------------------------------------------------------- engine
@pytest.mark.parametrize(
    "kem,sig,hybrid",
    [
        ("ML-KEM-768", "ML-DSA-65", True),
        ("ML-KEM-1024", "ML-DSA-87", True),
        ("ML-KEM-768", "ML-DSA-65", False),
    ],
)
def test_policy_driven_algorithm_agility(tmp_path, kem, sig, hybrid):
    engine = CryptoAgileEngine(_write_policy(tmp_path, kem, sig, hybrid))
    keys = engine.generate_kem_keypair()
    bundle = engine.hybrid_encrypt(keys, b"top secret")
    assert bundle["alg"] == kem and bundle["hybrid"] is hybrid
    assert (bundle["ephemeral_x_pk"] != b"") is hybrid
    assert engine.hybrid_decrypt(keys, bundle) == b"top secret"

    pk, sk = engine.generate_sig_keypair()
    sig_bytes = engine.sign(b"msg", sk)
    assert engine.verify(b"msg", sig_bytes, pk) is True
    assert engine.sig_alg == sig


def test_tampered_ciphertext_is_rejected():
    engine = CryptoAgileEngine(POLICY)
    keys = engine.generate_kem_keypair()
    bundle = engine.hybrid_encrypt(keys, b"payload")
    bundle["ciphertext"] = bytes([bundle["ciphertext"][0] ^ 1]) + bundle["ciphertext"][1:]
    with pytest.raises(InvalidTag):
        engine.hybrid_decrypt(keys, bundle)


def test_hybrid_requires_both_secrets():
    """Losing the X25519 half must break decryption (true hybrid, not PQC-only)."""
    engine = CryptoAgileEngine(POLICY)
    keys = engine.generate_kem_keypair()
    bundle = engine.hybrid_encrypt(keys, b"payload")
    wrong = dict(keys, x25519_sk=engine.generate_kem_keypair()["x25519_sk"])
    with pytest.raises(InvalidTag):
        engine.hybrid_decrypt(wrong, bundle)


def test_signature_tamper_detected():
    engine = CryptoAgileEngine(POLICY)
    pk, sk = engine.generate_sig_keypair()
    sig = engine.sign(b"audit bundle", sk)
    assert engine.verify(b"audit bundle!", sig, pk) is False


def test_envelope_flags_algorithm_downgrade_for_reencryption(tmp_path):
    engine = CryptoAgileEngine(POLICY)
    mgr = VersionedEnvelopeManager(engine, "k1", engine.generate_kem_keypair())
    env = json.loads(mgr.encrypt_v2(b"x"))
    env["alg"] = "ML-KEM-512"
    assert mgr.needs_reencryption(json.dumps(env)) is True


def test_unknown_envelope_version_rejected():
    engine = CryptoAgileEngine(POLICY)
    mgr = VersionedEnvelopeManager(engine, "k1", engine.generate_kem_keypair())
    with pytest.raises(ValueError, match="Unsupported envelope version"):
        mgr.decrypt(json.dumps({"version": 99}))
    with pytest.raises(ValueError, match="Legacy RSA private key required"):
        mgr.decrypt(json.dumps({"version": 1, "ciphertext": ""}))


# --------------------------------------------------------------------------- CBOM
VULNERABLE_SAMPLE = '''
from cryptography.hazmat.primitives.asymmetric import rsa, ec, dh
import jwt

key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
params = dh.generate_parameters(generator=2, key_size=2048)
token = jwt.encode({"sub": "1"}, "k", algorithm="RS256")
ok = jwt.encode({"sub": "1"}, "k", algorithm="HS256")
'''


def test_ast_scanner_finds_quantum_vulnerable_crypto(tmp_path):
    (tmp_path / "svc.py").write_text(VULNERABLE_SAMPLE)
    (tmp_path / "broken.py").write_text("def nope(:\n")  # must be skipped, not crash
    findings = scan_directory_ast(str(tmp_path))
    algs = sorted(f.algorithm for f in findings)
    assert algs == ["DH", "JWT-RS256", "RSA/ECC"]
    jwt_f = next(f for f in findings if f.algorithm == "JWT-RS256")
    assert jwt_f.exposure == "external" and jwt_f.location.endswith("svc.py:7")


@pytest.mark.parametrize(
    "exposure,ttl,level,expected",
    [
        ("external", 15, 0, "P0-CRITICAL"),
        ("data_at_rest", 15, 0, "P0-CRITICAL"),
        ("internal", 10, 0, "P1-HIGH"),
        ("internal", 1, 0, "P2-MEDIUM"),
        ("external", 15, 3, "SAFE"),
    ],
)
def test_hndl_risk_scoring(exposure, ttl, level, expected):
    f = CryptoFinding("code", "x.py:1", "RSA", "pke", level, exposure, ttl)
    assert score_hndl_risk(f)["priority"] == expected


def test_cyclonedx_cbom_shape(tmp_path):
    (tmp_path / "svc.py").write_text(VULNERABLE_SAMPLE)
    cbom = build_cyclonedx_1_7_cbom(scan_directory_ast(str(tmp_path)))
    assert cbom["bomFormat"] == "CycloneDX" and cbom["specVersion"] == "1.7"
    assert cbom["serialNumber"].startswith("urn:uuid:")
    refs = [c["bom-ref"] for c in cbom["components"]]
    assert len(refs) == len(set(refs)) == 3
    for c in cbom["components"]:
        props = {p["name"] for p in c["properties"]}
        assert {"pqc:hndl-priority", "pqc:location", "pqc:remediation"} <= props


def test_cbom_cli(tmp_path):
    from src.cbom.__main__ import main

    (tmp_path / "svc.py").write_text(VULNERABLE_SAMPLE)
    out = tmp_path / "cbom.json"
    assert main([str(tmp_path), "--out", str(out)]) == 0
    assert len(json.loads(out.read_text())["components"]) == 3


# --------------------------------------------------------------------------- red team (unit)
OPENSSL_35_HYBRID_OUTPUT = """CONNECTED(00000003)
---
Peer signature type: ed25519
Negotiated TLS1.3 group: X25519MLKEM768
---
New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384
Protocol: TLSv1.3
"""


def _fake_run(responses):
    def fake(cmd, **_kw):
        group = cmd[cmd.index("-groups") + 1]
        r = responses[group]
        if isinstance(r, Exception):
            raise r
        return subprocess.CompletedProcess(cmd, r[0], stdout=r[1], stderr="")
    return fake


def test_probe_verdict_pqc_ready(monkeypatch):
    monkeypatch.setattr(tls_probe.subprocess, "run", _fake_run({
        "X25519MLKEM768": (0, OPENSSL_35_HYBRID_OUTPUT),
        "X25519": (0, OPENSSL_35_HYBRID_OUTPUT.replace("X25519MLKEM768", "X25519")),
    }))
    res = tls_probe.probe_endpoint_pqc("example.test")
    assert res["verdict"] == "PQC_HYBRID_READY"
    assert res["pqc_probe"]["cipher"] == "TLS_AES_256_GCM_SHA384"


def test_probe_verdict_mtu_drop(monkeypatch):
    monkeypatch.setattr(tls_probe.subprocess, "run", _fake_run({
        "X25519MLKEM768": subprocess.TimeoutExpired("openssl", 8),
        "X25519": (0, OPENSSL_35_HYBRID_OUTPUT.replace("X25519MLKEM768", "X25519")),
    }))
    assert tls_probe.probe_endpoint_pqc("example.test")["verdict"] == "MTU_FRAGMENTATION_DROP"


def test_probe_verdict_classical_only(monkeypatch):
    # OpenSSL 3.5 reports classical groups as "Peer Temp Key", not "Negotiated TLS1.3 group".
    classical = "Peer Temp Key: X25519, 253 bits\nNew, TLSv1.3, Cipher is TLS_AES_128_GCM_SHA256\n"
    monkeypatch.setattr(tls_probe.subprocess, "run", _fake_run({
        "X25519MLKEM768": (1, "New, (NONE), Cipher is (NONE)"),
        "X25519": (0, classical),
    }))
    res = tls_probe.probe_endpoint_pqc("example.test")
    assert res["verdict"] == "CLASSICAL_ONLY_FALLBACK"
    assert res["classical_probe"]["negotiated_group"] == "X25519"
    assert res["pqc_probe"]["cipher"] == "NONE"


def test_probe_without_openssl_binary(monkeypatch):
    monkeypatch.setattr(tls_probe.subprocess, "run", _fake_run({
        "X25519MLKEM768": FileNotFoundError(),
        "X25519": FileNotFoundError(),
    }))
    res = tls_probe.probe_endpoint_pqc("example.test")
    assert res["verdict"] == "TLS13_UNSUPPORTED_OR_UNREACHABLE"
    assert res["pqc_probe"]["error"] == "openssl binary not found"


# --------------------------------------------------------------------------- red team (live, local)
def _openssl_supports_mlkem() -> bool:
    if not shutil.which("openssl"):
        return False
    out = subprocess.run(["openssl", "list", "-kem-algorithms"], capture_output=True, text=True).stdout
    return "mlkem768" in out.lower().replace("-", "")


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
def local_tls_server(tmp_path):
    procs = []

    def start(groups: str) -> int:
        key, cert = tmp_path / "k.pem", tmp_path / "c.pem"
        if not cert.exists():
            subprocess.run(
                ["openssl", "req", "-x509", "-newkey", "ed25519", "-keyout", str(key), "-out", str(cert),
                 "-days", "1", "-nodes", "-subj", "/CN=localhost"],
                check=True, capture_output=True,
            )
        port = _free_port()
        p = subprocess.Popen(
            ["openssl", "s_server", "-cert", str(cert), "-key", str(key), "-accept", str(port),
             "-groups", groups, "-tls1_3", "-quiet"],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        procs.append(p)
        for _ in range(50):
            try:
                socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
                break
            except OSError:
                time.sleep(0.1)
        return port

    yield start
    for p in procs:
        p.kill()
        p.wait()


@pytest.mark.skipif(not _openssl_supports_mlkem(), reason="needs OpenSSL >= 3.5 with ML-KEM")
def test_live_probe_against_hybrid_server(local_tls_server):
    port = local_tls_server("X25519MLKEM768:X25519")
    res = tls_probe.probe_endpoint_pqc("127.0.0.1", port)
    assert res["verdict"] == "PQC_HYBRID_READY", res
    assert res["pqc_probe"]["negotiated_group"] == "X25519MLKEM768"


@pytest.mark.skipif(not _openssl_supports_mlkem(), reason="needs OpenSSL >= 3.5 with ML-KEM")
def test_live_probe_against_classical_server(local_tls_server):
    port = local_tls_server("X25519")
    res = tls_probe.probe_endpoint_pqc("127.0.0.1", port)
    assert res["verdict"] == "CLASSICAL_ONLY_FALLBACK", res
    assert res["classical_probe"]["negotiated_group"] == "X25519"


# --------------------------------------------------------------------------- sandbox guardrails
def test_sandbox_blocks_path_traversal(tmp_path):
    (tmp_path / "a.py").write_text("x = 1\n")
    with pytest.raises(ValueError, match="escapes the repository"):
        run_isolated_surgeon_verification(str(tmp_path), "../../evil.py", "boom", use_docker=False)


def test_sandbox_failing_tests_return_no_diff(tmp_path):
    (tmp_path / "a.py").write_text("x = 1\n")
    res = run_isolated_surgeon_verification(
        str(tmp_path), "a.py", "x = 2\n", test_cmd="python -c 'import a; assert a.x == 1'", use_docker=False
    )
    assert res["verified"] is False and res["diff"] == ""


def test_sandbox_timeout_is_reported(tmp_path):
    (tmp_path / "a.py").write_text("x = 1\n")
    res = run_isolated_surgeon_verification(
        str(tmp_path), "a.py", "x = 2\n", test_cmd="sleep 5", use_docker=False, timeout=1
    )
    assert res["verified"] is False and "timed out" in res["stderr"]


# --------------------------------------------------------------------------- MCP surface
def test_mcp_server_exposes_all_swarm_tools():
    from src.mcp.pqc_mcp_server import mcp

    names = {t.name for t in asyncio.run(mcp.list_tools())}
    assert names == {
        "cartographer_scan_and_cbom",
        "redteamer_probe_endpoint",
        "planner_generate_plan",
        "surgeon_verify_in_sandbox",
        "prover_and_reporter_export",
    }


def test_mcp_end_to_end_plan_prove_report(tmp_path):
    from src.mcp.pqc_mcp_server import (
        cartographer_scan_and_cbom,
        planner_generate_plan,
        prover_and_reporter_export,
    )

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "svc.py").write_text(VULNERABLE_SAMPLE)
    cbom = cartographer_scan_and_cbom(str(repo))
    plan = planner_generate_plan(cbom)
    assert "JWT-RS256" in plan

    out = tmp_path / "audit"
    res = json.loads(prover_and_reporter_export(cbom, cbom, "[]", output_dir=str(out)))
    assert res["proof"]["verified_self_check"] is True
    assert (out / "EXECUTIVE-REPORT.md").exists()
    assert (out / "proof-bundle.sig").stat().st_size > 3000  # ML-DSA-65 signatures are 3309 bytes


# --------------------------------------------------------------------------- swarm
def test_swarm_imports_and_requires_api_key(monkeypatch):
    from src.agents.swarm import run_pqc_swarm

    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    with pytest.raises(RuntimeError, match="GEMINI_API_KEY"):
        run_pqc_swarm("/tmp")
