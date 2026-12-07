import base64
import json
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes

from src.agility.engine import CryptoAgileEngine
from src.agility.envelopes import VersionedEnvelopeManager
from src.cbom.ast_scanner import CryptoFinding
from src.cbom.risk_and_bom import build_cyclonedx_1_7_cbom
from src.agents.plan_prove_report import (
    generate_remediation_plan,
    generate_signed_proof_bundle,
    generate_executive_report,
)
from src.remediation.sandbox import run_isolated_surgeon_verification


def test_versioned_envelope_legacy_rsa_to_hybrid_pqc_migration():
    engine = CryptoAgileEngine("config/policy.yaml")
    pqc_keys = engine.generate_kem_keypair()

    # Simulate legacy v1 RSA-OAEP encrypted row in database
    legacy_rsa_sk = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    secret_record = b"SSN: 123-45-6789 (15-year retention)"
    legacy_ct = legacy_rsa_sk.public_key().encrypt(
        secret_record,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
    )
    v1_envelope = json.dumps({
        "version": 1,
        "key_id": "legacy-rsa-2020",
        "alg": "RSA-OAEP-2048",
        "ciphertext": base64.b64encode(legacy_ct).decode("ascii"),
    })

    mgr = VersionedEnvelopeManager(engine, "pqc-key-2026", pqc_keys, legacy_rsa_sk=legacy_rsa_sk)
    assert mgr.decrypt(v1_envelope) == secret_record
    assert mgr.needs_reencryption(v1_envelope) is True

    # Background re-encryption upgrades v1 -> v2 (Hybrid ML-KEM-768)
    v2_envelope, upgraded = mgr.reencrypt_if_needed(v1_envelope)
    assert upgraded is True
    assert json.loads(v2_envelope)["version"] == 2
    assert mgr.decrypt(v2_envelope) == secret_record
    assert mgr.needs_reencryption(v2_envelope) is False


def test_plan_prove_report_with_mldsa_signature(tmp_path):
    before = build_cyclonedx_1_7_cbom([
        CryptoFinding("code", "app.py:12", "RSA", "pke", 0, "external", 15, "Migrate to ML-KEM-768")
    ])
    after = build_cyclonedx_1_7_cbom([
        CryptoFinding("code", "app.py:12", "ML-KEM-768", "kem", 3, "external", 15, "Compliant")
    ])

    plan = generate_remediation_plan(before)
    assert "P0-CRITICAL" in plan and "NIST IR 8547" in plan

    proof = generate_signed_proof_bundle(before, after, ["--- a/app.py\n+++ b/app.py"], {"scanned": ["app.py"]}, output_dir=str(tmp_path))
    assert proof["verified_self_check"] is True
    assert (tmp_path / "proof-bundle.sig").exists()

    report = generate_executive_report(before, after, proof)
    assert "0.0%" in report and "100.0%" in report


def test_sandbox_isolation_never_mutates_host_repo(tmp_path):
    app = tmp_path / "service.py"
    app.write_text("def ok(): return True\n")
    res = run_isolated_surgeon_verification(
        str(tmp_path), "service.py", "def ok(): return 42\n",
        test_cmd="python -c 'import service; assert service.ok() == 42'",
        use_docker=False,
    )
    assert res["verified"] is True
    assert "+def ok(): return 42" in res["diff"]
    # Host file remains untouched until human approves PR
    assert app.read_text() == "def ok(): return True\n"
