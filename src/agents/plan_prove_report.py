import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from src.agility.engine import CryptoAgileEngine


def generate_remediation_plan(cbom_before: dict, endpoint_results: list[dict] | None = None) -> str:
    components = cbom_before.get("components", [])
    p0_items, p1_items, p2_items = [], [], []

    for c in components:
        props = {p["name"]: p["value"] for p in c.get("properties", [])}
        prio = props.get("pqc:hndl-priority", "P2-MEDIUM")
        entry = f"- **{c['name']}** (`{props.get('pqc:location')}`) — {props.get('pqc:remediation')}"
        if prio == "P0-CRITICAL":
            p0_items.append(entry)
        elif prio == "P1-HIGH":
            p1_items.append(entry)
        elif prio != "SAFE":
            p2_items.append(entry)

    lines = [
        "# PQC Migration & Remediation Plan",
        f"Generated: {datetime.now(timezone.utc).isoformat()}",
        "",
        "## Regulatory Anchors",
        "- **NIST IR 8547:** Deprecates classical RSA/ECC/DH after 2030; disallows after 2035.",
        "- **EO 14412 / OMB M-26-15:** Key establishment (ML-KEM) by Dec 31, 2030; Signatures (ML-DSA) by Dec 31, 2031.",
        "",
        "## Phase 1: P0-CRITICAL (Immediate HNDL Exposure — Key Establishment & External)",
        *(p0_items or ["- None detected."]),
        "",
        "## Phase 2: P1-HIGH (Internal mTLS, KMS & Data-at-Rest Envelopes)",
        *(p1_items or ["- None detected."]),
        "",
        "## Phase 3: P2-MEDIUM (Long-Tail Signing & Cleanup)",
        *(p2_items or ["- None detected."]),
    ]
    if endpoint_results:
        lines.extend(["", "## Live Endpoint Red-Team Findings"])
        for ep in endpoint_results:
            lines.append(f"- **{ep['target']}**: `{ep['verdict']}` — {ep['remediation']}")
    return "\n".join(lines) + "\n"


def generate_signed_proof_bundle(
    cbom_before: dict,
    cbom_after: dict,
    verified_diffs: list[str],
    coverage_ledger: dict,
    output_dir: str = "audit-pack",
    policy_path: str = "config/policy.yaml",
) -> dict:
    """
    Builds a deterministic proof bundle and signs it with ML-DSA-65
    so the audit trail itself is quantum-resistant.
    """
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)

    bundle = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "cbom_before_sha256": hashlib.sha256(json.dumps(cbom_before, sort_keys=True).encode()).hexdigest(),
        "cbom_after_sha256": hashlib.sha256(json.dumps(cbom_after, sort_keys=True).encode()).hexdigest(),
        "verified_diffs_count": len(verified_diffs),
        "verified_diffs": verified_diffs,
        "coverage_ledger": coverage_ledger,
    }
    bundle_bytes = json.dumps(bundle, sort_keys=True, indent=2).encode("utf-8")

    engine = CryptoAgileEngine(policy_path)
    pk, sk = engine.generate_sig_keypair()
    signature = engine.sign(bundle_bytes, sk)

    (out / "proof-bundle.json").write_bytes(bundle_bytes)
    (out / "proof-bundle.sig").write_bytes(signature)
    (out / "prover-mldsa-pk.hex").write_text(pk.hex(), encoding="utf-8")
    (out / "cbom-before.json").write_text(json.dumps(cbom_before, indent=2), encoding="utf-8")
    (out / "cbom-after.json").write_text(json.dumps(cbom_after, indent=2), encoding="utf-8")

    return {
        "output_dir": str(out),
        "signature_alg": engine.sig_alg,
        "verified_self_check": engine.verify(bundle_bytes, signature, pk),
        "bundle_sha256": hashlib.sha256(bundle_bytes).hexdigest(),
    }


def generate_executive_report(cbom_before: dict, cbom_after: dict, proof_meta: dict) -> str:
    def _counts(cbom):
        comps = cbom.get("components", [])
        safe = sum(1 for c in comps if c["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"] > 0)
        return len(comps), safe

    total_b, safe_b = _counts(cbom_before)
    total_a, safe_a = _counts(cbom_after)
    score_b = (safe_b / total_b * 100.0) if total_b else 100.0
    score_a = (safe_a / total_a * 100.0) if total_a else 100.0

    return (
        "# Executive PQC Readiness Report\n\n"
        f"- **Quantum Readiness Score (Before):** {score_b:.1f}% ({safe_b}/{total_b} assets compliant)\n"
        f"- **Quantum Readiness Score (After):** {score_a:.1f}% ({safe_a}/{total_a} assets compliant)\n"
        f"- **Cryptographic Proof Signature:** `{proof_meta['signature_alg']}` "
        f"(Self-Check Verified: `{proof_meta['verified_self_check']}`)\n"
        f"- **Proof Bundle SHA-256:** `{proof_meta['bundle_sha256']}`\n"
    )
