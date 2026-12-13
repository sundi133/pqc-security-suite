import hashlib
import os
import re
import uuid
from datetime import datetime, timezone

from src.cbom.ast_scanner import CryptoFinding

# Planning horizon for a cryptographically relevant quantum computer (CRQC). NIST IR 8547 disallows
# quantum-vulnerable public-key crypto after 2035; override with PQC_CRQC_YEAR for your threat model.
DEFAULT_CRQC_YEAR = 2035
# Typical migration effort (years) by where the crypto lives: Mosca's "y".
MIGRATION_YEARS = {"code": 2, "config": 1, "certificate": 2, "aws_kms": 3, "k8s": 2, "endpoint": 2}


def score_hndl_risk(f: CryptoFinding) -> dict:
    if f.nist_quantum_level > 0:
        return {"priority": "SAFE", "score": 0}
    score = 40
    score += 35 if f.exposure == "external" else (30 if f.exposure == "data_at_rest" else 15)
    score += 25 if f.data_ttl_years >= 10 else (15 if f.data_ttl_years >= 5 else 0)
    if f.primitive == "signature":
        # Signatures can't be harvested now and decrypted later: they only become forgeable
        # once a quantum computer exists, so they rank below key establishment / encryption.
        score -= 20
    elif f.primitive in ("block-cipher", "hash") and "AES-128" in f.algorithm.upper():
        # Grover's algorithm halves symmetric key strength (~64-bit effective for AES-128):
        # non-compliant with CNSA 2.0 (AES-256) but lower urgency than Shor-broken asymmetric KEX.
        score -= 15
    if score >= 85:
        priority = "P0-CRITICAL"
    elif score >= 65:
        priority = "P1-HIGH"
    elif score >= 50:
        priority = "P2-MEDIUM"
    else:
        priority = "P3-LOW"
    return {"priority": priority, "score": max(0, min(score, 100))}


def crqc_year() -> int:
    try:
        return int(os.environ.get("PQC_CRQC_YEAR", DEFAULT_CRQC_YEAR))
    except ValueError:
        return DEFAULT_CRQC_YEAR


def mosca(f: CryptoFinding, now: datetime | None = None) -> dict:
    """Mosca's inequality: if data shelf-life (x) + migration time (y) > time until a CRQC (z), the data is
    already at risk today, because ciphertext recorded now will still matter when it can be decrypted."""
    year = (now or datetime.now(timezone.utc)).year
    x = int(f.data_ttl_years)
    y = next((v for k, v in MIGRATION_YEARS.items() if f.source.startswith(k)), 2)
    z = max(crqc_year() - year, 0)
    if f.nist_quantum_level > 0:
        return {"status": "n/a (quantum-safe)", "x": x, "y": y, "z": z}
    if f.primitive in ("signature", "hash"):
        # Signatures and hashes are not harvest-and-decrypt; they must migrate before a CRQC arrives (y > z).
        at_risk = y > z
        status = "MIGRATION LATE" if at_risk else f"migrate by {year + z - y}"
    else:
        at_risk = x + y > z
        status = "AT RISK NOW" if at_risk else f"safe to start by {year + z - x - y}"
    return {"status": status, "at_risk": at_risk, "x": x, "y": y, "z": z}


def compliance(f: CryptoFinding) -> dict:
    """NIST IR 8547 transition status and CNSA 2.0 exclusive-use deadline for one finding."""
    alg_u = f.algorithm.upper()
    if f.nist_quantum_level > 0:
        # CNSA 2.0 requires NIST Category 5 (ML-KEM-1024, ML-DSA-87, SLH-DSA-256, LMS/XMSS, AES-256, SHA-384/512).
        cnsa_ok = f.nist_quantum_level >= 5 or any(k in alg_u for k in ("LMS", "HSS", "XMSS", "AES-256", "SYMMETRIC_DEFAULT"))
        return {
            "nist_ir_8547": "approved (FIPS 203/204/205)",
            "cnsa2": "compliant" if cnsa_ok else "non-compliant (CNSA 2.0 requires NIST Level 5: ML-KEM-1024 / ML-DSA-87 / AES-256)",
        }
    if alg_u.startswith("DRAFT-") or any(d in alg_u for d in ("KYBER", "DILITHIUM", "SPHINCS")):
        return {
            "nist_ir_8547": "non-compliant (pre-standard PQC draft; migrate to FIPS 203/204/205)",
            "cnsa2": "non-compliant (migrate to ML-KEM-1024 / ML-DSA-87)",
        }
    if f.primitive in ("block-cipher", "stream-cipher", "hash"):
        if "AES-128" in alg_u or "AES128" in alg_u:
            return {
                "nist_ir_8547": "permitted (Category 1 / ~64-bit Grover security; prefer AES-256)",
                "cnsa2": "non-compliant (CNSA 2.0 requires AES-256)",
            }
        return {
            "nist_ir_8547": "disallowed (classically weak / Grover-vulnerable; migrate to AES-256 / SHA-384+)",
            "cnsa2": "non-compliant (CNSA 2.0 requires AES-256 and SHA-384/SHA-512)",
        }
    sizes = [int(n) for n in re.findall(r"(?<!\d)(\d{3,5})(?!\d)", f.algorithm)]
    is_112 = (
        ("RSA" in alg_u and any(n <= 2048 for n in sizes))
        or ("DH" in alg_u and any(n <= 2048 for n in sizes))
        or (alg_u.startswith("DSA") or "DSA-2048" in alg_u or "DSA-1024" in alg_u)
        or any(c in alg_u for c in ("P224", "P-224", "SECP224"))
    )
    nist = "deprecated after 2030, disallowed after 2035" if is_112 else "disallowed after 2035"
    if f.primitive == "signature":
        cnsa = "2030 if used for software/firmware signing; otherwise 2033"
    elif f.source.startswith(("endpoint", "config", "aws_kms", "k8s")):
        cnsa = "2033 (web/cloud services, networking; prefer CNSA 2.0 algorithms now)"
    else:
        cnsa = "2033 (custom applications / legacy: update or replace)"
    return {"nist_ir_8547": nist, "cnsa2": cnsa}


def fingerprint(f: CryptoFinding) -> str:
    """Line-number-independent identity of a finding, stable across unrelated edits (for baselines / SARIF)."""
    file = re.sub(r":\d+$", "", f.location)
    evidence = re.sub(r"\s+", " ", getattr(f, "evidence", "") or "").strip()
    return hashlib.sha256(f"{f.source}|{file}|{f.algorithm}|{getattr(f, 'detector', '')}|{evidence}".encode()).hexdigest()[:20]


def _context_properties(ctx: dict) -> list[dict]:
    props = []
    for key, name in (("wrapped_by", "pqc:wrapped-by"), ("reachability", "pqc:reachability"),
                      ("exposure_upgraded_from", "pqc:exposure-upgraded-from"), ("confidence", "pqc:confidence"),
                      ("reported_by", "pqc:reported-by"), ("reasoning", "pqc:agent-reasoning")):
        if ctx.get(key):
            props.append({"name": name, "value": str(ctx[key])[:500]})
    if ctx.get("entry_points"):
        props.append({"name": "pqc:entry-points", "value": "; ".join(ctx["entry_points"][:5])})
    if ctx.get("callers"):
        props.append({"name": "pqc:callers", "value": "; ".join(ctx["callers"][:8])})
    return props


def component_for(f: CryptoFinding, ref: str) -> dict:
    risk = score_hndl_risk(f)
    m, c = mosca(f), compliance(f)
    return {
        "type": "cryptographic-asset",
        "bom-ref": ref,
        "name": f.algorithm,
        "cryptoProperties": {
            "assetType": "algorithm",
            "algorithmProperties": {
                "primitive": f.primitive,
                "algorithmFamily": f.algorithm.split("-")[0].split("_")[0],
                "nistQuantumSecurityLevel": f.nist_quantum_level,
            },
        },
        "properties": [
            {"name": "pqc:source", "value": f.source},
            {"name": "pqc:location", "value": f.location},
            {"name": "pqc:hndl-priority", "value": risk["priority"]},
            {"name": "pqc:hndl-score", "value": str(risk["score"])},
            {"name": "pqc:remediation", "value": f.remediation_hint},
            {"name": "pqc:primitive", "value": f.primitive},
            {"name": "pqc:exposure", "value": f.exposure},
            {"name": "pqc:data-ttl-years", "value": str(f.data_ttl_years)},
            {"name": "pqc:mosca", "value": m["status"]},
            {"name": "pqc:nist-ir-8547", "value": c["nist_ir_8547"]},
            {"name": "pqc:cnsa2-exclusive-by", "value": c["cnsa2"]},
            {"name": "pqc:fingerprint", "value": fingerprint(f)},
            *([{"name": "pqc:detector", "value": f.detector}] if getattr(f, "detector", "") else []),
            *([{"name": "pqc:evidence", "value": f.evidence}] if getattr(f, "evidence", "") else []),
            *_context_properties(getattr(f, "context", None) or {}),
        ],
    }


def build_cyclonedx_1_7_cbom(findings: list[CryptoFinding]) -> dict:
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "tools": {"components": [{"type": "application", "name": "pqc-cbom-engine", "version": "2.2.0"}]},
            "properties": [{"name": "pqc:crqc-planning-year", "value": str(crqc_year())}],
        },
        "components": [component_for(f, f"crypto-{idx:03d}") for idx, f in enumerate(findings, start=1)],
    }
