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
                      ("reported_by", "pqc:reported-by"), ("reasoning", "pqc:agent-reasoning"),
                      ("ttl_override", "pqc:ttl-override"),
                      ("suppression_reason", "pqc:suppression-reason"),
                      ("suppression_reviewer", "pqc:suppression-reviewer"),
                      ("suppression_expires", "pqc:suppression-expires")):
        if ctx.get(key):
            props.append({"name": name, "value": str(ctx[key])[:500]})
    if ctx.get("suppressed"):
        props.append({"name": "pqc:suppressed", "value": "true"})
    if ctx.get("entry_points"):
        props.append({"name": "pqc:entry-points", "value": "; ".join(ctx["entry_points"][:5])})
    if ctx.get("callers"):
        props.append({"name": "pqc:callers", "value": "; ".join(ctx["callers"][:8])})
    return props


CYCLONEDX_PRIMITIVES = frozenset({
    "drbg", "mac", "block-cipher", "stream-cipher", "signature", "hash", "pke",
    "xof", "kdf", "key-agree", "kem", "ae", "combiner", "other", "unknown",
})
CYCLONEDX_ALG_PROP_KEYS = frozenset({
    "primitive", "parameterSetIdentifier", "curve", "executionEnvironment",
    "implementationPlatform", "certificationLevel", "mode", "padding",
    "cryptoFunctions", "classicalSecurityLevel", "nistQuantumSecurityLevel",
})
_ALG_OIDS = {
    "ML-KEM-512": "2.16.840.1.101.3.4.4.1",
    "ML-KEM-768": "2.16.840.1.101.3.4.4.2",
    "ML-KEM-1024": "2.16.840.1.101.3.4.4.3",
    "ML-DSA-44": "2.16.840.1.101.3.4.3.17",
    "ML-DSA-65": "2.16.840.1.101.3.4.3.18",
    "ML-DSA-87": "2.16.840.1.101.3.4.3.19",
    "SLH-DSA-SHA2-128S": "2.16.840.1.101.3.4.3.20",
    "SLH-DSA-SHA2-128F": "2.16.840.1.101.3.4.3.21",
    "SLH-DSA-SHA2-192S": "2.16.840.1.101.3.4.3.22",
    "SLH-DSA-SHA2-192F": "2.16.840.1.101.3.4.3.23",
    "SLH-DSA-SHA2-256S": "2.16.840.1.101.3.4.3.24",
    "SLH-DSA-SHA2-256F": "2.16.840.1.101.3.4.3.25",
    "RSA": "1.2.840.113549.1.1.1",
    "ECDSA": "1.2.840.10045.2.1",
    "ED25519": "1.3.101.112",
    "ED448": "1.3.101.113",
    "X25519": "1.3.101.110",
    "X448": "1.3.101.111",
    "MD5": "1.2.840.113549.2.5",
    "SHA-1": "1.3.14.3.2.26",
}


def _algorithm_oid(alg: str) -> str | None:
    u = alg.upper()
    for key, oid in _ALG_OIDS.items():
        if u == key or u.startswith(key + "-") or u.startswith(key + "_"):
            return oid
    return None


def _algorithm_properties(f: CryptoFinding) -> dict:
    prim = f.primitive if f.primitive in CYCLONEDX_PRIMITIVES else "other"
    alg_u = f.algorithm.upper()
    ap: dict = {
        "primitive": prim,
        "nistQuantumSecurityLevel": int(f.nist_quantum_level),
    }
    m_param = re.search(r"(?<!\d)(512|768|1024|2048|3072|4096|44|65|87|128|192|256|384|521)(?!\d)", f.algorithm)
    if m_param:
        ap["parameterSetIdentifier"] = m_param.group(1)
    m_curve = re.search(r"(?i)\b(secp256r1|secp384r1|secp521r1|secp256k1|prime256v1|x25519|x448|ed25519|ed448|p-?256|p-?384|p-?521)\b", f.algorithm)
    if m_curve:
        ap["curve"] = m_curve.group(1)
    if any(w in alg_u for w in ("MD5", "SHA-1", "SHA1", "RC4", "DES", "3DES")):
        ap["classicalSecurityLevel"] = 0
    elif f.nist_quantum_level >= 5 or "4096" in alg_u or "P-521" in alg_u or "P521" in alg_u or "AES-256" in alg_u:
        ap["classicalSecurityLevel"] = 256
    elif f.nist_quantum_level == 3 or "384" in alg_u or "768" in alg_u or "65" in alg_u:
        ap["classicalSecurityLevel"] = 192
    elif "2048" in alg_u:
        ap["classicalSecurityLevel"] = 112
    else:
        ap["classicalSecurityLevel"] = 128
    return ap


def component_for(f: CryptoFinding, ref: str) -> dict:
    risk = score_hndl_risk(f)
    m, c = mosca(f), compliance(f)
    crypto_props: dict = {
        "assetType": "algorithm",
        "algorithmProperties": _algorithm_properties(f),
    }
    oid = _algorithm_oid(f.algorithm)
    if oid:
        crypto_props["oid"] = oid
    comp: dict = {
        "type": "cryptographic-asset",
        "bom-ref": ref,
        "name": f.algorithm,
        "cryptoProperties": crypto_props,
        "properties": [
            {"name": "pqc:source", "value": f.source},
            {"name": "pqc:location", "value": f.location},
            {"name": "pqc:algorithm-family", "value": f.algorithm.split("-")[0].split("_")[0]},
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
    # Official CycloneDX 1.6/1.7 evidence.occurrences for file-backed findings
    if f.location and not f.source.startswith(("aws_kms", "gcp_kms", "azure_kv", "vault", "k8s", "endpoint")):
        lm = re.match(r"^(.*?):(\d+)$", f.location)
        occ: dict = {"location": lm.group(1) if lm else f.location}
        if lm:
            occ["line"] = int(lm.group(2))
        if getattr(f, "evidence", ""):
            occ["additionalContext"] = f.evidence[:200]
        comp["evidence"] = {"occurrences": [occ]}
    return comp


def validate_cyclonedx_cbom(cbom: dict) -> list[str]:
    """Validate structural conformance against CycloneDX 1.7 CBOM schema rules. Returns list of errors."""
    errors: list[str] = []
    if cbom.get("bomFormat") != "CycloneDX":
        errors.append("bomFormat must be 'CycloneDX'")
    if cbom.get("specVersion") not in ("1.6", "1.7"):
        errors.append(f"unexpected specVersion {cbom.get('specVersion')!r}")
    if not str(cbom.get("serialNumber", "")).startswith("urn:uuid:"):
        errors.append("serialNumber must be a urn:uuid")
    if not isinstance(cbom.get("version"), int) or cbom["version"] < 1:
        errors.append("version must be a positive integer")
    seen_refs: set[str] = set()
    for i, comp in enumerate(cbom.get("components") or []):
        ref = comp.get("bom-ref", f"[{i}]")
        if ref in seen_refs:
            errors.append(f"duplicate bom-ref {ref!r}")
        seen_refs.add(ref)
        if comp.get("type") != "cryptographic-asset":
            errors.append(f"{ref}: type must be 'cryptographic-asset'")
        cp = comp.get("cryptoProperties") or {}
        if cp.get("assetType") not in ("algorithm", "certificate", "protocol", "related-crypto-material"):
            errors.append(f"{ref}: invalid assetType {cp.get('assetType')!r}")
        ap = cp.get("algorithmProperties")
        if cp.get("assetType") == "algorithm":
            if not isinstance(ap, dict):
                errors.append(f"{ref}: missing algorithmProperties")
            else:
                extra = set(ap) - CYCLONEDX_ALG_PROP_KEYS
                if extra:
                    errors.append(f"{ref}: non-standard algorithmProperties keys {sorted(extra)}")
                if ap.get("primitive") not in CYCLONEDX_PRIMITIVES:
                    errors.append(f"{ref}: invalid primitive {ap.get('primitive')!r}")
                lvl = ap.get("nistQuantumSecurityLevel")
                if not isinstance(lvl, int) or not 0 <= lvl <= 6:
                    errors.append(f"{ref}: nistQuantumSecurityLevel must be int 0..6, got {lvl!r}")
        for prop in comp.get("properties") or []:
            if not isinstance(prop.get("name"), str) or not isinstance(prop.get("value"), str):
                errors.append(f"{ref}: property name/value must be strings")
    return errors


def build_cyclonedx_1_7_cbom(findings: list[CryptoFinding]) -> dict:
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "tools": {"components": [{"type": "application", "name": "pqc-cbom-engine", "version": "2.3.0"}]},
            "properties": [{"name": "pqc:crqc-planning-year", "value": str(crqc_year())}],
        },
        "components": [component_for(f, f"crypto-{idx:03d}") for idx, f in enumerate(findings, start=1)],
    }
