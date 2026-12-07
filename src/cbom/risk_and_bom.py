import uuid
from datetime import datetime, timezone
from src.cbom.ast_scanner import CryptoFinding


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
    if score >= 85:
        priority = "P0-CRITICAL"
    elif score >= 65:
        priority = "P1-HIGH"
    elif score >= 50:
        priority = "P2-MEDIUM"
    else:
        priority = "P3-LOW"
    return {"priority": priority, "score": max(0, min(score, 100))}


def build_cyclonedx_1_7_cbom(findings: list[CryptoFinding]) -> dict:
    components = []
    for idx, f in enumerate(findings, start=1):
        risk = score_hndl_risk(f)
        components.append({
            "type": "cryptographic-asset",
            "bom-ref": f"crypto-{idx:03d}",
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
                *([{"name": "pqc:detector", "value": f.detector}] if getattr(f, "detector", "") else []),
                *([{"name": "pqc:evidence", "value": f.evidence}] if getattr(f, "evidence", "") else []),
            ],
        })
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "tools": {"components": [{"type": "application", "name": "pqc-cbom-engine", "version": "2.1.0"}]},
        },
        "components": components,
    }
