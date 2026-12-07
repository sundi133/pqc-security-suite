import uuid
from datetime import datetime, timezone
from src.cbom.ast_scanner import CryptoFinding


def score_hndl_risk(f: CryptoFinding) -> dict:
    if f.nist_quantum_level > 0:
        return {"priority": "SAFE", "score": 0}
    score = 40
    score += 35 if f.exposure == "external" else (30 if f.exposure == "data_at_rest" else 15)
    score += 25 if f.data_ttl_years >= 10 else (15 if f.data_ttl_years >= 5 else 0)
    priority = "P0-CRITICAL" if score >= 85 else ("P1-HIGH" if score >= 65 else "P2-MEDIUM")
    return {"priority": priority, "score": min(score, 100)}


def build_cyclonedx_1_7_cbom(findings: list[CryptoFinding]) -> dict:
    components = []
    for idx, f in enumerate(findings, start=1):
        risk = score_hndl_risk(f)
        components.append({
            "type": "cryptographic-asset",
            "bom-ref": f"crypto-{f.source}-{idx}",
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
