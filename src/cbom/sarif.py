"""SARIF 2.1.0 export (GitHub code scanning, Azure DevOps, GitLab, DefectDojo) and baseline gating.

Each CBOM finding becomes a SARIF result on the exact file and line, with a stable
line-independent fingerprint, so code-scanning tools track it across commits and pull requests.
"""
from __future__ import annotations

import re

PRIORITY_ORDER = ["P0-CRITICAL", "P1-HIGH", "P2-MEDIUM", "P3-LOW"]
LEVEL = {"P0-CRITICAL": "error", "P1-HIGH": "error", "P2-MEDIUM": "warning", "P3-LOW": "note"}
SEVERITY = {"P0-CRITICAL": "9.5", "P1-HIGH": "8.0", "P2-MEDIUM": "5.5", "P3-LOW": "3.0"}
INFO_URI = "https://github.com/sundi133/pqc-security-suite"


def _props(c: dict) -> dict:
    return {p["name"]: p["value"] for p in c.get("properties", [])}


def _vulnerable(c: dict) -> bool:
    return c["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"] == 0


def _location(p: dict) -> tuple[str | None, int | None]:
    loc, src = p.get("pqc:location", ""), p.get("pqc:source", "")
    if src.startswith(("aws_kms", "k8s", "endpoint")):
        return None, None
    m = re.match(r"^(.*?):(\d+)$", loc)
    return (m.group(1), int(m.group(2))) if m else (loc or None, None)


def cbom_to_sarif(cbom: dict, statuses: dict[str, str] | None = None, version: str = "2.2.0") -> dict:
    """statuses: optional {bom-ref: "fixed" | "open" | "gave_up"} from an audit session."""
    statuses = statuses or {}
    rules: dict[str, dict] = {}
    results = []
    for c in cbom.get("components", []):
        if not _vulnerable(c):
            continue
        p = _props(c)
        prio = p.get("pqc:hndl-priority", "P2-MEDIUM")
        rule_id = f"pqc/{p.get('pqc:detector') or p.get('pqc:source', 'finding').replace(':', '-')}"
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "name": rule_id.split("/", 1)[1].replace("-", " ").title().replace(" ", ""),
                "shortDescription": {"text": f"Quantum-vulnerable cryptography ({p.get('pqc:primitive', 'crypto')})"},
                "fullDescription": {"text": "Harvest-now-decrypt-later / forgery risk once a cryptographically relevant "
                                            "quantum computer exists. NIST IR 8547 disallows these algorithms after 2035."},
                "help": {"text": p.get("pqc:remediation", ""), "markdown": f"**Remediation:** {p.get('pqc:remediation', '')}"},
                "helpUri": INFO_URI,
                "defaultConfiguration": {"level": LEVEL.get(prio, "warning")},
                "properties": {"tags": ["security", "cryptography", "post-quantum", "cbom"],
                               "security-severity": SEVERITY.get(prio, "5.5"), "precision": "high"},
            }
        status = statuses.get(c["bom-ref"], "open")
        msg = (f"{c['name']} ({p.get('pqc:primitive')}) — {prio}, HNDL {p.get('pqc:hndl-score')}, "
               f"Mosca: {p.get('pqc:mosca', 'n/a')}, NIST IR 8547: {p.get('pqc:nist-ir-8547', 'n/a')}. "
               f"{p.get('pqc:remediation', '')}")
        if status == "fixed":
            msg += " A verified fix is available in the audit pack (remediation.patch)."
        file, line = _location(p)
        loc = ({"physicalLocation": {"artifactLocation": {"uri": file, "uriBaseId": "%SRCROOT%"},
                                     **({"region": {"startLine": line}} if line else {})}}
               if file else {"logicalLocations": [{"name": p.get("pqc:location", c["bom-ref"]),
                                                   "kind": p.get("pqc:source", "resource")}]})
        result_obj = {
            "ruleId": rule_id,
            "level": "note" if (status == "fixed" or p.get("pqc:suppressed") == "true") else LEVEL.get(prio, "warning"),
            "message": {"text": msg},
            "locations": [loc],
            "partialFingerprints": {"pqcFingerprint/v1": p.get("pqc:fingerprint", c["bom-ref"])},
            "properties": {"bom-ref": c["bom-ref"], "algorithm": c["name"], "priority": prio,
                           "hndl-score": int(p.get("pqc:hndl-score", 0)), "status": status,
                           "suppressed": p.get("pqc:suppressed") == "true",
                           "evidence": p.get("pqc:evidence", "")},
        }
        if p.get("pqc:suppressed") == "true":
            result_obj["suppressions"] = [{
                "kind": "inSource",
                "status": "accepted",
                "justification": p.get("pqc:suppression-reason", "suppressed via .pqc.yaml"),
            }]
        results.append(result_obj)
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "pqc-security-suite", "version": version, "informationUri": INFO_URI,
                                "rules": list(rules.values())}},
            "results": results,
        }],
    }


def compare_to_baseline(current: dict, baseline: dict) -> dict:
    """Diff two CBOMs by fingerprint: which vulnerable findings are new, fixed or unchanged."""
    def index(cbom):
        out = {}
        for c in cbom.get("components", []):
            if _vulnerable(c):
                p = _props(c)
                out[p.get("pqc:fingerprint") or f"{c['name']}@{p.get('pqc:location')}"] = c
        return out
    cur, base = index(current), index(baseline)
    return {"new": [cur[k] for k in cur.keys() - base.keys()],
            "fixed": [base[k] for k in base.keys() - cur.keys()],
            "unchanged": [cur[k] for k in cur.keys() & base.keys()]}


def gate(components: list[dict], fail_on: str) -> list[dict]:
    """Components at or above the fail_on priority (e.g. "P1-HIGH" fails on P0 and P1), excluding suppressed ones."""
    if fail_on in ("", "none", None):
        return []
    limit = PRIORITY_ORDER.index(fail_on)
    return [c for c in components
            if _props(c).get("pqc:suppressed") != "true"
            and _props(c).get("pqc:hndl-priority") in PRIORITY_ORDER[: limit + 1]]
