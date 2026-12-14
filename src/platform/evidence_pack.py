"""Breakthrough 5: One-Click ML-DSA Signed Auditor Evidence Pack (.zip) & Migration ROI Simulator.

1. `simulate_migration_roadmap`: models engineering days, 2-week sprints, budget ($), and
   wave-by-wave risk burn-down dynamically for any CRQC horizon year (2028..2040).
2. `build_auditor_evidence_pack_zip`: generates a tamper-evident, FIPS 204 ML-DSA signed
   `.zip` bundle containing CBOM 1.7, compliance scorecards, Board Report, canary rollout proofs,
   monitored endpoints, vendor graph, waivers, shadow-crypto flows, Human+Agent audit trail,
   and SHA-256 MANIFEST.json + MANIFEST.sig + prover.pub.
3. `verify_evidence_pack_zip`: offline cryptographic verifier for every artifact hash + ML-DSA signature.
"""
from __future__ import annotations

import hashlib
import io
import json
import math
import os
import zipfile
from datetime import datetime, timezone

import oqs

from src.agents.artifacts import load_or_create_signing_key
from src.agility.engine import CryptoAgileEngine, _oqs_sig_name
from src.platform.frameworks import evaluate_compliance, render_board_report_markdown
from src.platform.store import PlatformStore


def simulate_migration_roadmap(
    store: PlatformStore,
    *,
    crqc_year: int = 2035,
    eng_day_rate: int = 1200,
    team_size: int = 3,
) -> dict:
    """Dynamically simulate Mosca HNDL exposure, engineering sprints, budget, and 3-wave rollout plan."""
    horizon = max(2028, min(2042, int(crqc_year)))
    rate = max(200, min(10000, int(eng_day_rate)))
    devs = max(1, min(50, int(team_size)))
    now_year = datetime.now(timezone.utc).year

    posture = evaluate_compliance(store)
    scans = store.latest_scans_by_repo()
    approved_waivers = store.active_waiver_fingerprints()
    endpoints = store.list_endpoints()
    vendors = store.list_vendors(only_referenced=True)
    shadow_vuln = [f for f in store.list_runtime_flows(limit=200, only_shadow=True) if f["pqc_status"] != "PQC_HYBRID"]

    p0_p1 = 0
    p2_p3 = 0
    mosca_at_risk_for_horizon = 0
    for s in scans:
        for c in (s.get("cbom") or {}).get("components") or []:
            props = {p["name"]: p["value"] for p in c.get("properties") or []}
            lvl = ((c.get("cryptoProperties") or {}).get("algorithmProperties") or {}).get("nistQuantumSecurityLevel", 0)
            if lvl > 0:
                continue
            if props.get("pqc:suppressed") == "true" or props.get("pqc:fingerprint", "") in approved_waivers:
                continue
            prio = props.get("pqc:hndl-priority", "P2-MEDIUM")
            if prio in ("P0-CRITICAL", "P1-HIGH"):
                p0_p1 += 1
            else:
                p2_p3 += 1
            # Re-evaluate Mosca inequality against selected CRQC year (default data_ttl=5y, migration=2y)
            ttl = 10 if prio == "P0-CRITICAL" else (5 if prio == "P1-HIGH" else 3)
            try:
                if "pqc:data-ttl-years" in props:
                    ttl = int(float(props["pqc:data-ttl-years"]))
            except ValueError:
                pass
            if now_year + ttl + 2 >= horizon or props.get("pqc:mosca") == "AT RISK NOW":
                mosca_at_risk_for_horizon += 1

    classical_eps = sum(
        1 for ep in endpoints
        if ep.get("last_verdict") not in ("PQC_HYBRID_READY", "SSH_PQ_HYBRID_READY", "IDP_PQ_SIGNING_AVAILABLE")
    )
    classical_vendors = sum(
        1 for v in vendors
        if v.get("last_verdict") and v["last_verdict"] not in ("PQC_HYBRID_READY", "IDP_PQ_SIGNING_AVAILABLE")
    )
    shadow_hosts = len({f["dst_host"] for f in shadow_vuln})

    # Wave effort estimates (engineering days)
    w1_days = round(max(2.0, classical_eps * 2.0 + shadow_hosts * 1.5), 1) if (classical_eps or shadow_hosts) else 2.0
    w2_days = round(p0_p1 * 3.0 + (2.0 if mosca_at_risk_for_horizon else 0.0), 1)
    w3_days = round(p2_p3 * 1.5 + classical_vendors * 1.0 + 3.0, 1)  # +3d for ML-DSA PKI staging lab
    total_days = round(w1_days + w2_days + w3_days, 1)
    sprint_capacity = devs * 10.0  # 10 eng-days per 2-week sprint per engineer
    total_sprints = max(1, math.ceil(total_days / sprint_capacity))
    budget_usd = int(round(total_days * rate))

    base_score = float(posture["overall_compliance_pct"])
    w1_score = round(min(100.0, max(base_score, base_score + (100.0 - base_score) * 0.35)), 1)
    w2_score = round(min(100.0, max(w1_score, base_score + (100.0 - base_score) * 0.78)), 1)
    w3_score = 100.0

    waves = [
        {
            "wave": 1,
            "name": "Wave 1 · Perimeter Hybrid TLS & Shadow Crypto",
            "window": "Days 1–30",
            "scope": f"{classical_eps} classical endpoint(s), {shadow_hosts} undocumented shadow-crypto destination(s), PQC Canary Matrix sign-off",
            "eng_days": w1_days,
            "budget_usd": int(round(w1_days * rate)),
            "projected_score_pct": w1_score,
        },
        {
            "wave": 2,
            "name": "Wave 2 · P0/P1 Mosca AT RISK NOW Code & Data-at-Rest",
            "window": "Days 31–90",
            "scope": f"{p0_p1} P0/P1 code/storage finding(s) ({mosca_at_risk_for_horizon} Mosca at-risk at {horizon} horizon), hybrid ML-KEM zero-downtime envelopes",
            "eng_days": w2_days,
            "budget_usd": int(round(w2_days * rate)),
            "projected_score_pct": w2_score,
        },
        {
            "wave": 3,
            "name": "Wave 3 · PKI ML-DSA Certs, Long-Tail Code & Vendor Supply Chain",
            "window": "Days 91–180",
            "scope": f"{p2_p3} P2/P3 finding(s), {classical_vendors} classical vendor(s), FIPS 204 ML-DSA certificate chain stress testing",
            "eng_days": w3_days,
            "budget_usd": int(round(w3_days * rate)),
            "projected_score_pct": w3_score,
        },
    ]

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "assumptions": {
            "crqc_year": horizon,
            "eng_day_rate_usd": rate,
            "team_size": devs,
        },
        "current_compliance_pct": base_score,
        "mosca_at_risk_at_horizon": mosca_at_risk_for_horizon,
        "total_eng_days": total_days,
        "estimated_sprints": total_sprints,
        "estimated_weeks": total_sprints * 2,
        "estimated_budget_usd": budget_usd,
        "waves": waves,
    }


def build_auditor_evidence_pack_zip(
    store: PlatformStore,
    *,
    org_name: str = "Organization",
    policy_path: str = "config/policy.yaml",
    signing_key: str | None = None,
) -> tuple[bytes, dict]:
    """Generate a tamper-evident, FIPS 204 ML-DSA signed Regulatory Auditor Evidence Bundle (.zip)."""
    now = datetime.now(timezone.utc)
    posture = evaluate_compliance(store)
    roadmap = simulate_migration_roadmap(store)
    board_md = render_board_report_markdown(posture, org_name=org_name)

    scans = store.latest_scans_by_repo()
    merged_components: list[dict] = []
    for s in scans:
        for c in (s.get("cbom") or {}).get("components") or []:
            merged_components.append(c)

    merged_cbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "version": 1,
        "metadata": {
            "timestamp": now.isoformat(),
            "component": {"type": "application", "name": org_name},
        },
        "components": merged_components,
    }

    artifacts: dict[str, bytes] = {
        "BOARD-REPORT.md": board_md.encode("utf-8"),
        "COMPLIANCE-POSTURE.json": json.dumps(posture, sort_keys=True, indent=2).encode("utf-8"),
        "MIGRATION-ROADMAP-ROI.json": json.dumps(roadmap, sort_keys=True, indent=2).encode("utf-8"),
        "CBOM-CYCLONEDX-1.7.json": json.dumps(merged_cbom, sort_keys=True, indent=2).encode("utf-8"),
        "MONITORED-ENDPOINTS.json": json.dumps(store.list_endpoints(), sort_keys=True, indent=2).encode("utf-8"),
        "CANARY-ROLLOUT-PROOFS.json": json.dumps(store.list_canary_runs(limit=50), sort_keys=True, indent=2).encode("utf-8"),
        "VENDOR-PQC-GRAPH.json": json.dumps(store.list_vendors(), sort_keys=True, indent=2).encode("utf-8"),
        "WAIVERS-GOVERNANCE.json": json.dumps(store.list_waivers(), sort_keys=True, indent=2).encode("utf-8"),
        "RUNTIME-SHADOW-FLOWS.json": json.dumps(store.list_runtime_flows(limit=200), sort_keys=True, indent=2).encode("utf-8"),
        "HUMAN-AGENT-AUDIT-TRAIL.json": json.dumps(store.list_activity(limit=200), sort_keys=True, indent=2).encode("utf-8"),
        "SIGNED-ATTESTATIONS.json": json.dumps(store.list_attestations(limit=50), sort_keys=True, indent=2).encode("utf-8"),
    }

    engine = CryptoAgileEngine(policy_path)
    key_path = signing_key or os.environ.get("PQC_SIGNING_KEY") or None
    pk, sk, persistence = load_or_create_signing_key(key_path, engine.sig_alg)
    pk_sha = hashlib.sha256(pk).hexdigest()

    manifest = {
        "bundle_format": "pqc-auditor-evidence-pack-v1",
        "generated_at": now.isoformat(),
        "organization": org_name,
        "overall_compliance_pct": posture["overall_compliance_pct"],
        "signature_alg": engine.sig_alg,
        "public_key_sha256": pk_sha,
        "key_persistence": persistence,
        "artifacts": {
            fname: {"sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)}
            for fname, data in sorted(artifacts.items())
        },
    }
    manifest_bytes = json.dumps(manifest, sort_keys=True, indent=2).encode("utf-8")
    with oqs.Signature(_oqs_sig_name(engine.sig_alg), sk) as signer:
        sig = signer.sign(manifest_bytes)

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for fname, data in sorted(artifacts.items()):
            zf.writestr(fname, data)
        zf.writestr("MANIFEST.json", manifest_bytes)
        zf.writestr("MANIFEST.sig", sig.hex())
        zf.writestr("prover.pub", pk.hex())

    return buf.getvalue(), manifest


def verify_evidence_pack_zip(zip_bytes: bytes, pinned_pubkey_hex: str | None = None) -> dict:
    """Cryptographically verify an Auditor Evidence Pack (.zip) offline."""
    problems: list[str] = []
    with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
        names = set(zf.namelist())
        for req in ("MANIFEST.json", "MANIFEST.sig", "prover.pub"):
            if req not in names:
                return {"valid": False, "problems": [f"Missing required file: {req}"]}
        manifest_bytes = zf.read("MANIFEST.json")
        manifest = json.loads(manifest_bytes.decode("utf-8"))
        sig = bytes.fromhex(zf.read("MANIFEST.sig").decode("ascii").strip())
        pk_hex = zf.read("prover.pub").decode("ascii").strip()
        pk = bytes.fromhex(pk_hex)

        if pinned_pubkey_hex and pk_hex.lower() != pinned_pubkey_hex.strip().lower():
            problems.append("Signer public key does not match pinned key.")

        sig_alg = manifest.get("signature_alg", "ML-DSA-65")
        try:
            with oqs.Signature(_oqs_sig_name(sig_alg)) as verifier:
                if not verifier.verify(manifest_bytes, sig, pk):
                    problems.append(f"Invalid {sig_alg} signature on MANIFEST.json.")
        except Exception as exc:  # noqa: BLE001
            problems.append(f"Signature verification error: {exc}")

        checked = 0
        for fname, meta in (manifest.get("artifacts") or {}).items():
            if fname not in names:
                problems.append(f"Missing artifact declared in manifest: {fname}")
                continue
            actual = hashlib.sha256(zf.read(fname)).hexdigest()
            if actual != meta.get("sha256"):
                problems.append(f"SHA-256 mismatch on {fname}")
            checked += 1

    return {
        "valid": not problems,
        "problems": problems,
        "organization": manifest.get("organization"),
        "signature_alg": manifest.get("signature_alg"),
        "public_key_sha256": hashlib.sha256(pk).hexdigest(),
        "artifacts_checked": checked,
    }
