"""Multi-Framework Regulatory PQC Compliance Engine & ML-DSA Attestations.

Evaluates continuous org posture (latest repo CBOMs, monitored live endpoints,
third-party vendor graph, and approved GRC waivers) against four enterprise
regulatory frameworks:

  1. NIST IR 8547        US federal / general enterprise PQC transition (2030/2035)
  2. CNSA 2.0            NSA National Security Systems (Level 5: ML-KEM-1024, ML-DSA-87, AES-256, SHA-384+)
  3. EU DORA (Art. 9)    Digital Operational Resilience Act cryptographic inventory, third-party ICT & governance
  4. PCI-DSS 4.0 / HIPAA Long-lived payment & health data (HNDL Mosca, strong TLS 1.3, no broken hashes/ciphers)

Generates ML-DSA-65/87 cryptographically signed quarterly attestations that can be
verified offline or via public attestation ID.
"""
from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timezone

import oqs

from src.agents.artifacts import load_or_create_signing_key
from src.agility.engine import CryptoAgileEngine, _oqs_sig_name
from src.platform.store import PlatformStore


def _props(comp: dict) -> dict:
    return {p["name"]: p["value"] for p in comp.get("properties") or []}


def _ctrl(cid: str, title: str, status: str, detail: str, remediation: str = "") -> dict:
    """status: 'pass' | 'partial' | 'fail' | 'not_assessed'"""
    return {"id": cid, "title": title, "status": status, "detail": detail, "remediation": remediation}


def _score_controls(controls: list[dict]) -> tuple[float, dict]:
    counts = {"pass": 0, "partial": 0, "fail": 0, "not_assessed": 0}
    pts = 0.0
    for c in controls:
        st = c["status"]
        counts[st] = counts.get(st, 0) + 1
        pts += 1.0 if st == "pass" else (0.5 if st == "partial" else 0.0)
    pct = round(100.0 * pts / len(controls), 1) if controls else 0.0
    return pct, counts


def evaluate_compliance(store: PlatformStore) -> dict:
    """Compute org-wide readiness and control-by-control scores across all 4 frameworks."""
    scans = store.latest_scans_by_repo()
    endpoints = store.list_endpoints()
    waivers = store.list_waivers()
    vendors = store.list_vendors()
    approved_fps = {w["fingerprint"] for w in waivers if w["effective_status"] == "approved"}
    expired_waivers = [w for w in waivers if w["effective_status"] == "expired"]
    pending_waivers = [w for w in waivers if w["effective_status"] == "pending"]

    all_comps: list[dict] = []
    for sc in scans:
        all_comps.extend(sc["cbom"].get("components") or [])

    active_vuln = []
    safe_comps = []
    level5_comps = []
    draft_comps = []
    broken_sym_hash = []
    aes128_comps = []
    rsa112_comps = []
    mosca_now = []
    toolchain_blockers = []
    waived_count = 0

    for c in all_comps:
        p = _props(c)
        fp = p.get("pqc:fingerprint", "")
        lvl = ((c.get("cryptoProperties") or {}).get("algorithmProperties") or {}).get("nistQuantumSecurityLevel", 0)
        is_waived = p.get("pqc:suppressed") == "true" or (fp and fp in approved_fps)
        alg_u = str(c.get("name", "")).upper()
        prim = p.get("pqc:primitive", "")
        if lvl > 0:
            safe_comps.append(c)
            if lvl >= 5 or any(k in alg_u for k in ("LMS", "HSS", "XMSS", "AES-256", "SYMMETRIC_DEFAULT")):
                level5_comps.append(c)
            continue
        if is_waived:
            waived_count += 1
            continue
        active_vuln.append(c)
        if alg_u.startswith("DRAFT-") or any(d in alg_u for d in ("KYBER", "DILITHIUM", "SPHINCS")):
            draft_comps.append(c)
        if prim in ("block-cipher", "stream-cipher", "hash"):
            if "AES-128" in alg_u or "AES128" in alg_u:
                aes128_comps.append(c)
            else:
                broken_sym_hash.append(c)
        if "deprecated after 2030" in p.get("pqc:nist-ir-8547", ""):
            rsa112_comps.append(c)
        if p.get("pqc:mosca") == "AT RISK NOW":
            mosca_now.append(c)
        if p.get("pqc:source") == "toolchain":
            toolchain_blockers.append(c)

    probed_eps = [e for e in endpoints if e.get("last_verdict")]
    pq_eps = [e for e in probed_eps if e["last_verdict"] in ("PQC_HYBRID_READY", "SSH_PQ_HYBRID_READY", "IDP_PQ_SIGNING_AVAILABLE")]
    origin_gap_eps = [e for e in probed_eps if e["last_verdict"] == "ORIGIN_GAP"]
    tls12_eps = [e for e in probed_eps if e["last_verdict"] == "TLS12_ONLY_NO_PQC"]
    cnsa_sym_eps = [e for e in probed_eps if e.get("symmetric_cnsa2") is True]
    non_cnsa_sym_eps = [e for e in probed_eps if e.get("protocol", "").startswith(("tls", "starttls")) and e.get("symmetric_cnsa2") is False]

    ref_vendors = [v for v in vendors if v.get("discovered_in_repos")]
    probed_ref_vendors = [v for v in ref_vendors if v.get("last_probed_at")]
    classical_ref_vendors = [v for v in probed_ref_vendors if v.get("last_verdict") not in ("PQC_HYBRID_READY", "SSH_PQ_HYBRID_READY", "IDP_PQ_SIGNING_AVAILABLE")]

    has_cbom = len(scans) > 0
    all_schemas_valid = has_cbom and all(sc["schema_valid"] for sc in scans)

    # ------------------------------------------------------------------ 1. NIST IR 8547
    nist_controls = [
        _ctrl(
            "NIST-1", "CycloneDX 1.7 Cryptographic Inventory (CBOM)",
            "pass" if all_schemas_valid else ("partial" if has_cbom else "fail"),
            f"{len(scans)} repo(s) inventoried, {len(all_comps)} total assets ({waived_count} waived)." if has_cbom else "No repository CBOM scans recorded yet.",
            "" if all_schemas_valid else "Run repository CBOM scans across all production services.",
        ),
        _ctrl(
            "NIST-2", "No Pre-Standard PQC Drafts (FIPS 203/204/205 Only)",
            "pass" if not draft_comps else "fail",
            "No deprecated Kyber/Dilithium/SPHINCS+ drafts detected." if not draft_comps else f"{len(draft_comps)} pre-standard draft asset(s) detected.",
            "" if not draft_comps else "Replace draft Kyber/Dilithium/SPHINCS+ with finalized FIPS 203/204/205.",
        ),
        _ctrl(
            "NIST-3", "2030 Deprecation Readiness (112-bit RSA/DH/DSA)",
            "pass" if (has_cbom and not rsa112_comps) else ("not_assessed" if not has_cbom else "fail"),
            f"{len(rsa112_comps)} 112-bit asset(s) deprecated after 2030." if has_cbom else "Scan repositories to assess 112-bit keys.",
            "" if not rsa112_comps else "Prioritize replacing RSA-2048/DH-2048/DSA before the 2030 deprecation cutoff.",
        ),
        _ctrl(
            "NIST-4", "Hybrid Post-Quantum Key Exchange on Live Endpoints",
            "pass" if (probed_eps and len(pq_eps) == len(probed_eps)) else ("partial" if pq_eps else ("fail" if probed_eps else "not_assessed")),
            f"{len(pq_eps)}/{len(probed_eps)} monitored endpoint(s) negotiate FIPS 203 ML-KEM." if probed_eps else "No live endpoints saved to continuous monitoring.",
            "" if (probed_eps and len(pq_eps) == len(probed_eps)) else "Enable X25519MLKEM768 (TLS 1.3) and mlkem768x25519-sha256 (OpenSSH 9.9+).",
        ),
        _ctrl(
            "NIST-5", "PQC-Capable Runtimes & Base Images",
            "pass" if (has_cbom and not toolchain_blockers) else ("not_assessed" if not has_cbom else "fail"),
            "No legacy runtime/OpenSSL < 3.5 blockers." if not toolchain_blockers else f"{len(toolchain_blockers)} toolchain/base-image blocker(s) found.",
            "" if not toolchain_blockers else "Upgrade base images to OpenSSL 3.5+ and runtimes to Go 1.24+, JDK 24+, Node 24+.",
        ),
    ]

    # ------------------------------------------------------------------ 2. CNSA 2.0
    cnsa_controls = [
        _ctrl(
            "CNSA-1", "Symmetric Cipher Strength (AES-256 + SHA-384/512)",
            "pass" if ((has_cbom or probed_eps) and not broken_sym_hash and not aes128_comps and not non_cnsa_sym_eps)
            else ("not_assessed" if not (has_cbom or probed_eps) else "fail"),
            f"{len(aes128_comps)} AES-128 code hit(s), {len(broken_sym_hash)} broken cipher/hash hit(s), {len(non_cnsa_sym_eps)} endpoint(s) using non-CNSA 2.0 ciphers.",
            "Enforce TLS_AES_256_GCM_SHA384 on endpoints and AES-256-GCM / SHA-384+ in code.",
        ),
        _ctrl(
            "CNSA-2", "NIST Level-5 PQC Adoption (ML-KEM-1024 / ML-DSA-87 / LMS)",
            "pass" if (level5_comps and not active_vuln) else ("partial" if level5_comps else ("fail" if has_cbom else "not_assessed")),
            f"{len(level5_comps)} Level-5 CNSA 2.0 compliant asset(s); {len(active_vuln)} classical/vulnerable asset(s) remaining.",
            "Target ML-KEM-1024, ML-DSA-87, and SP 800-208 LMS/XMSS for CNSA 2.0 exclusive compliance.",
        ),
        _ctrl(
            "CNSA-3", "No Edge-to-Origin Classical Gaps (ORIGIN_GAP)",
            "pass" if (probed_eps and not origin_gap_eps and len(pq_eps) == len(probed_eps))
            else ("fail" if origin_gap_eps or (probed_eps and len(pq_eps) < len(probed_eps)) else "not_assessed"),
            f"{len(origin_gap_eps)} origin gap(s) detected across {len(probed_eps)} monitored endpoint(s).",
            "Configure hybrid ML-KEM on both edge listeners and backend origin servers.",
        ),
        _ctrl(
            "CNSA-4", "Quantum-Resistant Audit Evidence Trail",
            "pass" if store.list_attestations(limit=1) else "partial",
            f"{len(store.list_attestations(limit=100))} ML-DSA signed compliance attestation(s) archived.",
            "Generate a signed quarterly ML-DSA attestation for auditors.",
        ),
    ]

    # ------------------------------------------------------------------ 3. EU DORA (Art. 9 ICT Crypto)
    dora_controls = [
        _ctrl(
            "DORA-1", "Complete Cryptographic Asset Inventory & Coverage Ledger",
            "pass" if all_schemas_valid else ("partial" if has_cbom else "fail"),
            f"{len(scans)} repository CBOM(s) with coverage ledgers recorded." if has_cbom else "No CBOM inventory recorded.",
            "Scan all in-scope production repositories and cloud KMS regions.",
        ),
        _ctrl(
            "DORA-2", "Third-Party ICT Vendor PQC Risk Tracking",
            "pass" if (ref_vendors and len(probed_ref_vendors) == len(ref_vendors) and not classical_ref_vendors)
            else ("partial" if probed_ref_vendors else ("fail" if ref_vendors else "not_assessed")),
            f"{len(probed_ref_vendors)}/{len(ref_vendors)} discovered third-party vendor(s) probed ({len(classical_ref_vendors)} classical-only)."
            if ref_vendors else f"{len(vendors)} seeded vendors available; scan repos to map ICT supply chain.",
            "Probe all discovered outbound SaaS/cloud vendors and track classical-only ICT dependencies.",
        ),
        _ctrl(
            "DORA-3", "Exception & Waiver Governance (No Expired Waivers)",
            "pass" if (not expired_waivers and not pending_waivers) else ("partial" if not expired_waivers else "fail"),
            f"{len(approved_fps)} active waiver(s), {len(pending_waivers)} pending review, {len(expired_waivers)} expired.",
            "" if not expired_waivers else "Review and remediate or re-approve expired cryptographic waivers.",
        ),
        _ctrl(
            "DORA-4", "Continuous Cryptographic Monitoring",
            "pass" if (len(probed_eps) >= 1 and len(scans) >= 1) else ("partial" if (probed_eps or scans) else "fail"),
            f"{len(scans)} monitored repo(s), {len(probed_eps)} monitored live endpoint(s).",
            "Maintain both continuous repository CBOM scans and scheduled live endpoint probes.",
        ),
    ]

    # ------------------------------------------------------------------ 4. PCI-DSS 4.0 / HIPAA (HNDL)
    pci_controls = [
        _ctrl(
            "PCI-1", "Zero Broken Legacy Ciphers & Hashes (MD5/SHA-1/3DES/RC4)",
            "pass" if (has_cbom and not broken_sym_hash) else ("not_assessed" if not has_cbom else "fail"),
            "No MD5, SHA-1, DES/3DES, or RC4 calls detected." if not broken_sym_hash else f"{len(broken_sym_hash)} broken cipher/hash finding(s).",
            "Remove MD5/SHA-1/3DES/RC4 immediately; use AES-256-GCM and SHA-384/SHA-512.",
        ),
        _ctrl(
            "PCI-2", "TLS 1.3 Enforced on All Monitored Endpoints",
            "pass" if (probed_eps and not tls12_eps) else ("fail" if tls12_eps else "not_assessed"),
            f"{len(tls12_eps)} TLS 1.2-only endpoint(s) across {len(probed_eps)} monitored target(s).",
            "Enable TLS 1.3 minimum on every external and internal listener.",
        ),
        _ctrl(
            "PCI-3", "Long-Lived Data HNDL Exposure (Mosca AT RISK NOW)",
            "pass" if (has_cbom and not mosca_now) else ("not_assessed" if not has_cbom else "fail"),
            f"{len(mosca_now)} active asset(s) currently Mosca AT RISK NOW (data shelf-life + migration > CRQC horizon).",
            "Prioritize P0/P1 hybrid ML-KEM key exchange and versioned AES-256-GCM envelopes for long-lived data.",
        ),
        _ctrl(
            "PCI-4", "Strong Symmetric Transport Encryption (AES-256)",
            "pass" if (probed_eps and len(cnsa_sym_eps) == len([e for e in probed_eps if e.get("protocol", "").startswith(("tls", "starttls"))]))
            else ("partial" if cnsa_sym_eps else ("fail" if non_cnsa_sym_eps else "not_assessed")),
            f"{len(cnsa_sym_eps)} endpoint(s) negotiating AES-256 + SHA-384/512; {len(non_cnsa_sym_eps)} below AES-256.",
            "Prefer TLS_AES_256_GCM_SHA384 across payment and health data endpoints.",
        ),
    ]

    frameworks = []
    for fid, name, deadline, controls in [
        ("nist-ir-8547", "NIST IR 8547", "2030 deprecate · 2035 disallow", nist_controls),
        ("cnsa-2.0", "CNSA 2.0", "2030 SW signing · 2033 web/cloud", cnsa_controls),
        ("eu-dora", "EU DORA (Art. 9)", "Active now · Continuous ICT resilience", dora_controls),
        ("pci-hipaa", "PCI-DSS 4.0 / HIPAA", "Active now · Long-lived data HNDL", pci_controls),
    ]:
        score, counts = _score_controls(controls)
        frameworks.append({
            "id": fid, "name": name, "deadline": deadline,
            "score_pct": score, "counts": counts, "controls": controls,
        })

    overall_score = round(sum(f["score_pct"] for f in frameworks) / len(frameworks), 1)
    total_assets = len(all_comps)
    readiness_pct = round(100.0 * len(safe_comps) / total_assets, 1) if total_assets else (
        round(100.0 * len(pq_eps) / len(probed_eps), 1) if probed_eps else 0.0
    )

    # Historical trend (chronological oldest -> newest)
    history = list(reversed(store.list_scans(limit=20)))
    trend = [
        {"at": h["created_at"], "repo": h["repo_name"], "compliant_pct": h["compliant_pct"],
         "vulnerable": h["vulnerable"], "hndl_weight": h["hndl_weight"]}
        for h in history
    ]

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "overall_compliance_pct": overall_score,
        "overview": {
            "repos_monitored": len(scans),
            "endpoints_monitored": len(endpoints),
            "endpoints_pq_ready": len(pq_eps),
            "total_assets": total_assets,
            "active_vulnerable": len(active_vuln),
            "safe_assets": len(safe_comps),
            "waived_assets": waived_count,
            "mosca_at_risk_now": len(mosca_now),
            "readiness_pct": readiness_pct,
            "vendors_referenced": len(ref_vendors),
            "vendors_probed": len(probed_ref_vendors),
            "vendors_classical": len(classical_ref_vendors),
            "pending_waivers": len(pending_waivers),
            "expired_waivers": len(expired_waivers),
        },
        "frameworks": frameworks,
        "trend": trend,
    }


def create_signed_attestation(
    store: PlatformStore,
    *,
    org_name: str = "Organization",
    period: str = "",
    policy_path: str = "config/policy.yaml",
    signing_key: str | None = None,
) -> dict:
    """Create and persist an ML-DSA signed quarterly compliance attestation."""
    now = datetime.now(timezone.utc)
    if not period:
        q = (now.month - 1) // 3 + 1
        period = f"{now.year}-Q{q}"
    posture = evaluate_compliance(store)
    engine = CryptoAgileEngine(policy_path)
    key_path = signing_key or os.environ.get("PQC_SIGNING_KEY") or None
    pk, sk, persistence = load_or_create_signing_key(key_path, engine.sig_alg)
    pk_sha = hashlib.sha256(pk).hexdigest()

    tenant = None
    if getattr(store, "multi_tenant", False) and getattr(store, "org_id", None):
        # Shared SaaS signer: bind the statement to the tenant's registered identity so one
        # organization cannot issue an attestation in another organization's name.
        org = store.get_organization(store.org_id) or {}
        org_name = org.get("name") or org_name
        tenant = {"org_id": store.org_id, "slug": org.get("slug", "")}

    payload = {
        "attestation_version": "1.0",
        "issued_at": now.isoformat(),
        "organization": org_name,
        "period": period,
        "overall_compliance_pct": posture["overall_compliance_pct"],
        "overview": posture["overview"],
        "frameworks": [
            {"id": f["id"], "name": f["name"], "score_pct": f["score_pct"], "counts": f["counts"], "controls": f["controls"]}
            for f in posture["frameworks"]
        ],
        "signer": {
            "algorithm": engine.sig_alg,
            "public_key_sha256": pk_sha,
            "key_persistence": persistence,
        },
    }
    if tenant is not None:
        payload["tenant"] = tenant
    payload_bytes = json.dumps(payload, sort_keys=True, indent=2).encode("utf-8")
    with oqs.Signature(_oqs_sig_name(engine.sig_alg), sk) as s:
        sig = s.sign(payload_bytes)

    return store.record_attestation(
        org_name=org_name,
        period=period,
        overall_score=posture["overall_compliance_pct"],
        signature_alg=engine.sig_alg,
        public_key_sha256=pk_sha,
        public_key_hex=pk.hex(),
        signature_hex=sig.hex(),
        payload=payload,
    )


def verify_attestation_record(att: dict, pinned_pubkey_hex: str | None = None) -> dict:
    """Cryptographically verify a stored attestation's ML-DSA signature and key fingerprint."""
    payload_bytes = json.dumps(att["payload"], sort_keys=True, indent=2).encode("utf-8")
    sig = bytes.fromhex(att["signature_hex"])
    pk = bytes.fromhex(pinned_pubkey_hex.strip()) if pinned_pubkey_hex else bytes.fromhex(att["public_key_hex"])
    alg = att["signature_alg"]
    with oqs.Signature(_oqs_sig_name(alg)) as s:
        sig_ok = s.verify(payload_bytes, sig, pk)
    fp_ok = hashlib.sha256(pk).hexdigest() == att["public_key_sha256"]
    problems = []
    if not sig_ok:
        problems.append("ML-DSA signature verification failed")
    if not fp_ok:
        problems.append("signer public key SHA-256 mismatch")
    return {
        "valid": not problems,
        "problems": problems,
        "attestation_id": att["id"],
        "organization": att["org_name"],
        "period": att["period"],
        "signature_alg": alg,
        "public_key_sha256": att["public_key_sha256"],
        "identity_pinned": bool(pinned_pubkey_hex),
    }


def render_board_report_markdown(posture: dict, org_name: str = "Organization") -> str:
    """Render an executive Board / Auditor Markdown compliance report."""
    ov = posture["overview"]
    lines = [
        f"# Post-Quantum Cryptography Compliance Report — {org_name}",
        f"Generated: {posture['generated_at']}",
        "",
        "## Executive Posture",
        f"- **Overall Multi-Framework Compliance:** **{posture['overall_compliance_pct']}%**",
        f"- **Cryptographic Readiness:** {ov['readiness_pct']}% ({ov['safe_assets']}/{ov['total_assets']} compliant assets, {ov['waived_assets']} formally waived)",
        f"- **Mosca `AT RISK NOW`:** {ov['mosca_at_risk_now']} asset(s) carrying data that outlives the CRQC horizon",
        f"- **Monitored Infrastructure:** {ov['repos_monitored']} repository(ies), {ov['endpoints_monitored']} live endpoint(s) ({ov['endpoints_pq_ready']} PQC-ready)",
        f"- **Third-Party ICT Vendors:** {ov['vendors_referenced']} referenced ({ov['vendors_probed']} probed, {ov['vendors_classical']} classical-only)",
        f"- **Waiver Governance:** {ov['pending_waivers']} pending review, {ov['expired_waivers']} expired",
        "",
        "## Regulatory Framework Scorecards",
        "| Framework | Target Horizon | Score | Pass | Partial | Fail |",
        "|---|---|---|---|---|---|",
    ]
    for fw in posture["frameworks"]:
        c = fw["counts"]
        lines.append(f"| **{fw['name']}** | {fw['deadline']} | **{fw['score_pct']}%** | {c['pass']} | {c['partial']} | {c['fail']} |")
    for fw in posture["frameworks"]:
        lines += ["", f"### {fw['name']} ({fw['score_pct']}%)"]
        for ctrl in fw["controls"]:
            lines.append(f"- **[{ctrl['status'].upper()}] {ctrl['id']} — {ctrl['title']}:** {ctrl['detail']}")
            if ctrl.get("remediation"):
                lines.append(f"  - *Action:* {ctrl['remediation']}")
    return "\n".join(lines) + "\n"
