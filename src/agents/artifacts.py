"""Audit artifacts: remediation plan, readiness scoring, ML-DSA signing, executive report, verification."""
from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path

import oqs

PRIORITIES = ["P0-CRITICAL", "P1-HIGH", "P2-MEDIUM", "P3-LOW"]
PHASE_TITLES = {
    "P0-CRITICAL": "Phase 1 — P0-CRITICAL: immediate harvest-now-decrypt-later exposure (external key establishment, long-lived data)",
    "P1-HIGH": "Phase 2 — P1-HIGH: internal mTLS, KMS and data-at-rest envelopes",
    "P2-MEDIUM": "Phase 3 — P2-MEDIUM: shorter-lived data, external signatures",
    "P3-LOW": "Phase 4 — P3-LOW: internal signing and long-tail cleanup (no HNDL exposure)",
}
REGULATORY = [
    "**NIST IR 8547:** quantum-vulnerable RSA/ECC/DH deprecated after 2030, disallowed after 2035.",
    "**CNSA 2.0 / EO 14412 / OMB M-26-15:** ML-KEM key establishment by 2030; ML-DSA signatures by 2031.",
    "**FIPS 203 / 204 / 205:** ML-KEM, ML-DSA, SLH-DSA are the approved replacements.",
]
ARTIFACT_FILES = [
    "cbom-before.json", "cbom-after.json", "coverage-ledger.json", "endpoint-transcripts.json",
    "REMEDIATION-PLAN.md", "remediation.patch", "agent-trace.jsonl", "findings.sarif",
]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def props(component: dict) -> dict:
    return {p["name"]: p["value"] for p in component.get("properties", [])}


def vulnerable(component: dict) -> bool:
    return component["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"] == 0


def risk_weight(cbom: dict) -> int:
    return sum(int(props(c).get("pqc:hndl-score", 0)) for c in cbom.get("components", []) if vulnerable(c))


def readiness(cbom_before: dict, cbom_after: dict) -> dict:
    """Risk-weighted Quantum Readiness: share of HNDL-weighted exposure removed, plus raw counts."""
    before_w, after_w = risk_weight(cbom_before), risk_weight(cbom_after)
    vb = sum(1 for c in cbom_before.get("components", []) if vulnerable(c))
    va = sum(1 for c in cbom_after.get("components", []) if vulnerable(c))
    tb = len(cbom_before.get("components", []))
    ta = len(cbom_after.get("components", []))
    return {
        "vulnerable_before": vb,
        "vulnerable_after": va,
        "assets_before": tb,
        "assets_after": ta,
        "compliant_pct_before": round(100.0 * (tb - vb) / tb, 1) if tb else 100.0,
        "compliant_pct_after": round(100.0 * (ta - va) / ta, 1) if ta else 100.0,
        "risk_reduction_pct": round(100.0 * (before_w - after_w) / before_w, 1) if before_w else 0.0,
    }


def render_plan(cbom: dict, endpoints: list[dict], patches: list[dict], rejected: list[dict], ledger: dict | None) -> str:
    fixed = {p["finding_id"]: p for p in patches}
    failed: dict[str, list] = {}
    for r in rejected:
        failed.setdefault(r.get("finding_id", ""), []).append(r)

    buckets: dict[str, list[str]] = {p: [] for p in PRIORITIES}
    for c in sorted(cbom.get("components", []), key=lambda c: -int(props(c).get("pqc:hndl-score", 0))):
        pr = props(c)
        prio = pr.get("pqc:hndl-priority", "P2-MEDIUM")
        if prio not in buckets:
            continue
        ref = c["bom-ref"]
        if ref in fixed:
            status = f"✅ fixed — verified patch `{fixed[ref]['patch_file']}`"
        elif ref in failed:
            status = f"⚠️ attempted {len(failed[ref])}× — no verified fix (needs engineer)"
        else:
            status = "⬜ open"
        evidence = f" — `{pr['pqc:evidence']}`" if pr.get("pqc:evidence") else ""
        buckets[prio].append(
            f"| `{ref}` | **{c['name']}** | `{pr.get('pqc:location')}`{evidence} | {pr.get('pqc:hndl-score')} | "
            f"{pr.get('pqc:mosca', '')} | {pr.get('pqc:nist-ir-8547', '')} | {pr.get('pqc:remediation')} | {status} |")

    lines = [
        "# PQC Migration & Remediation Plan",
        f"Generated: {datetime.now(timezone.utc).isoformat()}",
        "",
        "## Regulatory anchors",
        *[f"- {r}" for r in REGULATORY],
        "",
        "Priorities are sequenced by Harvest-Now-Decrypt-Later (HNDL) risk: exposure × data lifetime, with "
        "key establishment / encryption ranked above signatures (signatures cannot be harvested today).",
        "",
        "**Mosca:** `AT RISK NOW` means data lifetime + migration time exceeds the time left before the planning "
        f"CRQC year ({cbom.get('metadata', {}).get('properties', [{}])[0].get('value', '2035')}): traffic or data "
        "captured today will still be sensitive when it can be decrypted.",
    ]
    for prio in PRIORITIES:
        lines += ["", f"## {PHASE_TITLES[prio]}"]
        if buckets[prio]:
            lines += ["| ID | Algorithm | Location | HNDL | Mosca | NIST IR 8547 | Remediation | Status |",
                      "|---|---|---|---|---|---|---|---|", *buckets[prio]]
        else:
            lines.append("- None detected.")

    lines += ["", "## Live endpoint red-team findings"]
    if endpoints:
        lines += ["| Target | Protocol | Verdict | Key exchange | PQ groups | Certificate / signing | Remediation |",
                  "|---|---|---|---|---|---|---|"]
        for ep in endpoints:
            grp = ep.get("key_exchange") or ep.get("pqc_probe", {}).get("negotiated_group", "NONE")
            target = ep["target"] + (f" (origin {ep['origin']})" if ep.get("origin") else "")
            cert = ep.get("certificate") or {}
            auth = (f"{cert['leaf_key']} / {cert.get('leaf_signature')}, expires {cert.get('leaf_expires')}"
                    if cert.get("leaf_key") else ", ".join(ep.get("signing_key_types") or ep.get("host_key_algorithms", [])[:3]))
            groups = ", ".join(ep.get("pq_groups_supported") or ep.get("pq_kex_offered") or []) or "none"
            lines.append(f"| `{target}` | {ep.get('protocol', 'tls')} | `{ep['verdict']}` | `{grp}` | {groups} | "
                         f"{auth or 'n/a'} | {ep['remediation']} |")
    else:
        lines.append("- No endpoints probed.")

    outbound = (ledger or {}).get("outbound_endpoints") or {}
    probed = {ep["target"].rsplit(":", 1)[0].strip("[]") for ep in endpoints}
    if outbound:
        lines += ["", "## Outbound dependencies (crypto supply chain)",
                  "Endpoints this code connects to. Their key exchange protects your data in transit too: a classical "
                  "far end makes the session harvestable however well your own edge is configured.",
                  "| Host | Schemes | Referenced at | Probed |", "|---|---|---|---|"]
        for host, info in list(outbound.items())[:40]:
            lines.append(f"| `{host}` | {', '.join(info['schemes'])} | {', '.join(f'`{x}`' for x in info['locations'])} "
                         f"| {'yes' if host in probed else 'no'} |")
    libs = (ledger or {}).get("crypto_libraries") or []
    if libs:
        lines += ["", "## Crypto libraries (dependency manifests)",
                  "Classical libraries need a migration path; `pqc-capable` ones ship ML-KEM / ML-DSA but default to "
                  "classical. *Hidden usage* means the library is imported where no crypto was detected: the algorithm "
                  "is chosen somewhere the scanner cannot see (config, reflection) — review those files.",
                  "| Library | Ecosystem | Version | Category | Declared in | Imported by | Hidden usage | Note |",
                  "|---|---|---|---|---|---|---|---|"]
        for lib in libs[:60]:
            imp = lib.get("imported_by") or []
            lines.append(f"| `{lib['name']}` | {lib['ecosystem']} | {lib.get('version') or '?'} | **{lib['category']}** | "
                         f"`{lib['manifest']}` | {len(imp)} file(s) | "
                         f"{', '.join(f'`{x}`' for x in lib.get('imported_without_detected_crypto', [])[:3]) or '—'} | "
                         f"{lib['note']} |")
    agent = [c for c in cbom.get("components", []) if props(c).get("pqc:source", "").startswith("agent:hunter")]
    if agent:
        lines += ["", "## Agent-reported findings (Hunter) — reviewer must confirm",
                  "Found by the agent's reasoning, checked against the file, but not re-detectable by the deterministic "
                  "scanner. They are excluded from the readiness percentage.",
                  "| ID | Algorithm | Location | Evidence | Reasoning |", "|---|---|---|---|---|"]
        for c in agent:
            pr = props(c)
            lines.append(f"| `{c['bom-ref']}` | {c['name']} | `{pr.get('pqc:location')}` | `{pr.get('pqc:evidence', '')}` | "
                         f"{pr.get('pqc:agent-reasoning', '')[:300]} |")
    oracle_fixes = [p for p in patches if p.get("oracle")]
    if oracle_fixes:
        lines += ["", "## Verification evidence (test oracle)",
                  "| Finding | Sandbox | Baseline tests | Mutation check | Result |", "|---|---|---|---|---|"]
        for p in oracle_fixes:
            o = p["oracle"]
            lines.append(f"| `{p['finding_id']}` | {o.get('sandbox')} `{o.get('image') or ''}` | "
                         f"{o.get('baseline_tests') if o.get('baseline_tests') is not None else '?'} | "
                         f"{o.get('mutation') or 'n/a'} | {p['tests']} |")
    if ledger:
        ns = ledger.get("not_scanned", {})
        lines += [
            "", "## Coverage gaps (review manually)",
            f"- Files scanned: {ledger.get('files_scanned')} of {ledger.get('files_seen')} "
            f"({ledger.get('coverage_pct')}%).",
            f"- Unsupported file types: {ns.get('unsupported_extensions') or 'none'}",
            f"- Parse errors: {len(ns.get('parse_errors', []))}; oversized files: {len(ns.get('oversized_files', []))}",
        ]
        for name, sc in ledger.get("scanners", {}).items():
            if sc.get("status") != "ok":
                lines.append(f"- Scanner `{name}`: **{sc.get('status')}** — {sc.get('note', '')}")
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------- signing
def _encrypt_key_blob(sk: bytes, sig_alg: str, passphrase: str) -> str:
    import base64
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    salt = os.urandom(16)
    nonce = os.urandom(12)
    kek = hashlib.scrypt(passphrase.encode("utf-8"), salt=salt, n=2**14, r=8, p=1, dklen=32)
    aad = f"pqc-key-v1|{sig_alg}".encode("utf-8")
    ct = AESGCM(kek).encrypt(nonce, sk, aad)
    return json.dumps({
        "format": "pqc-key-v1",
        "alg": sig_alg,
        "kdf": "scrypt",
        "n": 16384,
        "r": 8,
        "p": 1,
        "salt": base64.b64encode(salt).decode("ascii"),
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ciphertext": base64.b64encode(ct).decode("ascii"),
    }, indent=2)


def _decrypt_key_blob(raw: str, sig_alg: str, passphrase: str | None) -> tuple[bytes, str]:
    import base64
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    stripped = raw.strip()
    if stripped.startswith("{"):
        data = json.loads(stripped)
        if data.get("format") != "pqc-key-v1":
            raise ValueError(f"Unsupported signing key format: {data.get('format')!r}")
        if not passphrase:
            raise ValueError("Signing key is encrypted; set PQC_SIGNING_KEY_PASSPHRASE to unlock it.")
        salt = base64.b64decode(data["salt"])
        nonce = base64.b64decode(data["nonce"])
        ct = base64.b64decode(data["ciphertext"])
        kek = hashlib.scrypt(
            passphrase.encode("utf-8"),
            salt=salt,
            n=int(data.get("n", 16384)),
            r=int(data.get("r", 8)),
            p=int(data.get("p", 1)),
            dklen=32,
        )
        aad = f"pqc-key-v1|{data.get('alg', sig_alg)}".encode("utf-8")
        return AESGCM(kek).decrypt(nonce, ct, aad), "persistent-encrypted"
    return bytes.fromhex(stripped), "persistent"


def load_or_create_signing_key(path: str | None, sig_alg: str, passphrase: str | None = None) -> tuple[bytes, bytes, str]:
    """Return (public_key, secret_key, persistence). A persistent key lets auditors pin the prover identity.

    When `passphrase` (or `PQC_SIGNING_KEY_PASSPHRASE`) is set, the secret key is encrypted at rest
    with scrypt + AES-256-GCM (`pqc-key-v1`) instead of stored as plaintext hex.
    """
    from src.agility.engine import _oqs_sig_name
    oqs_alg = _oqs_sig_name(sig_alg)
    pw = passphrase if passphrase is not None else os.environ.get("PQC_SIGNING_KEY_PASSPHRASE")
    if path:
        sk_path, pk_path = Path(path), Path(str(path) + ".pub")
        if sk_path.exists() and pk_path.exists():
            sk, mode = _decrypt_key_blob(sk_path.read_text(encoding="utf-8"), sig_alg, pw)
            return bytes.fromhex(pk_path.read_text(encoding="utf-8").strip()), sk, mode
        with oqs.Signature(oqs_alg) as s:
            pk = s.generate_keypair()
            sk = s.export_secret_key()
        sk_path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(sk_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            if pw:
                fh.write(_encrypt_key_blob(sk, sig_alg, pw))
                mode = "persistent-encrypted"
            else:
                fh.write(sk.hex())
                mode = "persistent"
        pk_path.write_text(pk.hex(), encoding="utf-8")
        return pk, sk, mode
    with oqs.Signature(oqs_alg) as s:
        pk = s.generate_keypair()
        return pk, s.export_secret_key(), "ephemeral"


def sign_bundle(out: Path, bundle: dict, sig_alg: str, signing_key: str | None,
                keys: tuple[bytes, bytes, str] | None = None) -> dict:
    from src.agility.engine import _oqs_sig_name
    pk, sk, persistence = keys or load_or_create_signing_key(signing_key, sig_alg)
    bundle["signer"] = {
        "algorithm": sig_alg,
        "public_key_sha256": hashlib.sha256(pk).hexdigest(),
        "key_persistence": persistence,
    }
    payload = json.dumps(bundle, sort_keys=True, indent=2).encode()
    with oqs.Signature(_oqs_sig_name(sig_alg), sk) as s:
        signature = s.sign(payload)
    (out / "proof-bundle.json").write_bytes(payload)
    (out / "proof-bundle.sig").write_bytes(signature)
    (out / "prover-mldsa-pk.hex").write_text(pk.hex())
    return {"bundle_sha256": hashlib.sha256(payload).hexdigest(), "signature_alg": sig_alg,
            "public_key_sha256": bundle["signer"]["public_key_sha256"], "key_persistence": persistence}


def verify_audit_pack(pack_dir: str, pinned_pubkey_hex: str | None = None) -> dict:
    """Check the ML-DSA signature and every artifact hash recorded in the proof bundle."""
    from src.agility.engine import _oqs_sig_name
    out = Path(pack_dir)
    payload = (out / "proof-bundle.json").read_bytes()
    bundle = json.loads(payload)
    signature = (out / "proof-bundle.sig").read_bytes()
    shipped_pk = bytes.fromhex((out / "prover-mldsa-pk.hex").read_text().strip())
    pk = bytes.fromhex(pinned_pubkey_hex.strip()) if pinned_pubkey_hex else shipped_pk
    alg = bundle["signer"]["algorithm"]
    with oqs.Signature(_oqs_sig_name(alg)) as s:
        sig_ok = s.verify(payload, signature, pk)
    problems = []
    if not sig_ok:
        problems.append("signature does not verify")
    if hashlib.sha256(pk).hexdigest() != bundle["signer"]["public_key_sha256"]:
        problems.append("signer public key fingerprint mismatch")
    for name, digest in bundle.get("artifacts", {}).items():
        f = out / name
        if not f.exists():
            problems.append(f"missing artifact {name}")
        elif sha256_file(f) != digest:
            problems.append(f"artifact modified: {name}")
    return {
        "valid": not problems,
        "problems": problems,
        "signature_alg": alg,
        "identity_pinned": bool(pinned_pubkey_hex),
        "artifacts_checked": len(bundle.get("artifacts", {})),
    }


def render_executive_report(bundle: dict, endpoints: list[dict]) -> str:
    r = bundle["readiness"]
    prio = bundle["priority_counts_before"]
    sur = bundle["surgeon"]
    signer = bundle["signer"]
    lines = [
        "# Executive PQC Readiness Report",
        "",
        f"- **Run:** `{bundle['run_id']}` — repository `{bundle['repository']}`",
        f"- **Quantum-vulnerable assets:** {r['vulnerable_before']} before → **{r['vulnerable_after']} after** remediation",
        f"- **HNDL risk reduction:** **{r['risk_reduction_pct']}%** (risk-weighted)",
        f"- **Compliant share of inventory:** {r['compliant_pct_before']}% → {r['compliant_pct_after']}%",
        f"- **Priority breakdown (before):** " + ", ".join(f"{k}: {v}" for k, v in prio.items()),
        f"- **Already at risk (Mosca):** {bundle.get('mosca_at_risk_now', 'n/a')} assets carry data that outlives "
        "the quantum horizon",
        f"- **Inventory by layer:** " + ", ".join(f"{k}: {v}" for k, v in bundle.get("inventory_by_layer", {}).items()),
        f"- **Verified fixes:** {sur['verified_patches']} (rejected attempts: {sur['rejected_attempts']}); "
        f"sandbox isolation: `{', '.join(sur['isolation_modes']) or 'n/a'}`",
        f"- **Endpoints probed:** {len(endpoints)}",
        *([f"- **Agent-reported (Hunter):** {bundle['hunter']['reported']} findings "
           f"({bundle['hunter']['fixed']} fixed, {bundle['hunter']['rejected_reports']} reports rejected by evidence "
           "checks); excluded from the readiness score"] if bundle.get("hunter", {}).get("reported") else []),
        *([f"- **Fixes whose code the tests did not exercise:** "
           f"{sum(1 for p in sur['patches'] if p.get('mutation') == 'not-exercised')} (labelled in the plan)"]
          if any(p.get("mutation") == "not-exercised" for p in sur["patches"]) else []),
        "",
        "## Endpoints",
    ]
    if endpoints:
        lines += ["| Target | Protocol | Verdict |", "|---|---|---|"] + [
            f"| `{e['target']}` | {e.get('protocol', 'tls')} | `{e['verdict']}` |" for e in endpoints]
    else:
        lines.append("- None.")
    cov = bundle["coverage"]
    lines += [
        "",
        "## Coverage",
        f"- {cov['files_scanned']} of {cov['files_seen']} files scanned ({cov['coverage_pct']}%); scanners: "
        + ", ".join(f"{k}={v}" for k, v in cov["scanners"].items()),
        "",
        "## Evidence & integrity",
        f"- Proof bundle signed with **{signer['algorithm']}** (key `{signer['public_key_sha256'][:16]}…`, "
        f"{signer['key_persistence']}).",
        f"- Agent: `{bundle['agent'].get('provider')}` / `{bundle['agent'].get('model')}`, "
        f"{bundle['agent'].get('tool_calls')} tool calls, full trace in `agent-trace.jsonl`.",
        "- Verify: `python -m src.agents.verify <audit-pack-dir> --pubkey <trusted-prover-key.hex>`",
        "",
        "## Regulatory anchors",
        *[f"- {x}" for x in REGULATORY],
    ]
    if sur["isolation_modes"] and "process" in sur["isolation_modes"]:
        lines += ["", "> ⚠️ Some fixes were verified in **process** isolation (no Docker daemon available). "
                      "Re-run with Docker access for network-isolated verification before merging."]
    return "\n".join(lines) + "\n"
