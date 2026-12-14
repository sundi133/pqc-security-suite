"""PQC Canary Rollout & Interop Stress Tester.

Before flipping production load balancers, CDNs, or API gateways to hybrid post-quantum
TLS, engineering teams need to verify:
  1. Preference: Does the server actually pick X25519MLKEM768 when offered alongside X25519?
  2. MTU / Middlebox safety: Does a ~1.2KB ML-KEM ClientHello pass without silent timeout/drop?
  3. CNSA 2.0 & NIST P-256 hybrid support: SecP384r1MLKEM1024 and SecP256r1MLKEM768 availability.
  4. Legacy fallback safety: Do classical X25519 TLS 1.3 clients still connect cleanly?
  5. Deprecated draft hygiene: Has superseded X25519Kyber768Draft00 been retired?
  6. Latency delta & ML-DSA-65 cert-chain wire byte projection (16KB handshake buffer risk).
"""
from __future__ import annotations

import base64
import re
import socket
import subprocess
import time
from datetime import datetime, timezone

_PEM_CERT = re.compile(r"-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----", re.S)

# FIPS 204 ML-DSA-65 wire overhead per certificate: 1,952 B public key + 3,309 B signature = 5,261 B
ML_DSA_65_OVERHEAD_PER_CERT = 5261

CANARY_PROFILES: tuple[tuple[str, str, str, bool], ...] = (
    ("hybrid_preferred", "X25519MLKEM768:X25519", "Hybrid ML-KEM-768 preferred over classical X25519", True),
    ("hybrid_strict", "X25519MLKEM768", "Strict FIPS 203 X25519MLKEM768 (MTU / middlebox drop test)", False),
    ("cnsa2_level5", "SecP384r1MLKEM1024", "CNSA 2.0 Level-5 hybrid (SecP384r1MLKEM1024)", False),
    ("nist_p256_hybrid", "SecP256r1MLKEM768", "NIST P-256 hybrid (SecP256r1MLKEM768)", False),
    ("legacy_fallback", "X25519", "Legacy classical X25519 TLS 1.3 fallback & latency baseline", False),
    ("deprecated_draft", "X25519Kyber768Draft00", "Deprecated draft Kyber check (should be rejected)", False),
)


def _cert_chain_metrics(pems: list[str]) -> dict:
    """Calculate current DER wire size and projected ML-DSA-65 certificate chain wire bytes."""
    der_sizes: list[int] = []
    for pem in pems:
        m = _PEM_CERT.search(pem)
        body = m.group(1) if m else pem
        clean = "".join(body.split())
        try:
            der_sizes.append(len(base64.b64decode(clean)))
        except Exception:  # noqa: BLE001
            continue
    count = len(der_sizes)
    chain_bytes = sum(der_sizes)
    projected = chain_bytes + count * ML_DSA_65_OVERHEAD_PER_CERT if count else 0
    if projected == 0:
        risk = "unknown"
    elif projected > 18000:
        risk = "high"
    elif projected >= 10000:
        risk = "medium"
    else:
        risk = "low"
    return {
        "cert_count": count,
        "chain_der_bytes": chain_bytes,
        "ml_dsa_65_projected_bytes": projected,
        "middlebox_size_risk": risk,
    }


def _run_canary_profile(
    host: str,
    port: int,
    group: str,
    *,
    servername: str | None = None,
    timeout: int = 8,
    showcerts: bool = False,
) -> dict:
    connect = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    cmd = ["openssl", "s_client", "-connect", connect, "-servername", servername or host, "-groups", group, "-tls1_3"]
    if showcerts:
        cmd.append("-showcerts")
    t0 = time.perf_counter()
    try:
        proc = subprocess.run(cmd, input="Q\n", text=True, capture_output=True, timeout=timeout)
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)
        out = proc.stdout + "\n" + proc.stderr
        if "unknown group" in out.lower() or "error setting groups" in out.lower() or "no suitable groups" in out.lower():
            return {
                "group_offered": group,
                "connected": False,
                "negotiated_group": "NONE",
                "cipher": "NONE",
                "latency_ms": elapsed_ms,
                "timeout": False,
                "hrr_detected": False,
                "unsupported_locally": True,
                "certificates_pem": [],
            }
        group_match = re.search(r"(?:Negotiated TLS1\.3 group|(?:Server|Peer) Temp Key):\s*([^\n,]+)", out)
        cipher_match = re.search(r"Cipher(?:\s+is\s+|\s*:\s*)(?!0000|\(NONE\))(\S+)", out)
        negotiated = group_match.group(1).strip() if group_match else "NONE"
        if negotiated == "<NULL>":
            negotiated = "NONE"
        pems = [m.group(0) for m in _PEM_CERT.finditer(out)] if showcerts else []
        return {
            "group_offered": group,
            "connected": proc.returncode == 0 and bool(cipher_match),
            "negotiated_group": negotiated,
            "cipher": cipher_match.group(1).strip() if cipher_match else "NONE",
            "latency_ms": elapsed_ms,
            "timeout": False,
            "hrr_detected": "helloretryrequest" in out.lower(),
            "unsupported_locally": False,
            "certificates_pem": pems,
        }
    except subprocess.TimeoutExpired:
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)
        return {
            "group_offered": group,
            "connected": False,
            "negotiated_group": "NONE",
            "cipher": "NONE",
            "latency_ms": elapsed_ms,
            "timeout": True,
            "hrr_detected": False,
            "unsupported_locally": False,
            "certificates_pem": [],
        }
    except FileNotFoundError:
        return {
            "group_offered": group,
            "connected": False,
            "negotiated_group": "NONE",
            "cipher": "NONE",
            "latency_ms": None,
            "timeout": False,
            "hrr_detected": False,
            "unsupported_locally": True,
            "error": "openssl binary not found",
            "certificates_pem": [],
        }


def _is_mlkem(profile_res: dict) -> bool:
    return bool(profile_res.get("connected")) and "MLKEM" in str(profile_res.get("negotiated_group") or "").upper()


def run_pqc_canary(host: str, port: int = 443, servername: str | None = None, timeout: int = 8) -> dict:
    """Execute the multi-profile PQC canary interop matrix and return a ROLLOUT_GO / CAUTION / BLOCKED decision."""
    # Warm DNS cache once so the first TLS profile latency doesn't include cold DNS resolution
    try:
        socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError:
        pass

    results: dict[str, dict] = {}
    profiles_list: list[dict] = []
    pems: list[str] = []

    for pid, grp, label, want_certs in CANARY_PROFILES:
        r = _run_canary_profile(host, port, grp, servername=servername, timeout=timeout, showcerts=want_certs)
        if want_certs and r.get("certificates_pem"):
            pems = list(r["certificates_pem"])
        rec = {
            "profile": pid,
            "label": label,
            "group_offered": r.get("group_offered", grp),
            "connected": bool(r.get("connected")),
            "negotiated_group": r.get("negotiated_group", "NONE"),
            "cipher": r.get("cipher", "NONE"),
            "latency_ms": r.get("latency_ms"),
            "timeout": bool(r.get("timeout")),
            "hrr_detected": bool(r.get("hrr_detected")),
            "unsupported_locally": bool(r.get("unsupported_locally")),
        }
        results[pid] = rec
        profiles_list.append(rec)

    pref = results["hybrid_preferred"]
    strict = results["hybrid_strict"]
    legacy = results["legacy_fallback"]
    draft = results["deprecated_draft"]

    hybrid_ms = pref["latency_ms"] if pref["connected"] else (strict["latency_ms"] if strict["connected"] else None)
    classical_ms = legacy["latency_ms"] if legacy["connected"] else None
    overhead_ms = round(hybrid_ms - classical_ms, 1) if (hybrid_ms is not None and classical_ms is not None) else None

    cert_metrics = _cert_chain_metrics(pems)
    cipher = pref["cipher"] if pref["connected"] else strict["cipher"]
    cnsa_sym = ("AES_256" in cipher.upper()) and ("SHA384" in cipher.upper() or "SHA512" in cipher.upper())

    blockers: list[str] = []
    warnings: list[str] = []

    if not pref["connected"] and not strict["connected"] and not legacy["connected"]:
        blockers.append(f"Target {host}:{port} is unreachable over TLS 1.3.")
    else:
        if strict["timeout"]:
            blockers.append(
                "Strict X25519MLKEM768 ClientHello (~1.2KB) timed out — likely middlebox/firewall MTU fragmentation drop."
            )
        if not _is_mlkem(pref) and not _is_mlkem(strict):
            blockers.append(
                f"Server did not negotiate FIPS 203 ML-KEM (negotiated {pref['negotiated_group']}); enable X25519MLKEM768 on TLS termination."
            )
        if not legacy["connected"]:
            blockers.append(
                "Classical X25519 TLS 1.3 fallback failed — rolling out PQC-only will break older clients."
            )

    if not blockers:
        if not _is_mlkem(pref) and _is_mlkem(strict):
            warnings.append(
                f"Server supports X25519MLKEM768 strictly, but preferred {pref['negotiated_group']} when offered X25519MLKEM768:X25519. Reorder server group preference so X25519MLKEM768 comes first."
            )
        if not cnsa_sym:
            warnings.append(
                f"Negotiated cipher {cipher} is 128-bit; prioritize TLS_AES_256_GCM_SHA384 for CNSA 2.0 symmetric compliance."
            )
        if draft["connected"] and not draft["unsupported_locally"]:
            warnings.append(
                "Deprecated X25519Kyber768Draft00 is still accepted; retire draft Kyber in favor of finalized FIPS 203 X25519MLKEM768."
            )
        if pref["hrr_detected"] or strict["hrr_detected"]:
            warnings.append("HelloRetryRequest detected during hybrid handshake (adds 1 RTT latency).")
        if overhead_ms is not None and overhead_ms >= 150.0:
            warnings.append(f"Hybrid handshake overhead is +{overhead_ms} ms vs classical X25519; inspect edge CPU/MTU.")
        if cert_metrics["middlebox_size_risk"] == "high":
            warnings.append(
                f"Projected ML-DSA-65 certificate chain ({cert_metrics['ml_dsa_65_projected_bytes']} B across {cert_metrics['cert_count']} certs) exceeds 18KB — test Envoy/proxy TLS handshake buffers before ML-DSA rollout."
            )

    if blockers:
        verdict = "ROLLOUT_BLOCKED"
        summary = blockers[0]
    elif warnings:
        verdict = "ROLLOUT_CAUTION"
        summary = warnings[0]
    else:
        verdict = "ROLLOUT_GO"
        summary = (
            f"Safe to roll out: server prefers {pref['negotiated_group']} with {cipher}, "
            f"legacy X25519 fallback succeeds, and no MTU drops were observed."
        )

    pq_groups_ready = [
        results[k]["negotiated_group"]
        for k in ("hybrid_preferred", "hybrid_strict", "cnsa2_level5", "nist_p256_hybrid")
        if _is_mlkem(results[k])
    ]
    # preserve order, deduplicate
    pq_groups_ready = list(dict.fromkeys(pq_groups_ready))

    return {
        "target": f"{host}:{port}",
        "ran_at": datetime.now(timezone.utc).isoformat(),
        "verdict": verdict,
        "summary": summary,
        "hybrid_preferred_ok": _is_mlkem(pref),
        "legacy_fallback_ok": bool(legacy["connected"]),
        "cnsa2_symmetric_ok": cnsa_sym,
        "pq_groups_ready": pq_groups_ready,
        "latency": {
            "hybrid_ms": hybrid_ms,
            "classical_ms": classical_ms,
            "overhead_ms": overhead_ms,
        },
        "certificate_sizing": cert_metrics,
        "blockers": blockers,
        "warnings": warnings,
        "profiles": profiles_list,
    }
