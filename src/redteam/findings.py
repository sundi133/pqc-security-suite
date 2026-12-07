"""Turn live probe results into CBOM findings, so network, code and cloud share one inventory."""
from __future__ import annotations

from src.cbom.ast_scanner import CryptoFinding

TLS_HINT = "Enable the hybrid X25519MLKEM768 group (OpenSSL 3.5+, Go 1.24+, BoringSSL) and require TLS 1.3"
CERT_HINT = "Plan ML-DSA (or composite) certificate issuance with your CA; keep classical chains short-lived until then"
SSH_HINT = "Upgrade to OpenSSH 9.9+ and put mlkem768x25519-sha256 first in KexAlgorithms"
IDP_HINT = "Add ML-DSA-65 token-signing keys (dual-publish in JWKS) and upgrade relying-party JWT libraries"

_PQ_VERDICTS = {"PQC_HYBRID_READY", "SSH_PQ_HYBRID_READY", "IDP_PQ_SIGNING_AVAILABLE"}


def _f(source, location, algorithm, primitive, level, exposure, ttl, hint, evidence) -> CryptoFinding:
    return CryptoFinding(source=source, location=location, algorithm=algorithm, primitive=primitive,
                         nist_quantum_level=level, exposure=exposure, data_ttl_years=ttl, remediation_hint=hint,
                         detector="live-probe", evidence=evidence[:200])


def endpoint_findings(res: dict) -> list[CryptoFinding]:
    proto, target, verdict = res.get("protocol", "tls"), res["target"], res["verdict"]
    out: list[CryptoFinding] = []
    if verdict in ("SSH_UNREACHABLE", "TLS13_UNSUPPORTED_OR_UNREACHABLE", "IDP_NOT_FOUND"):
        return out

    if proto == "ssh":
        src = "endpoint:ssh"
        if verdict == "SSH_PQ_HYBRID_READY":
            out.append(_f(src, target, f"SSH-KEX-{res['key_exchange']}", "key-agree", 3, "external", 10,
                          SSH_HINT, f"verdict {verdict}"))
        else:
            alg = res["classical_kex_offered"][0] if verdict == "SSH_CLASSICAL_ONLY" else res["key_exchange"]
            out.append(_f(src, target, f"SSH-KEX-{alg}", "key-agree", 0, "external", 10, SSH_HINT,
                          f"verdict {verdict}; offered {','.join((res.get('pq_kex_offered') or []) + res.get('classical_kex_offered', [])[:4])}"))
        if res.get("host_key_algorithms"):
            out.append(_f(src, target, f"SSH-HOSTKEY-{res['host_key_algorithms'][0]}", "signature", 0, "external", 3,
                          "Classical SSH host keys; track OpenSSH ML-DSA host-key support and plan rotation",
                          f"host keys {','.join(res['host_key_algorithms'][:4])}"))
        return out

    if proto == "oidc":
        src = "endpoint:oidc"
        pq = verdict in _PQ_VERDICTS
        for t in res.get("signing_key_types") or res.get("id_token_signing_algs") or ["unknown"]:
            if t.startswith("ML-DSA") or not pq:
                out.append(_f(src, target, f"JWT-SIGNING-{t}", "signature", 3 if t.startswith("ML-DSA") else 0,
                              "external", 3, IDP_HINT, f"JWKS {res.get('jwks_url') or res.get('metadata_url')}"))
        return out

    src = f"endpoint:{proto}"
    if verdict in _PQ_VERDICTS:
        out.append(_f(src, target, f"TLS-KEX-{res.get('key_exchange', 'X25519MLKEM768')}", "key-agree", 3, "external",
                      10, TLS_HINT, f"verdict {verdict}"))
    elif verdict == "ORIGIN_GAP":
        out.append(_f(src, res.get("origin", target), "TLS-KEX-origin-classical", "key-agree", 0, "external", 10,
                      TLS_HINT, f"edge {target} is hybrid; origin hop is classical"))
    elif verdict in ("CLASSICAL_ONLY_FALLBACK", "MTU_FRAGMENTATION_DROP", "TLS12_ONLY_NO_PQC"):
        grp = res.get("key_exchange") or "classical"
        out.append(_f(src, target, f"TLS-KEX-{grp}", "key-agree", 0, "external", 10,
                      res.get("remediation") or TLS_HINT, f"verdict {verdict}"))
    cert = res.get("certificate") or {}
    if cert.get("leaf_key"):
        out.append(_f(src, target, f"TLS-CERT-{cert['leaf_key']}", "signature", 0 if not cert.get("pq_certificate") else 3,
                      "external", 3, CERT_HINT,
                      f"leaf {cert['leaf_key']} signed {cert.get('leaf_signature')}, expires {cert.get('leaf_expires')}"))
    return out
