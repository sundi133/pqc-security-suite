"""Live TLS red-team probe for hybrid post-quantum key exchange.

Uses the system `openssl s_client` (OpenSSL >= 3.5 ships X25519MLKEM768) so results
match what real clients negotiate. Every probe keeps its raw transcript for the audit pack.

Beyond the hybrid-vs-classical verdict, a deep probe also records:
  * every post-quantum group the server accepts (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024)
  * whether the server is stuck on TLS 1.2 (which cannot carry ML-KEM key shares at all)
  * the presented certificate chain: key and signature algorithms, expiry, ML-DSA detection
  * STARTTLS services (SMTP, IMAP, LDAP, Postgres, MySQL, ...) via `openssl s_client -starttls`
"""
import re
import subprocess
from datetime import datetime, timezone

PQC_GROUP = "X25519MLKEM768"
CLASSICAL_GROUP = "X25519"
EXTRA_PQ_GROUPS = ("SecP256r1MLKEM768", "SecP384r1MLKEM1024")
_TRANSCRIPT_LIMIT = 6000
_PEM_CERT = re.compile(r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", re.S)
# FIPS 204 ML-DSA, FIPS 205 SLH-DSA (NIST CSOR 2.16.840.1.101.3.4.3.x), SP 800-208 LMS/HSS,
# and IETF LAMPS composite ML-DSA signature OIDs (1.3.6.1.5.5.7.6.x)
PQ_SIG_OIDS = {
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
    "2.16.840.1.101.3.4.3.20": "SLH-DSA-SHA2-128s",
    "2.16.840.1.101.3.4.3.21": "SLH-DSA-SHA2-128f",
    "2.16.840.1.101.3.4.3.22": "SLH-DSA-SHA2-192s",
    "2.16.840.1.101.3.4.3.23": "SLH-DSA-SHA2-192f",
    "2.16.840.1.101.3.4.3.24": "SLH-DSA-SHA2-256s",
    "2.16.840.1.101.3.4.3.25": "SLH-DSA-SHA2-256f",
    "2.16.840.1.101.3.4.3.26": "SLH-DSA-SHAKE-128s",
    "2.16.840.1.101.3.4.3.27": "SLH-DSA-SHAKE-128f",
    "2.16.840.1.101.3.4.3.28": "SLH-DSA-SHAKE-192s",
    "2.16.840.1.101.3.4.3.29": "SLH-DSA-SHAKE-192f",
    "2.16.840.1.101.3.4.3.30": "SLH-DSA-SHAKE-256s",
    "2.16.840.1.101.3.4.3.31": "SLH-DSA-SHAKE-256f",
    "1.2.840.113549.1.9.16.3.17": "HSS-LMS",
    **{f"1.3.6.1.5.5.7.6.{n}": "Composite-ML-DSA" for n in range(37, 55)},
}
_PQ_CERT_PREFIXES = ("ML-DSA", "SLH-DSA", "HSS-LMS", "Composite-ML-DSA")


def _run_openssl_probe(host: str, port: int, group: str | None, timeout: int = 8, servername: str | None = None,
                       starttls: str | None = None, tls_version: str = "-tls1_3", showcerts: bool = False) -> dict:
    connect = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    cmd = ["openssl", "s_client", "-connect", connect, "-servername", servername or host]
    if group:
        cmd += ["-groups", group]
    cmd.append(tls_version)
    if starttls:
        cmd += ["-starttls", starttls]
    if showcerts:
        cmd.append("-showcerts")
    started = datetime.now(timezone.utc).isoformat()
    try:
        proc = subprocess.run(cmd, input="Q\n", text=True, capture_output=True, timeout=timeout)
        out = proc.stdout + "\n" + proc.stderr
        group_match = re.search(r"(?:Negotiated TLS1\.3 group|(?:Server|Peer) Temp Key):\s*([^\n,]+)", out)
        # OpenSSL prints either "New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384"
        # or, in the SSL-Session block, "Cipher    : TLS_AES_256_GCM_SHA384".
        cipher_match = re.search(r"Cipher(?:\s+is\s+|\s*:\s*)(?!0000|\(NONE\))(\S+)", out)
        negotiated = group_match.group(1).strip() if group_match else "NONE"
        if negotiated == "<NULL>":
            negotiated = "NONE"
        res = {
            "group_offered": group or "default",
            "connected": proc.returncode == 0 and bool(cipher_match),
            "negotiated_group": negotiated,
            "cipher": cipher_match.group(1).strip() if cipher_match else "NONE",
            "timeout": False,
            "started": started,
            "command": " ".join(cmd),
            "transcript": out[-_TRANSCRIPT_LIMIT:],
        }
        proto = re.search(r"Protocol\s*:\s*(TLSv[\d.]+)|New, (TLSv[\d.]+),", out)
        if proto:
            res["protocol"] = proto.group(1) or proto.group(2)
        if showcerts:
            res["certificates_pem"] = _PEM_CERT.findall(out)
        return res
    except subprocess.TimeoutExpired as exc:
        partial = exc.stdout if isinstance(exc.stdout, str) else (exc.stdout or b"").decode(errors="replace")
        return {"group_offered": group, "connected": False, "negotiated_group": "NONE", "cipher": "NONE",
                "timeout": True, "started": started, "command": " ".join(cmd),
                "transcript": (partial or "")[-_TRANSCRIPT_LIMIT:] + f"\n[timed out after {timeout}s]"}
    except FileNotFoundError:
        return {"group_offered": group, "connected": False, "negotiated_group": "NONE", "cipher": "NONE",
                "error": "openssl binary not found", "timeout": False, "started": started,
                "command": " ".join(cmd), "transcript": ""}


def _is_pqc(probe: dict) -> bool:
    return probe["connected"] and "MLKEM" in probe["negotiated_group"].upper()


def _split_hostport(value: str, default_port: int) -> tuple[str, int]:
    if value.startswith("[") and "]" in value:  # [ipv6]:port
        h, _, rest = value[1:].partition("]")
        return h, int(rest.lstrip(":") or default_port)
    if value.count(":") == 1:
        h, p = value.split(":")
        return h, int(p)
    return value, default_port


def analyze_chain(pems: list[str]) -> list[dict]:
    """Key/signature algorithm, validity and PQC status of each presented certificate (leaf first)."""
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa

    chain = []
    for pos, pem in enumerate(pems):
        try:
            cert = x509.load_pem_x509_certificate(pem.encode())
        except ValueError:
            chain.append({"position": pos, "error": "unparseable certificate"})
            continue
        key_oid = cert.public_key_algorithm_oid.dotted_string
        key_alg = PQ_SIG_OIDS.get(key_oid)
        if key_alg is None:
            try:
                key = cert.public_key()
                if isinstance(key, rsa.RSAPublicKey):
                    key_alg = f"RSA-{key.key_size}"
                elif isinstance(key, ec.EllipticCurvePublicKey):
                    key_alg = f"ECDSA-{key.curve.name}"
                elif type(key).__name__.endswith("DSAPublicKey"):
                    key_alg = f"DSA-{key.key_size}"
                elif isinstance(key, ed25519.Ed25519PublicKey | ed448.Ed448PublicKey):
                    key_alg = type(key).__name__.replace("PublicKey", "").lstrip("_")
            except Exception:  # noqa: BLE001 - unknown key types are reported by OID
                pass
        key_alg = key_alg or f"OID:{key_oid}"
        sig_oid = cert.signature_algorithm_oid
        sig_alg = PQ_SIG_OIDS.get(sig_oid.dotted_string) or getattr(sig_oid, "_name", sig_oid.dotted_string)
        not_after = cert.not_valid_after_utc
        cn = cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
        key_pq = key_alg.startswith(_PQ_CERT_PREFIXES)
        sig_pq = sig_alg.startswith(_PQ_CERT_PREFIXES)
        chain.append({
            "position": pos,
            "role": "leaf" if pos == 0 else ("root" if cert.subject == cert.issuer else "intermediate"),
            "subject": (cn[0].value if cn else cert.subject.rfc4514_string())[:120],
            "key_algorithm": key_alg,
            "signature_algorithm": sig_alg,
            "not_after": not_after.date().isoformat(),
            "quantum_vulnerable": not (key_pq and sig_pq),
            "valid_past_2030": not_after.year >= 2030,
        })
    return chain


def _chain_summary(chain: list[dict]) -> dict:
    ok = [c for c in chain if "error" not in c]
    if not ok:
        return {}
    leaf = ok[0]
    return {
        "leaf_key": leaf["key_algorithm"],
        "leaf_signature": leaf["signature_algorithm"],
        "leaf_expires": leaf["not_after"],
        "pq_certificate": not leaf["quantum_vulnerable"],
        "classical_cas": sorted({c["key_algorithm"] for c in ok[1:] if c["quantum_vulnerable"]}),
        "longest_lived_classical": max((c["not_after"] for c in ok if c["quantum_vulnerable"]), default=None),
    }


def probe_endpoint_pqc(host: str, port: int = 443, origin: str | None = None,
                       include_transcripts: bool = False, starttls: str | None = None, deep: bool = True) -> dict:
    """
    Probe host:port for hybrid PQC TLS. If `origin` ("ip-or-host[:port]") is given, the
    origin server behind a CDN / load balancer is probed with the same SNI to detect an
    ORIGIN_GAP: PQC terminates at the edge but the edge-to-origin hop is classical
    (still harvestable). `starttls` is an `openssl s_client -starttls` protocol (smtp, imap,
    ldap, postgres, mysql, ...). `deep` adds the extra PQ groups, TLS 1.2 and chain checks.
    """
    pqc_res = _run_openssl_probe(host, port, PQC_GROUP, starttls=starttls, showcerts=deep)
    classical_res = _run_openssl_probe(host, port, CLASSICAL_GROUP, starttls=starttls, showcerts=deep)
    tls12_res = None
    if deep and not pqc_res["connected"] and not classical_res["connected"] and not pqc_res["timeout"]:
        tls12_res = _run_openssl_probe(host, port, None, starttls=starttls, tls_version="-tls1_2", showcerts=True)

    if _is_pqc(pqc_res):
        verdict = "PQC_HYBRID_READY"
        remediation = "Compliant at this hop. Ensure the origin hop also enforces X25519MLKEM768."
    elif pqc_res["timeout"] and classical_res["connected"]:
        verdict = "MTU_FRAGMENTATION_DROP"
        remediation = ("The ~1.2 KB larger hybrid ClientHello timed out while classical succeeded: a middlebox/"
                       "firewall is likely dropping the fragmented ClientHello. Fix MSS clamping / PMTU, "
                       "or upgrade the middlebox.")
    elif classical_res["connected"]:
        verdict = "CLASSICAL_ONLY_FALLBACK"
        remediation = "Endpoint does not negotiate X25519MLKEM768. Upgrade TLS stack/policy (OpenSSL 3.5+, AWS PQ policy)."
    elif tls12_res and tls12_res["connected"]:
        verdict = "TLS12_ONLY_NO_PQC"
        remediation = ("Endpoint only speaks TLS 1.2, which cannot carry ML-KEM key shares. Enable TLS 1.3 first, "
                       "then the X25519MLKEM768 group.")
    else:
        verdict = "TLS13_UNSUPPORTED_OR_UNREACHABLE"
        remediation = "Verify endpoint reachability and enforce TLS 1.3 minimum."

    target = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    active_cipher = pqc_res["cipher"] if _is_pqc(pqc_res) else (
        classical_res["cipher"] if classical_res["connected"] else (tls12_res["cipher"] if tls12_res else "NONE")
    )
    cipher_u = active_cipher.upper()
    cipher_cnsa2 = ("AES_256" in cipher_u or "AES256" in cipher_u) and ("SHA384" in cipher_u or "SHA512" in cipher_u)
    result = {
        "target": target,
        "protocol": f"starttls-{starttls}" if starttls else "tls",
        "verdict": verdict,
        "key_exchange": pqc_res["negotiated_group"] if _is_pqc(pqc_res) else classical_res["negotiated_group"],
        "cipher": active_cipher,
        "symmetric_cnsa2_compliant": cipher_cnsa2 if active_cipher != "NONE" else False,
        "pqc_probe": pqc_res,
        "classical_probe": classical_res,
        "remediation": remediation,
    }
    if tls12_res:
        result["tls12_probe"] = tls12_res
    if deep and (pqc_res["connected"] or classical_res["connected"]):
        result["pq_groups_supported"] = [PQC_GROUP] if _is_pqc(pqc_res) else []
        for g in EXTRA_PQ_GROUPS:
            r = _run_openssl_probe(host, port, g, starttls=starttls)
            if _is_pqc(r):
                result["pq_groups_supported"].append(g)
    pems = next((r.get("certificates_pem") for r in (pqc_res, classical_res, tls12_res or {})
                 if r.get("certificates_pem")), None)
    if pems:
        result["certificate_chain"] = analyze_chain(pems)
        result["certificate"] = _chain_summary(result["certificate_chain"])
        if result["certificate"].get("pq_certificate") is False and verdict == "PQC_HYBRID_READY":
            result["remediation"] += (" Key exchange is quantum-safe; the certificate chain still uses classical "
                                      "signatures (forgeable only once a CRQC exists, so lower urgency).")

    if origin:
        o_host, o_port = _split_hostport(origin, port)
        origin_res = _run_openssl_probe(o_host, o_port, PQC_GROUP, servername=host, starttls=starttls)
        result["origin"] = f"{o_host}:{o_port}"
        result["origin_probe"] = origin_res
        if verdict == "PQC_HYBRID_READY" and not _is_pqc(origin_res):
            result["verdict"] = "ORIGIN_GAP"
            result["remediation"] = (
                "Edge negotiates X25519MLKEM768 but the origin hop does not: traffic between the CDN/LB and "
                "origin is still harvest-now-decrypt-later exposed. Enable hybrid groups on the origin "
                "listener and on the edge-to-origin connection.")

    for key in ("pqc_probe", "classical_probe", "origin_probe", "tls12_probe"):
        if key in result:
            result[key].pop("certificates_pem", None)
            if not include_transcripts:
                result[key] = {k: v for k, v in result[key].items() if k not in ("transcript", "command")}
    return result


def main(argv: list[str] | None = None) -> int:
    import argparse
    import json

    from src.redteam.targets import TargetError, parse_target

    parser = argparse.ArgumentParser(
        prog="python -m src.redteam.tls_probe",
        description="Probe an endpoint for post-quantum key exchange. TARGET may be a host, host:port or URL "
                    "(https://, smtp://, imap://, ldap://, postgres://, ssh://, ...).")
    parser.add_argument("target")
    parser.add_argument("--port", type=int, default=None, help="Override the port")
    parser.add_argument("--origin", help="Origin server behind the CDN/LB, as host-or-ip[:port]")
    parser.add_argument("--transcripts", action="store_true", help="Include raw openssl transcripts")
    parser.add_argument("--quick", action="store_true", help="Skip extra PQ groups, TLS 1.2 and chain checks")
    args = parser.parse_args(argv)
    try:
        t = parse_target(args.target)
    except TargetError as exc:
        parser.error(str(exc))
    port = args.port or t.port
    if t.protocol == "ssh":
        from src.redteam.ssh_probe import probe_ssh_kex
        res = probe_ssh_kex(t.host, port, include_transcripts=args.transcripts)
    else:
        res = probe_endpoint_pqc(t.host, port, args.origin, args.transcripts, starttls=t.starttls, deep=not args.quick)
    print(json.dumps(res, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
