"""Live TLS red-team probe for hybrid post-quantum key exchange.

Uses the system `openssl s_client` (OpenSSL >= 3.5 ships X25519MLKEM768) so results
match what real clients negotiate. Every probe keeps its raw transcript for the audit pack.
"""
import re
import subprocess
from datetime import datetime, timezone

PQC_GROUP = "X25519MLKEM768"
CLASSICAL_GROUP = "X25519"
_TRANSCRIPT_LIMIT = 6000


def _run_openssl_probe(host: str, port: int, group: str, timeout: int = 8, servername: str | None = None) -> dict:
    cmd = [
        "openssl", "s_client",
        "-connect", f"{host}:{port}",
        "-servername", servername or host,
        "-groups", group,
        "-tls1_3",
    ]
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
        return {
            "group_offered": group,
            "connected": proc.returncode == 0 and bool(cipher_match),
            "negotiated_group": negotiated,
            "cipher": cipher_match.group(1).strip() if cipher_match else "NONE",
            "timeout": False,
            "started": started,
            "command": " ".join(cmd),
            "transcript": out[-_TRANSCRIPT_LIMIT:],
        }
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


def probe_endpoint_pqc(host: str, port: int = 443, origin: str | None = None,
                       include_transcripts: bool = False) -> dict:
    """
    Probe host:port for hybrid PQC TLS. If `origin` ("ip-or-host[:port]") is given, the
    origin server behind a CDN / load balancer is probed with the same SNI to detect an
    ORIGIN_GAP: PQC terminates at the edge but the edge-to-origin hop is classical
    (still harvestable).
    """
    pqc_res = _run_openssl_probe(host, port, PQC_GROUP)
    classical_res = _run_openssl_probe(host, port, CLASSICAL_GROUP)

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
    else:
        verdict = "TLS13_UNSUPPORTED_OR_UNREACHABLE"
        remediation = "Verify endpoint reachability and enforce TLS 1.3 minimum."

    result = {
        "target": f"{host}:{port}",
        "verdict": verdict,
        "pqc_probe": pqc_res,
        "classical_probe": classical_res,
        "remediation": remediation,
    }

    if origin:
        o_host, o_port = _split_hostport(origin, port)
        origin_res = _run_openssl_probe(o_host, o_port, PQC_GROUP, servername=host)
        result["origin"] = f"{o_host}:{o_port}"
        result["origin_probe"] = origin_res
        if verdict == "PQC_HYBRID_READY" and not _is_pqc(origin_res):
            result["verdict"] = "ORIGIN_GAP"
            result["remediation"] = (
                "Edge negotiates X25519MLKEM768 but the origin hop does not: traffic between the CDN/LB and "
                "origin is still harvest-now-decrypt-later exposed. Enable hybrid groups on the origin "
                "listener and on the edge-to-origin connection.")

    if not include_transcripts:
        for key in ("pqc_probe", "classical_probe", "origin_probe"):
            if key in result:
                result[key] = {k: v for k, v in result[key].items() if k not in ("transcript", "command")}
    return result


if __name__ == "__main__":
    import argparse
    import json

    parser = argparse.ArgumentParser(description="Probe a TLS endpoint for hybrid PQC (X25519MLKEM768) support.")
    parser.add_argument("host")
    parser.add_argument("--port", type=int, default=443)
    parser.add_argument("--origin", help="Origin server behind the CDN/LB, as host-or-ip[:port]")
    parser.add_argument("--transcripts", action="store_true", help="Include raw openssl transcripts")
    args = parser.parse_args()
    print(json.dumps(probe_endpoint_pqc(args.host, args.port, args.origin, args.transcripts), indent=2))
