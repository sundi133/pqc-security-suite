import re
import subprocess


def _run_openssl_probe(host: str, port: int, group: str, timeout: int = 8) -> dict:
    cmd = [
        "openssl", "s_client",
        "-connect", f"{host}:{port}",
        "-servername", host,
        "-groups", group,
        "-tls1_3",
    ]
    try:
        proc = subprocess.run(cmd, input="Q\n", text=True, capture_output=True, timeout=timeout)
        out = proc.stdout + "\n" + proc.stderr
        group_match = re.search(r"(?:Negotiated TLS1\.3 group|(?:Server|Peer) Temp Key):\s*([^\n,]+)", out)
        # OpenSSL prints either "New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384"
        # or, in the SSL-Session block, "Cipher    : TLS_AES_256_GCM_SHA384".
        cipher_match = re.search(r"Cipher(?:\s+is\s+|\s*:\s*)(?!0000|\(NONE\))(\S+)", out)
        return {
            "connected": proc.returncode == 0 and bool(cipher_match),
            "negotiated_group": group_match.group(1).strip() if group_match else "NONE",
            "cipher": cipher_match.group(1).strip() if cipher_match else "NONE",
            "timeout": False,
        }
    except subprocess.TimeoutExpired:
        return {"connected": False, "negotiated_group": "NONE", "cipher": "NONE", "timeout": True}
    except FileNotFoundError:
        return {"connected": False, "error": "openssl binary not found", "timeout": False}


def probe_endpoint_pqc(host: str, port: int = 443) -> dict:
    pqc_res = _run_openssl_probe(host, port, "X25519MLKEM768")
    classical_res = _run_openssl_probe(host, port, "X25519")

    if pqc_res["connected"] and "MLKEM" in pqc_res["negotiated_group"].upper():
        verdict = "PQC_HYBRID_READY"
        remediation = "Compliant. Ensure origin hop also enforces X25519MLKEM768."
    elif pqc_res["timeout"] and classical_res["connected"]:
        verdict = "MTU_FRAGMENTATION_DROP"
        remediation = "Middlebox/firewall is dropping >1500-byte hybrid ClientHello packets."
    elif classical_res["connected"]:
        verdict = "CLASSICAL_ONLY_FALLBACK"
        remediation = "Endpoint does not negotiate X25519MLKEM768. Upgrade TLS policy (OpenSSL 3.5+, AWS PQ policy)."
    else:
        verdict = "TLS13_UNSUPPORTED_OR_UNREACHABLE"
        remediation = "Verify endpoint reachability and enforce TLS 1.3 minimum."

    return {
        "target": f"{host}:{port}",
        "verdict": verdict,
        "pqc_probe": pqc_res,
        "classical_probe": classical_res,
        "remediation": remediation,
    }


if __name__ == "__main__":
    import argparse
    import json

    parser = argparse.ArgumentParser(description="Probe a TLS endpoint for hybrid PQC (X25519MLKEM768) support.")
    parser.add_argument("host")
    parser.add_argument("--port", type=int, default=443)
    args = parser.parse_args()
    print(json.dumps(probe_endpoint_pqc(args.host, args.port), indent=2))
