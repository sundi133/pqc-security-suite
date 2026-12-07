"""Identity-layer probe: which algorithms sign the tokens your services trust?

Fetches public OpenID Connect discovery metadata and the JWKS from an in-scope HTTPS host
(GET only, certificate-verified, no cookies or credentials, size- and time-bounded, redirects
only within the same host). Token-signing keys are invisible to network appliances that
inspect TLS, yet a forged ID token or JWT after a CRQC is a full authentication bypass.

Verdicts:
  IDP_PQ_SIGNING_AVAILABLE  JWKS / metadata advertise ML-DSA (JOSE "ML-DSA-44/65/87", kty "AKP")
  IDP_CLASSICAL_SIGNING     only RSA / EC / EdDSA signing keys
  IDP_NOT_FOUND             no OIDC metadata or JWKS at the well-known locations
"""
from __future__ import annotations

import json
import ssl
import urllib.error
import urllib.request
from urllib.parse import urljoin, urlsplit

WELL_KNOWN = ("/.well-known/openid-configuration", "/.well-known/oauth-authorization-server")
FALLBACK_JWKS = ("/.well-known/jwks.json", "/jwks.json", "/oauth2/v1/keys")
PQ_JOSE_ALGS = {"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"}
MAX_BYTES = 512 * 1024


class _SameHostRedirects(urllib.request.HTTPRedirectHandler):
    def __init__(self, host: str):
        self.host = host

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urlsplit(newurl).hostname != self.host or urlsplit(newurl).scheme != "https":
            raise urllib.error.HTTPError(newurl, code, f"refusing cross-host redirect to {newurl}", headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _get_json(url: str, host: str, timeout: float) -> dict | None:
    opener = urllib.request.build_opener(
        _SameHostRedirects(host), urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "pqc-security-suite"})
    try:
        with opener.open(req, timeout=timeout) as resp:
            body = resp.read(MAX_BYTES + 1)
    except (urllib.error.URLError, OSError, ValueError):
        return None
    if len(body) > MAX_BYTES:
        return None
    try:
        data = json.loads(body)
    except ValueError:
        return None
    return data if isinstance(data, dict) else None


def classify_jwk(key: dict) -> str:
    kty, alg = key.get("kty", "?"), key.get("alg", "")
    if alg in PQ_JOSE_ALGS or kty == "AKP":
        return alg or "ML-DSA"
    if kty == "RSA":
        n = key.get("n", "")
        bits = (len(n) * 6 // 8) * 8 if n else 0  # base64url length -> approximate modulus size
        return f"RSA-{round(bits / 1024) * 1024}" if bits else "RSA"
    if kty == "EC":
        return f"EC-{key.get('crv', '?')}"
    if kty == "OKP":
        return key.get("crv", "OKP")
    return kty


def probe_identity(host: str, port: int = 443, timeout: float = 8.0) -> dict:
    base_url = f"https://{host}" + ("" if port == 443 else f":{port}")
    metadata, meta_url = None, None
    for path in WELL_KNOWN:
        metadata = _get_json(base_url + path, host, timeout)
        if metadata:
            meta_url = base_url + path
            break
    jwks_url, jwks = None, None
    candidates = []
    if metadata and isinstance(metadata.get("jwks_uri"), str):
        candidates.append(urljoin(base_url + "/", metadata["jwks_uri"]))
    candidates += [base_url + p for p in FALLBACK_JWKS]
    for url in candidates:
        if urlsplit(url).hostname != host:
            continue  # JWKS hosted elsewhere is out of scope for this probe; reported below
        jwks = _get_json(url, host, timeout)
        if jwks and isinstance(jwks.get("keys"), list):
            jwks_url = url
            break
        jwks = None

    target = f"{host}:{port}"
    if not metadata and not jwks:
        return {"target": target, "protocol": "oidc", "verdict": "IDP_NOT_FOUND", "key_exchange": "n/a",
                "remediation": "No OIDC discovery or JWKS found at the well-known paths on this host."}
    keys = [k for k in (jwks or {}).get("keys", []) if isinstance(k, dict)]
    key_algs = sorted({classify_jwk(k) for k in keys})
    advertised = sorted(set((metadata or {}).get("id_token_signing_alg_values_supported") or []))
    pq = any(a.startswith("ML-DSA") for a in key_algs) or bool(set(advertised) & PQ_JOSE_ALGS)
    res = {
        "target": target,
        "protocol": "oidc",
        "verdict": "IDP_PQ_SIGNING_AVAILABLE" if pq else "IDP_CLASSICAL_SIGNING",
        "key_exchange": "n/a",
        "issuer": (metadata or {}).get("issuer"),
        "metadata_url": meta_url,
        "jwks_url": jwks_url,
        "external_jwks_uri": (metadata or {}).get("jwks_uri") if metadata and not jwks_url else None,
        "signing_keys": [{"kid": str(k.get("kid", ""))[:64], "kty": k.get("kty"), "alg": k.get("alg"),
                          "use": k.get("use"), "type": classify_jwk(k)} for k in keys[:20]],
        "signing_key_types": key_algs,
        "id_token_signing_algs": advertised,
    }
    res["remediation"] = (
        "ML-DSA token signing is advertised; make sure relying parties accept and prefer it." if pq else
        "Tokens are signed with classical algorithms only. Once a CRQC exists anyone can mint valid tokens "
        "(authentication bypass). Plan ML-DSA (JOSE ML-DSA-65) signing keys with dual publication in the JWKS "
        "and upgrade relying-party JWT libraries to accept them.")
    if res["external_jwks_uri"]:
        res["remediation"] += (f" The JWKS is served from another host ({res['external_jwks_uri']}); add that host to "
                               "scope to inspect the actual keys. Verdict is based on the advertised algorithms.")
    return res
