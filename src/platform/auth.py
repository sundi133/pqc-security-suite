"""Enterprise Authentication, RBAC & OIDC/JWT Verification for the PQC Control Plane.

Supports three enterprise modes (100% backwards-compatible with PQC_WEB_API_KEY):
  1. Multi-role RBAC API Keys (`PQC_RBAC_KEYS`):
       Either JSON list `[{"key":"...","role":"approver","name":"ciso@acme.com"}]`
       or comma-separated `token:role:name` tuples (works 100% air-gapped).
  2. OIDC / OAuth2 JWT Bearer Auth (`PQC_OIDC_JWKS_URL` or `PQC_OIDC_PUBLIC_KEY_PEM`):
       Verifies RS256 / ES256 signatures from Okta, Microsoft Entra ID, Auth0, Keycloak,
       validates `exp`, `nbf`, `iss` (`PQC_OIDC_ISSUER`), and `aud` (`PQC_OIDC_AUDIENCE`),
       and maps IdP group/role claims (`PQC_OIDC_ROLE_CLAIM`) to Control Plane RBAC roles.
  3. Legacy single-key admin mode (`PQC_WEB_API_KEY`): maps to `admin`.
  4. Org-scoped API keys (`pqc_...`, created in the UI or via /api/v1/org/api-keys): hashed at rest,
     bound to exactly one organization.

Multi-tenant SaaS mode (`PQC_MULTI_TENANT=true`): every Principal is bound to one organization.
Sessions and org API keys carry their org; deployment-wide env keys (`PQC_WEB_API_KEY`,
`PQC_RBAC_KEYS`) no longer grant tenant access, OIDC tokens must carry an org claim
(`PQC_OIDC_ORG_CLAIM`, default `org`) naming an organization slug, open mode is disabled,
and `PQC_PLATFORM_ADMIN_KEY` authenticates the platform operator (no tenant data access).

RBAC role hierarchy:
  viewer (1)   -> read compliance, CBOMs, vendors, waivers, flows, activity
  operator (2) -> run probes, scans, canary matrices, agility ops, submit pending waivers
  approver (3) -> approve/reject/revoke waivers, issue ML-DSA signed quarterly attestations
  admin (4)    -> manage alert webhooks, system configuration, full control
"""
from __future__ import annotations

import base64
import hmac
import json
import os
import time
import urllib.request
from dataclasses import dataclass

from src.platform.tenancy import DEFAULT_ORG, multi_tenant_enabled

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils

ROLE_LEVEL: dict[str, int] = {
    "viewer": 1,
    "operator": 2,
    "approver": 3,
    "admin": 4,
}

_JWKS_CACHE: dict[str, tuple[float, list[dict]]] = {}
_JWKS_TTL_SECONDS = 300.0


@dataclass(frozen=True)
class Principal:
    name: str
    role: str
    auth_mode: str
    actor_type: str = "human"
    channel: str = "api"
    email: str = ""
    org_id: str | None = DEFAULT_ORG
    org_name: str = ""
    org_slug: str = ""
    user_id: str = ""
    platform_admin: bool = False

    def has_role(self, min_role: str) -> bool:
        if self.org_id is None:  # platform operator: no tenant role
            return False
        return ROLE_LEVEL.get(self.role, 0) >= ROLE_LEVEL.get(min_role, 99)

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "role": self.role,
            "auth_mode": self.auth_mode,
            "actor_type": self.actor_type,
            "channel": self.channel,
            "email": self.email,
            "org": {"id": self.org_id, "name": self.org_name, "slug": self.org_slug} if self.org_id else None,
            "platform_admin": self.platform_admin,
            "permissions": {
                "read": self.has_role("viewer"),
                "operate": self.has_role("operator"),
                "approve_waivers": self.has_role("approver") and self.actor_type != "agent",
                "sign_attestations": self.has_role("approver"),
                "manage_webhooks": self.has_role("admin"),
            },
        }


def auth_configured() -> bool:
    return any(
        os.environ.get(k, "").strip()
        for k in ("PQC_WEB_API_KEY", "PQC_RBAC_KEYS", "PQC_OIDC_JWKS_URL", "PQC_OIDC_PUBLIC_KEY_PEM")
    )


def _b64url_decode(segment: str) -> bytes:
    pad = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + pad)


def _b64url_int(val: str) -> int:
    return int.from_bytes(_b64url_decode(val), "big")


def _jwk_to_public_key(jwk: dict):
    kty = jwk.get("kty")
    if kty == "RSA" and "n" in jwk and "e" in jwk:
        return rsa.RSAPublicNumbers(_b64url_int(jwk["e"]), _b64url_int(jwk["n"])).public_key()
    if kty == "EC" and "x" in jwk and "y" in jwk:
        crv_map = {"P-256": ec.SECP256R1(), "P-384": ec.SECP384R1(), "P-521": ec.SECP521R1()}
        curve = crv_map.get(jwk.get("crv", ""))
        if curve is not None:
            return ec.EllipticCurvePublicNumbers(_b64url_int(jwk["x"]), _b64url_int(jwk["y"]), curve).public_key()
    return None


def _fetch_jwks(url: str) -> list[dict]:
    now = time.monotonic()
    cached = _JWKS_CACHE.get(url)
    if cached and (now - cached[0]) < _JWKS_TTL_SECONDS:
        return cached[1]
    req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "pqc-security-suite/2.7"})
    with urllib.request.urlopen(req, timeout=8) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    keys = data.get("keys") or []
    _JWKS_CACHE[url] = (now, keys)
    return keys


def _verify_jwt_signature(signing_input: bytes, signature: bytes, alg: str, pubkey) -> bool:
    try:
        if alg == "RS256" and isinstance(pubkey, rsa.RSAPublicKey):
            pubkey.verify(signature, signing_input, padding.PKCS1v15(), hashes.SHA256())
            return True
        if alg == "RS384" and isinstance(pubkey, rsa.RSAPublicKey):
            pubkey.verify(signature, signing_input, padding.PKCS1v15(), hashes.SHA384())
            return True
        if alg == "ES256" and isinstance(pubkey, ec.EllipticCurvePublicKey):
            half = len(signature) // 2
            r = int.from_bytes(signature[:half], "big")
            s = int.from_bytes(signature[half:], "big")
            der_sig = utils.encode_dss_signature(r, s)
            pubkey.verify(der_sig, signing_input, ec.ECDSA(hashes.SHA256()))
            return True
        if alg == "ES384" and isinstance(pubkey, ec.EllipticCurvePublicKey):
            half = len(signature) // 2
            r = int.from_bytes(signature[:half], "big")
            s = int.from_bytes(signature[half:], "big")
            der_sig = utils.encode_dss_signature(r, s)
            pubkey.verify(der_sig, signing_input, ec.ECDSA(hashes.SHA384()))
            return True
    except (InvalidSignature, ValueError, TypeError):
        return False
    return False


def _map_oidc_role(claims: dict) -> str:
    claim_name = os.environ.get("PQC_OIDC_ROLE_CLAIM", "roles").strip() or "roles"
    raw_vals: list[str] = []
    for k in (claim_name, "roles", "role", "groups"):
        v = claims.get(k)
        if isinstance(v, str):
            raw_vals.append(v.lower())
        elif isinstance(v, list):
            raw_vals.extend(str(x).lower() for x in v)

    # Support prefixed group names such as "pqc-approver", "pqc:admin", or bare "approver"
    best = "viewer"
    for val in raw_vals:
        for role_name in ("admin", "approver", "operator", "viewer"):
            if val == role_name or val.endswith((f"-{role_name}", f":{role_name}", f"_{role_name}")):
                if ROLE_LEVEL[role_name] > ROLE_LEVEL[best]:
                    best = role_name
    return best


def verify_oidc_jwt(token: str) -> tuple[dict | None, str | None]:
    """Verify an RS256/RS384/ES256/ES384 OIDC JWT against configured PEM public key or JWKS URL."""
    parts = token.split(".")
    if len(parts) != 3:
        return None, "Malformed JWT"
    try:
        header = json.loads(_b64url_decode(parts[0]).decode("utf-8"))
        claims = json.loads(_b64url_decode(parts[1]).decode("utf-8"))
        sig = _b64url_decode(parts[2])
    except Exception:  # noqa: BLE001
        return None, "Unparseable JWT"

    alg = str(header.get("alg") or "")
    if alg not in ("RS256", "RS384", "ES256", "ES384"):
        return None, f"Disallowed JWT algorithm: {alg!r}"

    candidates = []
    pem_raw = os.environ.get("PQC_OIDC_PUBLIC_KEY_PEM", "").strip()
    if pem_raw:
        pem_norm = pem_raw.replace("\\n", "\n")
        try:
            candidates.append(serialization.load_pem_public_key(pem_norm.encode("utf-8")))
        except Exception as exc:  # noqa: BLE001
            return None, f"Invalid PQC_OIDC_PUBLIC_KEY_PEM: {exc}"

    jwks_url = os.environ.get("PQC_OIDC_JWKS_URL", "").strip()
    if jwks_url and not candidates:
        try:
            jwks = _fetch_jwks(jwks_url)
        except Exception as exc:  # noqa: BLE001
            return None, f"Unable to fetch OIDC JWKS: {exc}"
        kid = header.get("kid")
        for jwk in jwks:
            if kid and jwk.get("kid") and jwk.get("kid") != kid:
                continue
            pk = _jwk_to_public_key(jwk)
            if pk is not None:
                candidates.append(pk)

    signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
    if not any(_verify_jwt_signature(signing_input, sig, alg, pk) for pk in candidates):
        return None, "Invalid JWT signature"

    now = time.time()
    exp = claims.get("exp")
    if exp is not None and float(exp) < now - 30:
        return None, "JWT has expired"
    nbf = claims.get("nbf")
    if nbf is not None and float(nbf) > now + 30:
        return None, "JWT is not yet valid"

    expected_iss = os.environ.get("PQC_OIDC_ISSUER", "").strip()
    if expected_iss and claims.get("iss") != expected_iss:
        return None, "JWT issuer mismatch"

    expected_aud = os.environ.get("PQC_OIDC_AUDIENCE", "").strip()
    if expected_aud:
        aud = claims.get("aud")
        ok_aud = (aud == expected_aud) or (isinstance(aud, list) and expected_aud in aud)
        if not ok_aud:
            return None, "JWT audience mismatch"

    return claims, None


def _parse_rbac_keys() -> list[tuple[str, str, str]]:
    raw = os.environ.get("PQC_RBAC_KEYS", "").strip()
    if not raw:
        return []
    entries: list[tuple[str, str, str]] = []
    if raw.startswith("["):
        try:
            for item in json.loads(raw):
                k = str(item.get("key") or "").strip()
                r = str(item.get("role") or "viewer").strip().lower()
                n = str(item.get("name") or f"rbac-{r}").strip()
                if k and r in ROLE_LEVEL:
                    entries.append((k, r, n))
        except Exception:  # noqa: BLE001
            return []
    else:
        for chunk in raw.split(","):
            parts = [p.strip() for p in chunk.split(":")]
            if len(parts) >= 2 and parts[0] and parts[1].lower() in ROLE_LEVEL:
                role = parts[1].lower()
                name = parts[2] if len(parts) >= 3 and parts[2] else f"rbac-{role}"
                entries.append((parts[0], role, name))
    return entries


SESSION_COOKIE = "pqc_session"
TOKEN_COOKIE = "pqc_token"


def signup_allowed() -> bool:
    return os.environ.get("PQC_ALLOW_SIGNUP", "true").strip().lower() not in ("0", "false", "no")


def auth_required(store=None) -> bool:
    if multi_tenant_enabled():
        return True
    if auth_configured():
        return True
    if os.environ.get("PQC_AUTH_REQUIRED", "").strip().lower() in ("1", "true", "yes"):
        return True
    if store is not None:
        try:
            return store.user_count() > 0
        except Exception:  # noqa: BLE001
            return False
    return False


def _header_actor(request) -> tuple[str, str, str]:
    raw_type = request.headers.get("x-actor-type", "").strip().lower()
    raw_name = request.headers.get("x-actor-name", "").strip()
    if raw_type in ("agent", "sensor", "system"):
        ch = "sensor" if raw_type == "sensor" else ("mcp" if "mcp" in raw_name.lower() else "api")
        return raw_type, raw_name or f"{raw_type}-client", ch
    referer = request.headers.get("referer", "")
    ch = "ui" if referer else "api"
    return "human", raw_name or ("web-user" if ch == "ui" else "api-user"), ch


def _platform_admin_key_matches(token: str) -> bool:
    key = os.environ.get("PQC_PLATFORM_ADMIN_KEY", "").strip()
    return bool(key) and hmac.compare_digest(token, key)


def _oidc_org(claims: dict, store) -> dict | None:
    claim_name = os.environ.get("PQC_OIDC_ORG_CLAIM", "org").strip() or "org"
    raw = claims.get(claim_name)
    if isinstance(raw, list):
        raw = raw[0] if raw else None
    if not raw or store is None:
        return None
    org = store.get_organization_by_slug(str(raw)) or store.get_organization(str(raw))
    if org is None or org.get("status") != "active":
        return None
    return org


def validate_raw_token(token: str, *, actor_type: str = "human", actor_name: str = "api-user",
                       channel: str = "api", header_name: str = "", store=None) -> tuple[Principal | None, str | None]:
    """Validate an org API key, platform admin key, RBAC API key, legacy PQC_WEB_API_KEY, or OIDC JWT."""
    if not token:
        return None, "Missing token."
    multi = multi_tenant_enabled()

    # 0a. Org-scoped API keys (hashed at rest, bound to exactly one organization)
    if store is not None and token.startswith("pqc_"):
        rec = store.resolve_api_key(token)
        if rec is not None:
            return Principal(
                name=header_name or rec["name"], role=rec["role"], auth_mode="org_api_key",
                actor_type=actor_type, channel=channel, org_id=rec["org_id"],
                org_name=rec["org_name"], org_slug=rec["org_slug"],
            ), None

    # 0b. Platform operator key: manages organizations, never reads tenant data
    if _platform_admin_key_matches(token):
        return Principal(
            name=header_name or "platform-admin", role="viewer", auth_mode="platform_admin",
            actor_type=actor_type, channel=channel, org_id=None, platform_admin=True,
        ), None

    if multi:
        # Deployment-wide env keys would cross tenants; only OIDC with an org claim remains.
        if os.environ.get("PQC_OIDC_JWKS_URL", "").strip() or os.environ.get("PQC_OIDC_PUBLIC_KEY_PEM", "").strip():
            claims, err = verify_oidc_jwt(token)
            if claims is None:
                return None, f"Unauthorized OIDC token: {err}"
            org = _oidc_org(claims, store)
            if org is None:
                return None, "Unauthorized: OIDC token does not name an active organization."
            email = str(claims.get("email") or "")
            sub = str(claims.get("preferred_username") or email or claims.get("sub") or actor_name)
            return Principal(
                name=sub, role=_map_oidc_role(claims), auth_mode="oidc_jwt", actor_type=actor_type,
                channel=channel, email=email, org_id=org["id"], org_name=org["name"], org_slug=org["slug"],
            ), None
        return None, "Unauthorized: invalid credentials (use an organization API key or sign in)."

    # 1. Multi-role RBAC API keys
    for key_val, role, key_name in _parse_rbac_keys():
        if hmac.compare_digest(token, key_val):
            eff_name = header_name or key_name
            return Principal(name=eff_name, role=role, auth_mode="rbac_key", actor_type=actor_type, channel=channel), None

    # 2. Legacy single admin API key
    legacy = os.environ.get("PQC_WEB_API_KEY", "").strip()
    if legacy and hmac.compare_digest(token, legacy):
        return Principal(name=actor_name, role="admin", auth_mode="api_key", actor_type=actor_type, channel=channel), None

    # 3. OIDC / JWT Bearer verification
    if os.environ.get("PQC_OIDC_JWKS_URL", "").strip() or os.environ.get("PQC_OIDC_PUBLIC_KEY_PEM", "").strip():
        claims, err = verify_oidc_jwt(token)
        if claims is not None:
            role = _map_oidc_role(claims)
            email = str(claims.get("email") or "")
            sub = str(claims.get("preferred_username") or email or claims.get("sub") or actor_name)
            return Principal(
                name=sub, role=role, auth_mode="oidc_jwt", actor_type=actor_type, channel=channel, email=email
            ), None
        return None, f"Unauthorized OIDC token: {err}"

    return None, "Unauthorized: invalid credentials."


def authenticate_request(request, store=None) -> tuple[Principal | None, str | None]:
    """Authenticate an incoming Starlette Request (session cookie, API key/RBAC key, or OIDC JWT)."""
    atype, aname, ach = _header_actor(request)

    # 1. Browser session cookie (email/password login)
    if store is not None:
        sess_tok = request.cookies.get(SESSION_COOKIE, "").strip()
        if sess_tok:
            user = store.get_session_user(sess_tok)
            if user is not None:
                return Principal(
                    name=user["name"],
                    role=user["role"],
                    auth_mode="session",
                    actor_type="human",
                    channel="ui",
                    email=user["email"],
                    org_id=user["org_id"],
                    org_name=user.get("org_name", ""),
                    org_slug=user.get("org_slug", ""),
                    user_id=user["id"],
                ), None

    # 2. Header Bearer / X-API-Key OR browser token cookie
    header = request.headers.get("authorization", "")
    token = (
        header.removeprefix("Bearer ").strip()
        if header.startswith("Bearer ")
        else request.headers.get("x-api-key", "").strip()
    )
    from_cookie = False
    if not token:
        cookie_tok = request.cookies.get(TOKEN_COOKIE, "").strip()
        if cookie_tok:
            token = cookie_tok
            from_cookie = True

    if token:
        p, err = validate_raw_token(
            token,
            actor_type="human" if from_cookie else atype,
            actor_name=aname,
            channel="ui" if from_cookie else ach,
            header_name=request.headers.get("x-actor-name", "").strip(),
            store=store,
        )
        if p is not None:
            return p, None
        # Only fail immediately if auth is actually required (or explicit header was sent)
        if not from_cookie or auth_required(store):
            return None, err

    # 3. Open local mode when no users exist and no auth env vars are configured
    if not auth_required(store):
        return Principal(name=aname, role="admin", auth_mode="open", actor_type=atype, channel=ach), None

    return None, "Unauthorized: sign in at /login or provide a valid Bearer token / X-API-Key."


def check_rbac(request, min_role: str = "viewer", store=None) -> tuple[Principal | None, tuple[dict, int] | None]:
    """Authenticate and verify minimum RBAC role. Returns (Principal, None) or (None, (error_body, status_code))."""
    principal, err = authenticate_request(request, store=store)
    if err or principal is None:
        return None, ({"error": err or "Unauthorized"}, 401)
    if principal.org_id is None:
        return None, ({"error": "Forbidden: platform operator credentials cannot access tenant data."}, 403)
    if not principal.has_role(min_role):
        return None, (
            {
                "error": (
                    f"Forbidden: role {principal.role!r} lacks required {min_role!r} permission "
                    f"(authenticated as {principal.name!r} via {principal.auth_mode})."
                )
            },
            403,
        )
    return principal, None


def check_platform_admin(request, store=None) -> tuple[Principal | None, tuple[dict, int] | None]:
    """Platform-operator endpoints: `PQC_PLATFORM_ADMIN_KEY`, or (single-tenant) a default-org admin."""
    principal, err = authenticate_request(request, store=store)
    if err or principal is None:
        return None, ({"error": err or "Unauthorized"}, 401)
    if principal.platform_admin:
        return principal, None
    if not multi_tenant_enabled() and principal.org_id == DEFAULT_ORG and principal.has_role("admin"):
        return principal, None
    return None, ({"error": "Forbidden: platform operator credentials required."}, 403)
