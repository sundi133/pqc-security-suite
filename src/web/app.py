"""PQC Security Suite Continuous Compliance Control Plane & REST API (Starlette ASGI).

Environment configuration:
  PQC_DB_PATH             SQLite database path (default /tmp/pqc-platform.db)
  DATABASE_URL            Postgres URL (shared multi-tenant SaaS); overrides PQC_DB_PATH
  PQC_MULTI_TENANT        "true" = shared SaaS: per-organization isolation, sign-up creates an org
  PQC_PLATFORM_ADMIN_KEY  Platform-operator key for /api/v1/platform/* (multi-tenant)
  PQC_ORG_RATE_LIMIT_PER_MIN  Per-org limit on mutating operator calls (default 60; 0 disables)
  PQC_WEB_API_KEY         Optional bearer / X-API-Key secret protecting /api/v1/*
  PQC_WEB_ALLOW_PRIVATE   Set "true" to allow probing private/loopback/RFC1918 IPs (VPC deployments)
  PQC_WEB_ALLOWED_HOSTS   Optional comma-separated host allowlist (supports *.domain wildcards)
  PQC_WEB_SCAN_ROOT       Optional mounted directory allowed for POST /api/v1/scan
  PQC_SIGNING_KEY         Optional persistent ML-DSA prover key for signed attestations
  PQC_SIGNING_KEY_PASSPHRASE Optional passphrase for encrypted ML-DSA prover key
"""
from __future__ import annotations

import asyncio
import base64
import ipaddress
import json
import os
import shutil
import socket
import subprocess
import tempfile
import urllib.parse
import zipfile
from collections import Counter
from contextlib import asynccontextmanager
from pathlib import Path

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response
from starlette.routing import Route

from src.agents.artifacts import verify_audit_pack
from src.cbom.binary_scanner import scan_artifact_bytes
from src.cbom.repo_scanner import scan_repository
from src.cbom.risk_and_bom import build_cyclonedx_1_7_cbom, validate_cyclonedx_cbom
from src.cbom.sarif import cbom_to_sarif
from src.platform.auth import (
    SESSION_COOKIE,
    TOKEN_COOKIE,
    auth_configured,
    auth_required,
    authenticate_request,
    check_platform_admin,
    check_rbac,
    signup_allowed,
    validate_raw_token,
)
from src.platform.evidence_pack import build_auditor_evidence_pack_zip, simulate_migration_roadmap
from src.platform.frameworks import (
    create_signed_attestation,
    evaluate_compliance,
    render_board_report_markdown,
    verify_attestation_record,
)
from src.platform.git_automation import (
    build_remediation_pr_plan,
    handle_github_webhook,
    open_github_pull_request,
    verify_github_webhook_signature,
)
from src.platform.monitor import run_drift_check
from src.platform.store import PlatformStore
from src.platform.tenancy import DEFAULT_ORG, RateLimiter, multi_tenant_enabled
from src.redteam.findings import endpoint_findings
from src.redteam.identity_probe import probe_identity
from src.redteam.ssh_probe import probe_ssh_kex
from src.redteam.targets import TargetError, host_matches, parse_target
from src.redteam.tls_probe import probe_endpoint_pqc
from src.runtime.agility_service import ManagedAgilityService
from src.runtime.canary import run_pqc_canary
from src.runtime.keyring_vault import vault_enabled
from src.runtime.pki_lab import run_pki_stress_test
from src.runtime.shadow_sensor import (
    TLSParseError,
    classify_runtime_flow,
    correlate_shadow_status,
    parse_tls_handshake,
)
from src.web.agent_discovery import (
    API_VERSION,
    build_llms_txt,
    build_mcp_manifest,
    build_openapi_spec,
)
from src.web.auth_ui import render_login_html
from src.web.trust_center import (
    build_trust_summary,
    render_trust_badge_svg,
    render_trust_center_html,
    trust_center_is_public,
)
from src.web.ui import DASHBOARD_HTML

MAX_UPLOAD_BYTES = 25 * 1024 * 1024


def _base_store(request: Request) -> PlatformStore:
    st = getattr(request.app.state, "store", None)
    if st is None:
        st = PlatformStore()
        if st.multi_tenant:
            st = st.unscoped()
        request.app.state.store = st
    return st


def _store(request: Request) -> PlatformStore:
    """The store bound to the authenticated principal's organization.

    Before authentication (or for the platform operator) a multi-tenant deployment returns an
    unscoped store, which raises on any tenant data access: handlers fail closed, never open.
    """
    base = _base_store(request)
    principal = getattr(request.state, "principal", None)
    org_id = getattr(principal, "org_id", None) if principal is not None else None
    if org_id:
        return base if base.org_id == org_id else base.for_org(org_id)
    return base.unscoped() if base.multi_tenant else base


def _agility(request: Request) -> ManagedAgilityService:
    store = _store(request)
    cache = getattr(request.app.state, "agility_by_org", None)
    if cache is None:
        cache = request.app.state.agility_by_org = {}
    svc = cache.get(store.org_id)
    if svc is None:
        svc = cache[store.org_id] = ManagedAgilityService(store)
    return svc


def _org_allowed_hosts(request: Request) -> list[str] | None:
    try:
        hosts = _store(request).org_settings().get("allowed_hosts")
    except Exception:  # noqa: BLE001
        return None
    return list(hosts) if hosts else None


def _rate_limiter(request: Request) -> RateLimiter:
    lim = getattr(request.app.state, "rate_limiter", None)
    if lim is None:
        lim = request.app.state.rate_limiter = RateLimiter()
    return lim


def _actor_meta(request: Request) -> tuple[str, str, str]:
    """Return (actor_type, actor_name, channel) using authenticated principal when available."""
    principal = getattr(request.state, "principal", None)
    if principal is not None:
        return principal.actor_type, principal.name, principal.channel
    raw_type = request.headers.get("x-actor-type", "").strip().lower()
    raw_name = request.headers.get("x-actor-name", "").strip()
    if raw_type in ("agent", "sensor", "system"):
        ch = "sensor" if raw_type == "sensor" else ("mcp" if "mcp" in raw_name.lower() else "api")
        return raw_type, raw_name or f"{raw_type}-client", ch
    referer = request.headers.get("referer", "")
    ch = "ui" if referer else "api"
    return "human", raw_name or ("web-user" if ch == "ui" else "api-user"), ch


def _base_url(request: Request) -> str:
    return str(request.base_url).rstrip("/")


def _is_private_ip(addr: str) -> bool:
    ip = ipaddress.ip_address(addr)
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def _check_probe_policy(host: str, allowed_hosts: list[str] | None = None) -> str | None:
    """Enforce deployment + organization allowlists and SSRF private-IP protection.

    Returns an error message or None. In multi-tenant mode private/internal targets are always
    refused (shared egress), whatever PQC_WEB_ALLOW_PRIVATE says.
    """
    allowlist_raw = os.environ.get("PQC_WEB_ALLOWED_HOSTS", "").strip()
    if allowlist_raw:
        patterns = [p.strip().lower() for p in allowlist_raw.split(",") if p.strip()]
        if not any(host_matches(host, pat) for pat in patterns):
            return f"Host {host!r} is not in PQC_WEB_ALLOWED_HOSTS."
    if allowed_hosts:
        if not any(host_matches(host, pat) for pat in allowed_hosts):
            return f"Host {host!r} is not in this organization's probe allowlist."

    if not multi_tenant_enabled() and os.environ.get("PQC_WEB_ALLOW_PRIVATE", "").lower() in ("1", "true", "yes"):
        return None

    try:
        if _is_private_ip(host):
            return f"Refusing to probe private/loopback IP {host!r} (set PQC_WEB_ALLOW_PRIVATE=true for internal VPC probing)."
        return None
    except ValueError:
        pass

    if host in ("localhost",) or host.endswith((".localhost", ".local", ".internal")):
        return f"Refusing to probe internal hostname {host!r} (set PQC_WEB_ALLOW_PRIVATE=true for internal VPC probing)."

    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        for info in infos:
            if _is_private_ip(info[4][0]):
                return f"Host {host!r} resolves to private/internal address (set PQC_WEB_ALLOW_PRIVATE=true for VPC probing)."
    except OSError:
        pass
    return None


def _check_auth(request: Request, min_role: str = "viewer") -> JSONResponse | None:
    principal, err = check_rbac(request, min_role=min_role, store=_base_store(request))
    if err is not None:
        body, status_code = err
        return JSONResponse(body, status_code=status_code)
    request.state.principal = principal
    if (
        multi_tenant_enabled()
        and request.method in ("POST", "PUT", "PATCH", "DELETE")
        and min_role != "viewer"
        and not _rate_limiter(request).allow(f"org:{principal.org_id}")
    ):
        return JSONResponse(
            {"error": "Rate limit exceeded for this organization; retry in a minute."},
            status_code=429, headers={"Retry-After": "60"},
        )
    return None


def _is_https(request: Request) -> bool:
    return request.url.scheme == "https" or request.headers.get("x-forwarded-proto", "").lower() == "https"


def grade_endpoint(res: dict) -> dict:
    """Assign an executive A+..F post-quantum readiness grade to a live probe result."""
    verdict = res.get("verdict", "")
    if verdict == "PQC_HYBRID_READY":
        pq_cert = bool((res.get("certificate") or {}).get("pq_certificate"))
        cnsa_sym = bool(res.get("symmetric_cnsa2_compliant"))
        if pq_cert and cnsa_sym:
            return {"letter": "A+", "summary": "Hybrid ML-KEM key exchange, CNSA 2.0 symmetric cipher, and PQC certificate chain."}
        if cnsa_sym:
            return {"letter": "A", "summary": "Hybrid ML-KEM key exchange with CNSA 2.0 AES-256/SHA-384 cipher (classical certificate chain)."}
        return {"letter": "B", "summary": "Hybrid ML-KEM key exchange active, but negotiated 128-bit cipher (prefer TLS_AES_256_GCM_SHA384)."}
    if verdict == "SSH_PQ_HYBRID_READY":
        if res.get("pq_preferred"):
            return {"letter": "A", "summary": "FIPS 203 ML-KEM hybrid SSH key exchange is preferred first."}
        return {"letter": "C", "summary": "ML-KEM SSH key exchange is offered, but ranked after classical KEX algorithms."}
    if verdict == "IDP_PQ_SIGNING_AVAILABLE":
        return {"letter": "A", "summary": "Identity provider advertises FIPS 204 ML-DSA token signing."}
    if verdict == "ORIGIN_GAP":
        return {"letter": "C", "summary": "Edge is PQC hybrid-ready, but the edge-to-origin hop is classical (harvestable)."}
    if verdict == "SSH_PQ_NON_NIST":
        return {"letter": "C", "summary": "Non-NIST post-quantum SSH KEX (sntrup761) only; upgrade to OpenSSH 9.9+ mlkem768x25519-sha256."}
    if verdict in ("CLASSICAL_ONLY_FALLBACK", "SSH_CLASSICAL_ONLY", "IDP_CLASSICAL_SIGNING", "MTU_FRAGMENTATION_DROP"):
        return {"letter": "D", "summary": f"Quantum-vulnerable ({verdict}): HNDL or post-quantum forgery exposure."}
    return {"letter": "F", "summary": f"Not PQC-ready ({verdict})."}


def summarize_cbom(cbom: dict, approved_waivers: set[str] | None = None) -> dict:
    comps = cbom.get("components") or []
    waived_fps = approved_waivers or set()
    vuln, safe, suppressed, mosca_now = 0, 0, 0, 0
    by_prio: Counter = Counter()
    for c in comps:
        props = {p["name"]: p["value"] for p in c.get("properties") or []}
        lvl = ((c.get("cryptoProperties") or {}).get("algorithmProperties") or {}).get("nistQuantumSecurityLevel", 0)
        is_sup = props.get("pqc:suppressed") == "true" or (props.get("pqc:fingerprint", "") in waived_fps)
        if lvl > 0:
            safe += 1
        else:
            vuln += 1
        if is_sup:
            suppressed += 1
        if props.get("pqc:mosca") == "AT RISK NOW" and not is_sup:
            mosca_now += 1
        by_prio[props.get("pqc:hndl-priority", "UNKNOWN")] += 1
    total = len(comps)
    return {
        "total_assets": total,
        "vulnerable": vuln,
        "safe": safe,
        "suppressed": suppressed,
        "mosca_at_risk_now": mosca_now,
        "compliant_pct": round(100.0 * safe / total, 1) if total else 100.0,
        "by_priority": dict(by_prio),
    }


def _run_target_probe(raw_target: str, origin: str = "",
                      allowed_hosts: list[str] | None = None) -> tuple[dict | None, str | None, int]:
    try:
        t = parse_target(raw_target)
    except TargetError as exc:
        return None, str(exc), 400
    if t.wildcard:
        return None, "Wildcard targets cannot be probed directly; specify a concrete hostname.", 400
    if policy_err := _check_probe_policy(t.host, allowed_hosts):
        return None, policy_err, 403
    if origin:
        try:
            ot = parse_target(origin)
        except TargetError as exc:
            return None, f"Invalid origin: {exc}", 400
        if origin_err := _check_probe_policy(ot.host, allowed_hosts):
            return None, origin_err, 403

    if t.protocol == "ssh":
        res = probe_ssh_kex(t.host, t.port, include_transcripts=False)
    elif t.protocol == "oidc":
        res = probe_identity(t.host, t.port)
    else:
        res = probe_endpoint_pqc(t.host, t.port, origin or None, include_transcripts=False, starttls=t.starttls, deep=True)
    return res, None, 200


# ------------------------------------------------------------------ core endpoints & browser auth
async def index(request: Request) -> Response:
    store = _store(request)
    if auth_required(store):
        principal, err = authenticate_request(request, store=store)
        if err or principal is None:
            return RedirectResponse(url="/login", status_code=302)
    return HTMLResponse(DASHBOARD_HTML)


def _first_run(request: Request) -> bool:
    return (not multi_tenant_enabled()) and _base_store(request).user_count() == 0


async def login_page(request: Request) -> HTMLResponse:
    return HTMLResponse(render_login_html(
        first_run=_first_run(request),
        allow_signup=signup_allowed() or multi_tenant_enabled(),
        default_tab="signin",
        multi_tenant=multi_tenant_enabled(),
        invite_token=request.query_params.get("invite", ""),
    ))


async def signup_page(request: Request) -> HTMLResponse:
    return HTMLResponse(render_login_html(
        first_run=_first_run(request),
        allow_signup=signup_allowed() or multi_tenant_enabled(),
        default_tab="signup",
        multi_tenant=multi_tenant_enabled(),
        invite_token=request.query_params.get("invite", ""),
    ))


def _session_response(request: Request, base: PlatformStore, user: dict, org_id: str, status_code: int = 200,
                      action: str = "user_login") -> JSONResponse:
    mem = base.get_membership(org_id, user["id"]) or {}
    token = base.create_session(user["id"], org_id=org_id)
    out = dict(user)
    out["role"] = mem.get("role", user.get("role"))
    org = {"id": org_id, "name": mem.get("org_name", ""), "slug": mem.get("org_slug", "")}
    base.for_org(org_id).record_activity(
        actor_type="human", actor_name=user["name"], channel="ui",
        action=action, target=user["email"], status="ok",
        summary=(f"Created account {user['email']} with role '{out['role']}'." if action == "user_signup"
                 else f"Signed in as {user['email']} ({out['role']})."),
    )
    resp = JSONResponse({"user": out, "org": org, "orgs": base.list_user_orgs(user["id"])}, status_code=status_code)
    resp.set_cookie(
        SESSION_COOKIE, token, httponly=True, samesite="lax",
        secure=_is_https(request), max_age=72 * 3600, path="/",
    )
    return resp


async def api_auth_signup(request: Request) -> JSONResponse:
    base = _base_store(request)
    multi = multi_tenant_enabled()
    try:
        body = await request.json()
        if not isinstance(body, dict):
            raise TypeError
    except Exception:  # noqa: BLE001
        return JSONResponse({"error": "Request body must be valid JSON."}, status_code=400)
    client_ip = request.client.host if request.client else "unknown"
    if multi and not _rate_limiter(request).allow(f"signup-ip:{client_ip}", limit=20):
        return JSONResponse({"error": "Too many sign-ups from this address; retry in a minute."},
                            status_code=429, headers={"Retry-After": "60"})
    invite_tok = str(body.get("invite_token") or "").strip()
    invite = base.get_pending_invitation(invite_tok) if invite_tok else None
    if invite_tok and invite is None:
        return JSONResponse({"error": "Invitation is invalid, expired or already used."}, status_code=400)

    if invite is None and not signup_allowed():
        if multi or base.user_count() > 0:
            if multi or _check_auth(request, min_role="admin"):
                return JSONResponse(
                    {"error": "Self-service signup is disabled by administrator (PQC_ALLOW_SIGNUP=false)."},
                    status_code=403,
                )
    email = str(body.get("email") or "")
    name = str(body.get("name") or "")
    password = str(body.get("password") or "")
    try:
        if invite is not None:
            if email.strip().lower() != invite["email"]:
                return JSONResponse({"error": "This invitation was issued to a different email address."}, status_code=400)
            user = base.unscoped().create_user(email=email, name=name, password=password,
                                               role=invite["role"], org_id=invite["org_id"])
            base.accept_invitation(invite_tok, user["id"], user["email"])
            org_id = invite["org_id"]
        elif multi:
            # Validate credentials before creating the organization so a bad request leaves nothing behind.
            if base.get_user_by_email(email) is not None:
                raise ValueError(f"An account with email {email.strip().lower()!r} already exists.")
            if "@" not in email or len(password) < 8:
                base.unscoped().create_user(email=email, name=name, password=password)  # raises the precise error
            org_name = str(body.get("org_name") or "").strip() or f"{(name or email.split('@')[0]).strip()}'s organization"
            org = base.create_organization(org_name)
            try:
                user = base.unscoped().create_user(email=email, name=name, password=password, org_id=org["id"])
            except ValueError:
                base.delete_organization_data(org["id"])
                raise
            org_id = org["id"]
        else:
            user = _store(request).create_user(email=email, name=name, password=password)
            org_id = DEFAULT_ORG
    except ValueError as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)
    return _session_response(request, base, user, org_id, status_code=201, action="user_signup")


async def api_auth_login(request: Request) -> JSONResponse:
    base = _base_store(request)
    try:
        body = await request.json()
    except Exception:  # noqa: BLE001
        return JSONResponse({"error": "Request body must be valid JSON."}, status_code=400)
    email_key = str(body.get("email") or "").strip().lower()[:180]
    client_ip = request.client.host if request.client else "unknown"
    if not (_rate_limiter(request).allow(f"login-email:{email_key}", limit=10)
            and _rate_limiter(request).allow(f"login-ip:{client_ip}", limit=30)):
        return JSONResponse({"error": "Too many sign-in attempts; retry in a minute."},
                            status_code=429, headers={"Retry-After": "60"})
    user = base.verify_user_credentials(str(body.get("email") or ""), str(body.get("password") or ""))
    if user is None:
        return JSONResponse({"error": "Invalid email or password."}, status_code=401)
    orgs = base.list_user_orgs(user["id"])
    wanted = str(body.get("org") or "").strip().lower()
    pick = next((o for o in orgs if wanted and wanted in (o["org_id"], o["org_slug"])), None) or (orgs[0] if orgs else None)
    if pick is None:
        return JSONResponse({"error": "Your account is not an active member of any organization."}, status_code=403)
    return _session_response(request, base, user, pick["org_id"])


async def api_auth_token_login(request: Request) -> JSONResponse:
    try:
        body = await request.json()
    except Exception:  # noqa: BLE001
        return JSONResponse({"error": "Request body must be valid JSON."}, status_code=400)
    raw_tok = str(body.get("token") or "").strip()
    principal, err = validate_raw_token(raw_tok, actor_type="human", actor_name="token-user", channel="ui",
                                        store=_base_store(request))
    if err or principal is None:
        return JSONResponse({"error": err or "Invalid API key or SSO token."}, status_code=401)
    resp = JSONResponse({"principal": principal.to_dict()})
    resp.set_cookie(
        TOKEN_COOKIE, raw_tok, httponly=True, samesite="lax",
        secure=_is_https(request), max_age=24 * 3600, path="/",
    )
    return resp


async def api_auth_logout(request: Request) -> JSONResponse:
    sess = request.cookies.get(SESSION_COOKIE, "").strip()
    if sess:
        _base_store(request).delete_session(sess)
    resp = JSONResponse({"signed_out": True})
    resp.delete_cookie(SESSION_COOKIE, path="/")
    resp.delete_cookie(TOKEN_COOKIE, path="/")
    return resp


async def api_users_list(request: Request) -> JSONResponse:
    if auth_err := _check_auth(request, min_role="admin"):
        return auth_err
    return JSONResponse({"users": _store(request).list_users()})


async def api_users_update(request: Request) -> JSONResponse:
    if auth_err := _check_auth(request, min_role="admin"):
        return auth_err
    try:
        body = await request.json()
        role = str(body.get("role") or "")
        active = body.get("active") if "active" in body else None
        uid = request.path_params["user_id"]
        admins = [u for u in _store(request).list_users() if u["role"] == "admin" and u["active"]]
        if [u["id"] for u in admins] == [uid] and (role != "admin" or active is False):
            return JSONResponse({"error": "An organization must keep at least one active admin."}, status_code=400)
        rec = _store(request).update_user_role(uid, role, active=active)
    except (ValueError, TypeError) as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)
    if rec is None:
        return JSONResponse({"error": "User not found."}, status_code=404)
    atype, aname, ach = _actor_meta(request)
    _store(request).record_activity(
        actor_type=atype, actor_name=aname, channel=ach,
        action="update_user_role", target=rec["email"], status="ok",
        summary=f"Updated {rec['email']} role -> {rec['role']} (active={rec['active']})",
    )
    return JSONResponse({"user": rec})


async def health(request: Request) -> JSONResponse:
    liboqs_ver = None
    try:
        import oqs
        liboqs_ver = oqs.oqs_version()
    except Exception:  # noqa: BLE001
        pass
    openssl_mlkem = False
    if shutil.which("openssl"):
        try:
            out = subprocess.run(["openssl", "list", "-kem-algorithms"], capture_output=True, text=True, timeout=5).stdout
            openssl_mlkem = "mlkem768" in out.lower().replace("-", "")
        except Exception:  # noqa: BLE001
            pass
    return JSONResponse({
        "status": "ok",
        "service": "pqc-security-suite",
        "version": API_VERSION,
        "liboqs_version": liboqs_ver,
        "openssl_mlkem": openssl_mlkem,
        "scan_root_configured": bool(os.environ.get("PQC_WEB_SCAN_ROOT", "").strip()) and not multi_tenant_enabled(),
        "auth_enabled": auth_required(_base_store(request)),
        "multi_tenant": multi_tenant_enabled(),
        "database": _base_store(request).db.backend,
        "rbac_enabled": bool(os.environ.get("PQC_RBAC_KEYS", "").strip()),
        "oidc_enabled": bool(
            os.environ.get("PQC_OIDC_JWKS_URL", "").strip()
            or os.environ.get("PQC_OIDC_PUBLIC_KEY_PEM", "").strip()
        ),
        "keyring_vault_encrypted": vault_enabled(),
        "agent_discovery": {
            "openapi": "/openapi.json",
            "llms_txt": "/llms.txt",
            "mcp_manifest": "/.well-known/mcp.json",
        },
    })


async def api_auth_whoami(request: Request) -> JSONResponse:
    if auth_err := _check_auth(request, min_role="viewer"):
        return auth_err
    principal = request.state.principal
    out = {"principal": principal.to_dict(), "multi_tenant": multi_tenant_enabled()}
    if principal.user_id:
        out["orgs"] = _base_store(request).list_user_orgs(principal.user_id)
    return JSONResponse(out)


async def openapi_json(request: Request) -> JSONResponse:
    return JSONResponse(build_openapi_spec(_base_url(request)))


async def llms_txt(request: Request) -> PlainTextResponse:
    return PlainTextResponse(build_llms_txt(_base_url(request)), media_type="text/plain; charset=utf-8")


async def mcp_manifest(request: Request) -> JSONResponse:
    return JSONResponse(build_mcp_manifest(_base_url(request)))


async def api_activity_list(request: Request) -> JSONResponse:
    if auth_err := _check_auth(request):
        return auth_err
    actor_type = request.query_params.get("actor_type") or None
    try:
        limit = max(1, min(200, int(request.query_params.get("limit") or 50)))
    except ValueError:
        limit = 50
    store = _store(request)
    events = store.list_activity(limit=limit, actor_type=actor_type)
    open_pending = sum(1 for w in store.list_waivers() if w["effective_status"] == "pending")
    return JSONResponse({
        "events": events,
        "summary": {
            "total": len(events),
            "agent": sum(1 for e in events if e["actor_type"] == "agent"),
            "human": sum(1 for e in events if e["actor_type"] == "human"),
            "pending_approval": sum(1 for e in events if e["status"] == "pending_approval"),
            "open_pending_waivers": open_pending,
        },
    })


async def api_probe(request: Request) -> JSONResponse:
    if auth_err := _check_auth(request, min_role="operator"):
        return auth_err
    try:
        body = await request.json()
    except Exception:  # noqa: BLE001
        return JSONResponse({"error": "Request body must be valid JSON."}, status_code=400)
    raw_target = str(body.get("target") or "").strip()
    origin = str(body.get("origin") or "").strip()
    if not raw_target:
        return JSONResponse({"error": "Missing required field 'target'."}, status_code=400)
    res, err, code = _run_target_probe(raw_target, origin, _org_allowed_hosts(request))
    if err:
        return JSONResponse({"error": err}, status_code=code)
    grade = grade_endpoint(res)
    store = _store(request)
    store.record_probe(
        raw_target, res, grade, origin=origin,
        save_monitored=bool(body.get("save")),
        owner=str(body.get("owner") or ""),
        environment=str(body.get("environment") or "production"),
    )
    atype, aname, ach = _actor_meta(request)
    store.record_activity(
        actor_type=atype, actor_name=aname, channel=ach,
        action="probe_endpoint", target=raw_target, status="ok",
        summary=f"Probed {raw_target}: grade {grade['letter']} ({res.get('verdict')})",
    )
    cbom_findings = [f.to_dict() for f in endpoint_findings(res)]
    return JSONResponse({"probe": res, "grade": grade, "findings": cbom_findings})


async def api_scan(request: Request) -> JSONResponse:
    if auth_err := _check_auth(request, min_role="operator"):
        return auth_err
    scan_root_raw = os.environ.get("PQC_WEB_SCAN_ROOT", "").strip()
    if multi_tenant_enabled():
        return JSONResponse(
            {"error": "Server-side repository scanning is disabled in multi-tenant mode; upload a CBOM "
                      "(POST /api/v1/cbom/analyze?save=true) or an artifact (POST /api/v1/scan/artifact)."},
            status_code=403,
        )
    if not scan_root_raw:
        return JSONResponse(
            {"error": "Repository scanning is disabled (set PQC_WEB_SCAN_ROOT to an authorized mounted directory)."},
            status_code=403,
        )
    try:
        body = await request.json() if (await request.body()) else {}
    except Exception:  # noqa: BLE001
        return JSONResponse({"error": "Request body must be valid JSON."}, status_code=400)
    subpath = str((body or {}).get("subpath") or "").strip().lstrip("/")
    root = Path(scan_root_raw).resolve()
    target = (root / subpath).resolve() if subpath else root
    if not target.is_relative_to(root) or not target.is_dir():
        return JSONResponse({"error": f"Invalid scan subpath: {subpath!r}"}, status_code=400)

    store = _store(request)
    findings, ledger = scan_repository(target)
    cbom = build_cyclonedx_1_7_cbom(findings)
    schema_errors = validate_cyclonedx_cbom(cbom)
    sarif = cbom_to_sarif(cbom)
    summary = summarize_cbom(cbom, store.active_waiver_fingerprints())
    repo_label = subpath or target.name or "mounted-repo"
    scan_rec = store.record_scan(repo_label, cbom, ledger, summary, not schema_errors)
    atype, aname, ach = _actor_meta(request)
    store.record_activity(
        actor_type=atype, actor_name=aname, channel=ach,
        action="scan_repository", target=repo_label, status="ok",
        summary=f"Scanned {repo_label}: {summary['compliant_pct']}% compliant ({summary['vulnerable']} vulnerable)",
    )
    return JSONResponse({
        "scan_id": scan_rec["id"],
        "repo_name": repo_label,
        "summary": summary,
        "schema_valid": not schema_errors,
        "schema_errors": schema_errors,
        "cbom": cbom,
        "sarif": sarif,
        "ledger": ledger,
    })


async def api_cbom_analyze(request: Request) -> JSONResponse:
    if auth_err := _check_auth(request):
        return auth_err
    try:
        cbom = await request.json()
    except Exception:  # noqa: BLE001
        return JSONResponse({"error": "Request body must be valid JSON."}, status_code=400)
    if not isinstance(cbom, dict) or cbom.get("bomFormat") != "CycloneDX":
        return JSONResponse({"error": "Payload must be a CycloneDX JSON object."}, status_code=400)
    store = _store(request)
    schema_errors = validate_cyclonedx_cbom(cbom)
    sarif = cbom_to_sarif(cbom)
    summary = summarize_cbom(cbom, store.active_waiver_fingerprints())
    if request.query_params.get("save") in ("1", "true", "yes"):
        repo_name = request.query_params.get("repo") or "uploaded-cbom"
        store.record_scan(repo_name, cbom, {}, summary, not schema_errors)
    return JSONResponse({
        "summary": summary,
        "schema_valid": not schema_errors,
        "schema_errors": schema_errors,
        "cbom": cbom,
        "sarif": sarif,
    })


async def api_verify(request: Request) -> JSONResponse:
    if auth_err := _check_auth(request):
        return auth_err
    form = await request.form()
    upload = form.get("pack")
    pubkey = str(form.get("pubkey") or "").strip() or None
    if upload is None or not hasattr(upload, "read"):
        return JSONResponse({"error": "Missing multipart file field 'pack' (audit-pack.zip)."}, status_code=400)
    raw = await upload.read()
    if len(raw) > MAX_UPLOAD_BYTES:
        return JSONResponse({"error": "Uploaded audit pack exceeds 25 MB limit."}, status_code=413)
    with tempfile.TemporaryDirectory(prefix="pqc-verify-") as td:
        zp = Path(td) / "pack.zip"
        zp.write_bytes(raw)
        extract_dir = Path(td) / "out"
        extract_dir.mkdir()
        try:
            with zipfile.ZipFile(zp) as z:
                for name in z.namelist():
                    if Path(name).is_absolute() or ".." in Path(name).parts:
                        return JSONResponse({"error": f"Refusing unsafe path in zip: {name}"}, status_code=400)
                z.extractall(extract_dir)
            result = verify_audit_pack(str(extract_dir), pubkey)
        except (zipfile.BadZipFile, FileNotFoundError, KeyError, ValueError) as exc:
            return JSONResponse({"error": f"Invalid audit pack: {exc}"}, status_code=400)
    return JSONResponse(result)


# ------------------------------------------------------------------ continuous compliance platform APIs
async def api_compliance(request: Request) -> JSONResponse:
    if auth_err := _check_auth(request):
        return auth_err
    store = _store(request)
    posture = evaluate_compliance(store)
    return JSONResponse({
        **posture,
        "endpoints": store.list_endpoints(),
        "recent_scans": store.list_scans(limit=15),
        "attestations": store.list_attestations(limit=10),
    })


async def api_compliance_report(request: Request) -> PlainTextResponse:
    if auth_err := _check_auth(request):
        return auth_err
    org = request.query_params.get("org") or "Organization"
    md = render_board_report_markdown(evaluate_compliance(_store(request)), org_name=org)
    return PlainTextResponse(md, media_type="text/markdown",
                             headers={"Content-Disposition": 'attachment; filename="PQC-Compliance-Report.md"'})


async def api_endpoints_list(request: Request) -> JSONResponse:
    if auth_err := _check_auth(request):
        return auth_err
    store = _store(request)
    return JSONResponse({"endpoints": store.list_endpoints(), "history": store.list_probe_history(limit=25)})


async def api_endpoints_delete(request: Request) -> JSONResponse:
    if auth_err := _check_auth(request):
        return auth_err
    ok = _store(request).delete_endpoint(request.path_params["endpoint_id"])
    return JSONResponse({"deleted": ok}, status_code=200 if ok else 404)


async def api_waivers_list(request: Request) -> JSONResponse:
    if auth_err := _check_auth(request):
        return auth_err
    return JSONResponse({"waivers": _store(request).list_waivers()})


async def api_waivers_create(request: Request) -> JSONResponse:
    if auth_err := _check_auth(request, min_role="operator"):
        return auth_err
    atype, aname, ach = _actor_meta(request)
    try:
        body = await request.json()
        req_status = str(body.get("status") or "pending")
        # Human-in-the-loop guardrail: AI agents can never self-approve waivers
        effective_status = "pending" if atype == "agent" else req_status
        rec = _store(request).create_waiver(
            fingerprint=str(body.get("fingerprint") or ""),
            reason=str(body.get("reason") or ""),
            algorithm=str(body.get("algorithm") or ""),
            location=str(body.get("location") or ""),
            compensating_control=str(body.get("compensating_control") or ""),
            owner=str(body.get("owner") or aname),
            reviewer=str(body.get("reviewer") or ""),
            expires_at=str(body.get("expires_at") or ""),
            status=effective_status,
        )
    except (ValueError, TypeError) as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)
    _store(request).record_activity(
        actor_type=atype, actor_name=aname, channel=ach,
        action="request_waiver", target=rec["location"] or rec["fingerprint"],
        status="pending_approval" if rec["status"] == "pending" else "ok",
        summary=f"Waiver {rec['id']} ({rec['status']}): {rec['reason'][:140]}",
        details={"waiver_id": rec["id"], "fingerprint": rec["fingerprint"]},
    )
    return JSONResponse({"waiver": rec}, status_code=201)


async def api_waivers_update(request: Request) -> JSONResponse:
    if auth_err := _check_auth(request, min_role="approver"):
        return auth_err
    atype, aname, ach = _actor_meta(request)
    try:
        body = await request.json()
        new_status = str(body.get("status") or "")
        if atype == "agent" and new_status == "approved":
            _store(request).record_activity(
                actor_type=atype, actor_name=aname, channel=ach,
                action="approve_waiver", target=request.path_params["waiver_id"], status="blocked",
                summary="Blocked agent self-approval of waiver (human reviewer required).",
            )
            return JSONResponse(
                {"error": "Human-in-the-loop policy: agents cannot self-approve waivers; a human reviewer must approve in the Control Plane."},
                status_code=403,
            )
        rec = _store(request).update_waiver_status(
            request.path_params["waiver_id"],
            new_status,
            reviewer=str(body.get("reviewer") or aname),
        )
    except (ValueError, TypeError) as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)
    if rec is None:
        return JSONResponse({"error": "Waiver not found."}, status_code=404)
    _store(request).record_activity(
        actor_type=atype, actor_name=aname, channel=ach,
        action=f"waiver_{rec['status']}", target=rec["id"], status="ok",
        summary=f"Set waiver {rec['id']} -> {rec['status']} (reviewer: {rec['reviewer'] or aname})",
    )
    return JSONResponse({"waiver": rec})


async def api_vendors_list(request: Request) -> JSONResponse:
    if auth_err := _check_auth(request):
        return auth_err
    only_ref = request.query_params.get("only_referenced") in ("1", "true", "yes")
    return JSONResponse({"vendors": _store(request).list_vendors(only_referenced=only_ref)})


async def api_vendors_create(request: Request) -> JSONResponse:
    if auth_err := _check_auth(request, min_role="operator"):
        return auth_err
    try:
        body = await request.json()
    except Exception:  # noqa: BLE001
        return JSONResponse({"error": "Request body must be valid JSON."}, status_code=400)
    name = str(body.get("name") or "").strip()
    host = str(body.get("primary_host") or "").strip()
    if not name or not host:
        return JSONResponse({"error": "'name' and 'primary_host' are required."}, status_code=400)
    vid = str(body.get("vendor_id") or name.lower().replace(" ", "-"))
    rec = _store(request).upsert_vendor(
        vendor_id=vid, name=name, primary_host=host,
        category=str(body.get("category") or "saas"),
        oidc_host=str(body.get("oidc_host") or ""),
        roadmap_note=str(body.get("roadmap_note") or ""),
    )
    return JSONResponse({"vendor": rec}, status_code=201)


async def api_vendor_probe(request: Request) -> JSONResponse:
    if auth_err := _check_auth(request, min_role="operator"):
        return auth_err
    store = _store(request)
    vid = request.path_params["vendor_id"]
    vendor = store.get_vendor(vid)
    if vendor is None:
        return JSONResponse({"error": f"Unknown vendor {vid!r}."}, status_code=404)
    res, err, code = _run_target_probe(vendor["primary_host"], "", _org_allowed_hosts(request))
    if err:
        return JSONResponse({"error": err}, status_code=code)
    grade = grade_endpoint(res)
    updated = store.update_vendor_probe(vid, res, grade)
    atype, aname, ach = _actor_meta(request)
    store.record_activity(
        actor_type=atype, actor_name=aname, channel=ach,
        action="probe_vendor", target=vendor["primary_host"], status="ok",
        summary=f"Probed vendor {vendor['name']}: grade {grade['letter']} ({res.get('verdict')})",
    )
    return JSONResponse({"vendor": updated, "probe": res, "grade": grade})


async def api_attestations_list(request: Request) -> JSONResponse:
    if auth_err := _check_auth(request):
        return auth_err
    return JSONResponse({"attestations": _store(request).list_attestations(limit=25)})


async def api_attestations_create(request: Request) -> JSONResponse:
    if auth_err := _check_auth(request, min_role="approver"):
        return auth_err
    try:
        body = await request.json() if (await request.body()) else {}
    except Exception:  # noqa: BLE001
        return JSONResponse({"error": "Request body must be valid JSON."}, status_code=400)
    org_name = str((body or {}).get("org_name") or "Organization").strip()[:120]
    period = str((body or {}).get("period") or "").strip()[:32]
    att = create_signed_attestation(_store(request), org_name=org_name, period=period)
    atype, aname, ach = _actor_meta(request)
    _store(request).record_activity(
        actor_type=atype, actor_name=aname, channel=ach,
        action="sign_attestation", target=att["id"], status="ok",
        summary=f"Signed {att['signature_alg']} attestation for {org_name} ({att['period']}, {att['overall_score']}%)",
    )
    return JSONResponse({"attestation": att}, status_code=201)


async def api_attestation_get(request: Request) -> JSONResponse:
    if auth_err := _check_auth(request):
        return auth_err
    att = _store(request).get_attestation(request.path_params["att_id"])
    if att is None:
        return JSONResponse({"error": "Attestation not found."}, status_code=404)
    return JSONResponse({"attestation": att})


async def api_attestation_verify(request: Request) -> JSONResponse:
    if auth_err := _check_auth(request):
        return auth_err
    att = _store(request).get_attestation(request.path_params["att_id"])
    if att is None:
        return JSONResponse({"error": "Attestation not found."}, status_code=404)
    pinned = request.query_params.get("pubkey") or None
    return JSONResponse(verify_attestation_record(att, pinned_pubkey_hex=pinned))


# ------------------------------------------------------------------ Stage 3: managed crypto-agility APIs
async def api_agility_policies_list(request: Request) -> JSONResponse:
    if auth_err := _check_auth(request):
        return auth_err
    svc = _agility(request)
    return JSONResponse({
        "policies": svc.store.list_agility_policies(),
        "reencrypt_jobs": svc.store.list_reencrypt_jobs(limit=20),
    })


async def api_agility_policies_create(request: Request) -> JSONResponse:
    if auth_err := _check_auth(request, min_role="operator"):
        return auth_err
    try:
        body = await request.json()
        pol = _agility(request).create_policy(
            name=str(body.get("name") or ""),
            kem_alg=str(body.get("kem_alg") or "ML-KEM-768"),
            hybrid_mode=bool(body.get("hybrid_mode", True)),
            sig_alg=str(body.get("sig_alg") or "ML-DSA-65"),
            rotation_days=int(body.get("rotation_days") or 90),
            description=str(body.get("description") or ""),
        )
    except Exception as exc:  # noqa: BLE001
        return JSONResponse({"error": str(exc)}, status_code=400)
    return JSONResponse({"policy": pol}, status_code=201)


async def api_agility_policy_rotate(request: Request) -> JSONResponse:
    if auth_err := _check_auth(request, min_role="operator"):
        return auth_err
    try:
        raw = await request.body()
        body = json.loads(raw) if raw else {}
        new_kem = str(body.get("kem_alg") or "").strip() or None
        hyb = body.get("hybrid_mode") if "hybrid_mode" in body else None
        pol = _agility(request).rotate_policy(
            request.path_params["policy_name"], new_kem_alg=new_kem, hybrid_mode=hyb
        )
    except ValueError as exc:
        code = 404 if "Unknown crypto-agility policy" in str(exc) else 400
        return JSONResponse({"error": str(exc)}, status_code=code)
    except Exception as exc:  # noqa: BLE001
        return JSONResponse({"error": str(exc)}, status_code=400)
    atype, aname, ach = _actor_meta(request)
    _store(request).record_activity(
        actor_type=atype, actor_name=aname, channel=ach,
        action="agility_rotate_policy", target=pol["name"], status="ok",
        summary=f"Rotated {pol['name']} -> {pol['active_key_id']} ({pol['kem_alg']})",
    )
    return JSONResponse({"policy": pol})


async def api_agility_encrypt(request: Request) -> JSONResponse:
    if auth_err := _check_auth(request):
        return auth_err
    try:
        body = await request.json()
        policy = str(body.get("policy") or "").strip()
        if not policy:
            return JSONResponse({"error": "Missing required field 'policy'."}, status_code=400)
        if "plaintext_b64" in body:
            pt = base64.b64decode(str(body["plaintext_b64"]))
        elif "plaintext" in body:
            pt = str(body["plaintext"]).encode("utf-8")
        else:
            return JSONResponse({"error": "Provide 'plaintext' or 'plaintext_b64'."}, status_code=400)
        res = _agility(request).encrypt(policy, pt)
    except ValueError as exc:
        code = 404 if "Unknown crypto-agility policy" in str(exc) else 400
        return JSONResponse({"error": str(exc)}, status_code=code)
    except Exception as exc:  # noqa: BLE001
        return JSONResponse({"error": str(exc)}, status_code=400)
    return JSONResponse(res)


async def api_agility_decrypt(request: Request) -> JSONResponse:
    if auth_err := _check_auth(request):
        return auth_err
    try:
        body = await request.json()
        policy = str(body.get("policy") or "").strip()
        env = body.get("envelope")
        if not policy or env is None:
            return JSONResponse({"error": "Both 'policy' and 'envelope' are required."}, status_code=400)
        env_str = env if isinstance(env, str) else json.dumps(env)
        res = _agility(request).decrypt(policy, env_str)
    except ValueError as exc:
        code = 404 if "Unknown crypto-agility policy" in str(exc) else 400
        return JSONResponse({"error": str(exc)}, status_code=code)
    except Exception as exc:  # noqa: BLE001
        return JSONResponse({"error": str(exc)}, status_code=400)
    return JSONResponse(res)


async def api_agility_reencrypt_batch(request: Request) -> JSONResponse:
    if auth_err := _check_auth(request, min_role="operator"):
        return auth_err
    try:
        body = await request.json()
        policy = str(body.get("policy") or "").strip()
        envelopes = body.get("envelopes")
        if not policy or not isinstance(envelopes, list):
            return JSONResponse({"error": "'policy' and list field 'envelopes' are required."}, status_code=400)
        res = _agility(request).reencrypt_batch(policy, envelopes)
    except ValueError as exc:
        code = 404 if "Unknown crypto-agility policy" in str(exc) else 400
        return JSONResponse({"error": str(exc)}, status_code=code)
    except Exception as exc:  # noqa: BLE001
        return JSONResponse({"error": str(exc)}, status_code=400)
    atype, aname, ach = _actor_meta(request)
    job = res["job"]
    _store(request).record_activity(
        actor_type=atype, actor_name=aname, channel=ach,
        action="agility_reencrypt_batch", target=policy, status="ok",
        summary=f"Re-encryption {job['id']}: {job['upgraded']} upgraded, {job['already_current']} current",
    )
    return JSONResponse(res)


# ------------------------------------------------------------------ Stage 3: passive shadow-crypto telemetry
async def api_runtime_flows_list(request: Request) -> JSONResponse:
    if auth_err := _check_auth(request):
        return auth_err
    store = _store(request)
    only_shadow = request.query_params.get("only_shadow") in ("1", "true", "yes")
    all_flows = store.list_runtime_flows(limit=200, only_shadow=False)
    status_counts = Counter(f["pqc_status"] for f in all_flows)
    flows = [f for f in all_flows if f["shadow"]] if only_shadow else all_flows[:50]
    return JSONResponse({
        "flows": flows,
        "summary": {
            "total": len(all_flows),
            "shadow": sum(1 for f in all_flows if f["shadow"]),
            "pqc_hybrid": status_counts.get("PQC_HYBRID", 0),
            "classical_hndl": status_counts.get("CLASSICAL_HNDL", 0),
            "deprecated_draft": status_counts.get("DEPRECATED_DRAFT", 0),
            "tls12_legacy": status_counts.get("TLS12_LEGACY", 0),
        },
    })


async def api_runtime_flows_ingest(request: Request) -> JSONResponse:
    if auth_err := _check_auth(request, min_role="operator"):
        return auth_err
    try:
        body = await request.json()
    except Exception:  # noqa: BLE001
        return JSONResponse({"error": "Request body must be valid JSON."}, status_code=400)

    items = body.get("flows") if isinstance(body, dict) and isinstance(body.get("flows"), list) else [body]
    if not items:
        return JSONResponse({"error": "At least one runtime flow item is required."}, status_code=400)

    store = _store(request)
    known = store.known_inventory_hosts()
    recorded: list[dict] = []

    for item in items:
        if not isinstance(item, dict):
            return JSONResponse({"error": "Each flow entry must be a JSON object."}, status_code=400)
        parsed: dict = {}
        hex_raw = str(item.get("handshake_hex") or "").strip()
        if hex_raw:
            try:
                parsed = parse_tls_handshake(bytes.fromhex(hex_raw))
            except (ValueError, TLSParseError) as exc:
                return JSONResponse({"error": f"Invalid TLS handshake_hex: {exc}"}, status_code=400)

        sni = str(item.get("sni") or parsed.get("sni") or "").strip()
        dst_host = str(item.get("dst_host") or sni or "").strip()
        if not dst_host:
            return JSONResponse({"error": "Flow requires 'dst_host' or TLS SNI."}, status_code=400)
        tls_ver = str(item.get("tls_version") or parsed.get("tls_version") or "TLSv1.3")
        neg_grp = str(
            item.get("negotiated_group")
            or parsed.get("negotiated_group")
            or (parsed.get("supported_groups")[0] if parsed.get("supported_groups") else "")
            or "X25519"
        )
        cipher = str(
            item.get("cipher")
            or parsed.get("selected_cipher")
            or (parsed.get("ciphers")[0] if parsed.get("ciphers") else "")
            or "TLS_AES_128_GCM_SHA256"
        )
        pqc_status, sym_cnsa = classify_runtime_flow(tls_ver, neg_grp, cipher)
        if parsed.get("pqc_status") and not item.get("negotiated_group"):
            pqc_status = parsed["pqc_status"]
        shadow = correlate_shadow_status(dst_host, known)
        rec = store.record_runtime_flow(
            src_workload=str(item.get("src_workload") or "unknown-workload"),
            dst_host=dst_host,
            dst_port=int(item.get("dst_port") or 443),
            protocol=str(item.get("protocol") or "tls"),
            tls_version=tls_ver,
            negotiated_group=neg_grp,
            cipher=cipher,
            sni=sni or dst_host,
            pqc_status=pqc_status,
            symmetric_cnsa2=sym_cnsa,
            shadow=shadow,
            record_bytes=int(item.get("record_bytes") or parsed.get("record_bytes") or 0),
        )
        recorded.append(rec)

    return JSONResponse({"ingested": len(recorded), "flows": recorded}, status_code=201)


async def api_runtime_parse_hello(request: Request) -> JSONResponse:
    if auth_err := _check_auth(request):
        return auth_err
    try:
        body = await request.json()
        raw_hex = str(body.get("handshake_hex") or "").strip()
        if not raw_hex:
            return JSONResponse({"error": "Missing required field 'handshake_hex'."}, status_code=400)
        parsed = parse_tls_handshake(bytes.fromhex(raw_hex))
    except (ValueError, TLSParseError) as exc:
        return JSONResponse({"error": f"Failed to parse TLS handshake: {exc}"}, status_code=400)
    return JSONResponse({"parsed": parsed})


# ------------------------------------------------------------------ Stage 3: PQC canary rollout & interop tester
async def api_canary_list(request: Request) -> JSONResponse:
    if auth_err := _check_auth(request):
        return auth_err
    return JSONResponse({"runs": _store(request).list_canary_runs(limit=25)})


async def api_canary_run(request: Request) -> JSONResponse:
    if auth_err := _check_auth(request, min_role="operator"):
        return auth_err
    try:
        body = await request.json()
    except Exception:  # noqa: BLE001
        return JSONResponse({"error": "Request body must be valid JSON."}, status_code=400)
    raw_target = str(body.get("target") or "").strip()
    if not raw_target:
        return JSONResponse({"error": "Missing required field 'target'."}, status_code=400)
    try:
        t = parse_target(raw_target)
    except TargetError as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)
    if t.wildcard:
        return JSONResponse({"error": "Wildcard targets cannot be canary-tested directly."}, status_code=400)
    if policy_err := _check_probe_policy(t.host, _org_allowed_hosts(request)):
        return JSONResponse({"error": policy_err}, status_code=403)

    result = run_pqc_canary(t.host, t.port)
    run_meta = _store(request).record_canary_run(result)
    atype, aname, ach = _actor_meta(request)
    _store(request).record_activity(
        actor_type=atype, actor_name=aname, channel=ach,
        action="run_canary_rollout", target=result["target"], status="ok",
        summary=f"Canary {result['verdict']}: {result['summary'][:160]}",
    )
    return JSONResponse({"run": run_meta, "canary": result})


# ------------------------------------------------------------------ Stage 5: drift monitor, alerts & webhooks
async def api_alerts_list(request: Request) -> JSONResponse:
    if auth_err := _check_auth(request, min_role="viewer"):
        return auth_err
    only_open = request.query_params.get("only_open") in ("1", "true", "yes")
    alerts = _store(request).list_alerts(limit=50, only_open=only_open)
    return JSONResponse({
        "alerts": alerts,
        "open_count": sum(1 for a in alerts if not a["acknowledged"]),
    })


async def api_alert_ack(request: Request) -> JSONResponse:
    if auth_err := _check_auth(request, min_role="operator"):
        return auth_err
    rec = _store(request).acknowledge_alert(request.path_params["alert_id"])
    if rec is None:
        return JSONResponse({"error": "Alert not found."}, status_code=404)
    atype, aname, ach = _actor_meta(request)
    _store(request).record_activity(
        actor_type=atype, actor_name=aname, channel=ach,
        action="acknowledge_alert", target=rec["id"], status="ok",
        summary=f"Acknowledged alert {rec['id']}: {rec['title'][:120]}",
    )
    return JSONResponse({"alert": rec})


async def api_monitor_run(request: Request) -> JSONResponse:
    if auth_err := _check_auth(request, min_role="operator"):
        return auth_err
    try:
        raw = await request.body()
        body = json.loads(raw) if raw else {}
    except Exception:  # noqa: BLE001
        return JSONResponse({"error": "Request body must be valid JSON."}, status_code=400)
    reprobe = bool((body or {}).get("reprobe_endpoints", False))
    allowed = _org_allowed_hosts(request)
    res = run_drift_check(
        _store(request), reprobe_endpoints=reprobe,
        probe_fn=lambda target, origin="": _run_target_probe(target, origin, allowed),
    )
    return JSONResponse(res)


async def api_webhooks_list(request: Request) -> JSONResponse:
    if auth_err := _check_auth(request, min_role="viewer"):
        return auth_err
    return JSONResponse({"webhooks": _store(request).list_webhooks()})


async def api_webhooks_create(request: Request) -> JSONResponse:
    if auth_err := _check_auth(request, min_role="admin"):
        return auth_err
    try:
        body = await request.json()
    except Exception:  # noqa: BLE001
        return JSONResponse({"error": "Request body must be valid JSON."}, status_code=400)
    url = str(body.get("url") or "").strip()
    parsed_u = urllib.parse.urlparse(url)
    if parsed_u.scheme not in ("http", "https") or not parsed_u.hostname:
        return JSONResponse({"error": "Webhook 'url' must be a valid http(s) URL."}, status_code=400)
    if policy_err := _check_probe_policy(parsed_u.hostname.lower()):
        return JSONResponse({"error": f"Webhook target blocked: {policy_err}"}, status_code=403)
    try:
        rec = _store(request).create_webhook(
            name=str(body.get("name") or ""),
            url=url,
            fmt=str(body.get("format") or "generic"),
            secret=str(body.get("secret") or ""),
            events=body.get("events") if isinstance(body.get("events"), list) else None,
        )
    except ValueError as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)
    atype, aname, ach = _actor_meta(request)
    _store(request).record_activity(
        actor_type=atype, actor_name=aname, channel=ach,
        action="create_webhook", target=rec["name"], status="ok",
        summary=f"Registered {rec['format']} alert webhook {rec['name']} ({parsed_u.hostname})",
    )
    return JSONResponse({"webhook": rec}, status_code=201)


async def api_webhooks_delete(request: Request) -> JSONResponse:
    if auth_err := _check_auth(request, min_role="admin"):
        return auth_err
    ok = _store(request).delete_webhook(request.path_params["webhook_id"])
    return JSONResponse({"deleted": ok}, status_code=200 if ok else 404)


# ------------------------------------------------------------------ Stage 6: 10x Breakthroughs (1-5)
def _trust_context(request: Request) -> tuple[PlatformStore | None, str | None, Response | None]:
    """Resolve which organization's Trust Center to show: (store, display_name, error_response).

    Single-tenant keeps PQC_TRUST_PUBLIC semantics. Multi-tenant: `?org=<slug>` is public only when
    that organization enabled `trust_public`; otherwise members see their own org after sign-in.
    Unknown and private orgs both answer 404 so slugs cannot be enumerated.
    """
    if not multi_tenant_enabled():
        if not trust_center_is_public():
            if auth_err := _check_auth(request, min_role="viewer"):
                return None, None, auth_err
        return _store(request), request.query_params.get("org"), None
    base = _base_store(request)
    slug = (request.query_params.get("org") or "").strip().lower()
    org = base.get_organization_by_slug(slug) if slug else None
    if org is not None and org["status"] == "active" and org["settings"].get("trust_public"):
        return base.for_org(org["id"]), org["settings"].get("trust_org_name") or org["name"], None
    principal, _err = authenticate_request(request, store=base)
    if principal is None or not principal.org_id:
        if slug:
            return None, None, JSONResponse({"error": "Trust Center not found."}, status_code=404)
        return None, None, JSONResponse({"error": "Pass ?org=<slug> for a public Trust Center, or sign in."}, status_code=401)
    if slug and principal.org_slug != slug:
        return None, None, JSONResponse({"error": "Trust Center not found."}, status_code=404)
    request.state.principal = principal
    own = base.get_organization(principal.org_id) or {}
    return base.for_org(principal.org_id), (own.get("settings") or {}).get("trust_org_name") or own.get("name"), None


async def trust_center_page(request: Request) -> Response:
    store, org_name, err = _trust_context(request)
    if err is not None:
        return err
    summary = build_trust_summary(store, org_name=org_name)
    return HTMLResponse(render_trust_center_html(summary, _base_url(request)))


async def trust_center_badge(request: Request) -> Response:
    store, org_name, err = _trust_context(request)
    if err is not None:
        return err
    summary = build_trust_summary(store, org_name=org_name)
    return Response(
        render_trust_badge_svg(summary),
        media_type="image/svg+xml",
        headers={"Cache-Control": "no-cache, max-age=60"},
    )


async def api_trust_summary(request: Request) -> JSONResponse:
    store, org_name, err = _trust_context(request)
    if err is not None:
        return err
    return JSONResponse(build_trust_summary(store, org_name=org_name))


async def api_trust_verify(request: Request) -> JSONResponse:
    store, _org_name, err = _trust_context(request)
    if err is not None:
        return err
    atts = store.list_attestations(limit=1)
    if not atts:
        return JSONResponse({"valid": False, "error": "No ML-DSA attestation has been signed yet."}, status_code=404)
    full = store.get_attestation(atts[0]["id"])
    pinned = request.query_params.get("pubkey") or None
    return JSONResponse(verify_attestation_record(full, pinned_pubkey_hex=pinned))


async def api_pki_stress_test(request: Request) -> JSONResponse:
    if auth_err := _check_auth(request, min_role="operator"):
        return auth_err
    try:
        raw = await request.body()
        body = json.loads(raw) if raw else {}
        res = run_pki_stress_test(
            domain=str((body or {}).get("domain") or "pqc-lab.internal"),
            algorithm=str((body or {}).get("algorithm") or "ML-DSA-65"),
            chain_depth=int((body or {}).get("chain_depth") or 3),
            run_live_handshake=bool((body or {}).get("run_live_handshake", True)),
        )
    except Exception as exc:  # noqa: BLE001
        return JSONResponse({"error": str(exc)}, status_code=400)
    atype, aname, ach = _actor_meta(request)
    _store(request).record_activity(
        actor_type=atype, actor_name=aname, channel=ach,
        action="pki_stress_test", target=res["domain"], status="ok",
        summary=(
            f"Generated {res['algorithm']} {res['chain_depth']}-cert chain "
            f"({res['sizing']['presented_wire_bytes']} B presented, live PQC TLS="
            f"{'OK' if res['live_full_pqc_handshake'].get('verified_chain') else 'n/a'})"
        ),
    )
    return JSONResponse(res)


async def api_scan_artifact(request: Request) -> JSONResponse:
    if auth_err := _check_auth(request, min_role="operator"):
        return auth_err
    ctype = request.headers.get("content-type", "").lower()
    filename = "artifact.bin"
    raw = b""
    if "multipart/form-data" in ctype:
        form = await request.form()
        upload = form.get("file")
        if upload is None or not hasattr(upload, "read"):
            return JSONResponse({"error": "Missing multipart field 'file' (.tar, .jar, binary, or config)."}, status_code=400)
        filename = getattr(upload, "filename", None) or "artifact.bin"
        raw = await upload.read()
    else:
        try:
            body = await request.json()
            filename = str(body.get("filename") or "artifact.bin")
            if "content_b64" in body:
                raw = base64.b64decode(str(body["content_b64"]))
            elif "content" in body:
                raw = str(body["content"]).encode("utf-8")
            else:
                return JSONResponse({"error": "Provide multipart 'file' or JSON 'content_b64'/'content'."}, status_code=400)
        except Exception as exc:  # noqa: BLE001
            return JSONResponse({"error": f"Invalid artifact payload: {exc}"}, status_code=400)

    if len(raw) > MAX_UPLOAD_BYTES:
        return JSONResponse({"error": "Uploaded artifact exceeds 25 MB limit."}, status_code=413)

    res = scan_artifact_bytes(raw, filename)
    store = _store(request)
    if request.query_params.get("save") in ("1", "true", "yes"):
        summary = summarize_cbom(res["cbom"], store.active_waiver_fingerprints())
        store.record_scan(f"artifact:{res['artifact']}", res["cbom"], {"files_scanned": 1, "files_seen": 1}, summary, res["schema_valid"])
    atype, aname, ach = _actor_meta(request)
    store.record_activity(
        actor_type=atype, actor_name=aname, channel=ach,
        action="scan_artifact", target=res["artifact"], status="ok",
        summary=f"Scanned {res['artifact_kind']} ({res['bytes_scanned']} B): {res['vulnerable_count']} vulnerable, {res['safe_count']} safe",
    )
    return JSONResponse(res)


async def api_github_pr(request: Request) -> JSONResponse:
    if auth_err := _check_auth(request, min_role="operator"):
        return auth_err
    try:
        body = await request.json()
        plan = build_remediation_pr_plan(
            _store(request),
            repo=str(body.get("repo") or ""),
            base_branch=str(body.get("base_branch") or "main"),
            head_branch=str(body.get("head_branch") or ""),
            title=str(body.get("title") or ""),
            fixed_findings=body.get("fixed_findings") if isinstance(body.get("fixed_findings"), list) else None,
            patch_summary=str(body.get("patch_summary") or ""),
            sandbox_verified=bool(body.get("sandbox_verified", True)),
            attestation_id=str(body.get("attestation_id") or ""),
        )
        execute = bool(body.get("execute", False))
        out = open_github_pull_request(plan, execute=execute)
    except Exception as exc:  # noqa: BLE001
        return JSONResponse({"error": str(exc)}, status_code=400)
    atype, aname, ach = _actor_meta(request)
    _store(request).record_activity(
        actor_type=atype, actor_name=aname, channel=ach,
        action="github_remediation_pr", target=plan["repo"], status="ok",
        summary=(
            f"Prepared PQC PR ({out['mode']}) for {plan['repo']}: "
            f"+{plan['compliance_delta']['score_delta_pct']}% compliance"
        ),
    )
    return JSONResponse(out)


async def api_github_webhook(request: Request) -> JSONResponse:
    raw = await request.body()
    secret = os.environ.get("PQC_GITHUB_WEBHOOK_SECRET", "").strip()
    store = _store(request)
    if multi_tenant_enabled():
        # Per-organization webhook URL: /api/v1/integrations/github/webhook?org=<slug>, signed with
        # the org's own `github_webhook_secret` (mandatory in shared mode).
        org = _base_store(request).get_organization_by_slug(request.query_params.get("org", ""))
        org_secret = ((org or {}).get("settings") or {}).get("github_webhook_secret", "")
        if org is None or org["status"] != "active" or not org_secret:
            return JSONResponse({"error": "Unknown organization or webhook secret not configured."}, status_code=404)
        secret = org_secret
        store = _base_store(request).for_org(org["id"])
    if secret:
        sig = request.headers.get("x-hub-signature-256", "")
        if not verify_github_webhook_signature(raw, sig, secret):
            return JSONResponse({"error": "Invalid X-Hub-Signature-256 signature."}, status_code=401)
    try:
        payload = json.loads(raw.decode("utf-8")) if raw else {}
    except Exception:  # noqa: BLE001
        return JSONResponse({"error": "Webhook payload must be valid JSON."}, status_code=400)
    event_type = request.headers.get("x-github-event", "push").strip() or "push"
    return JSONResponse(handle_github_webhook(store, event_type, payload))


async def api_roadmap_simulate(request: Request) -> JSONResponse:
    if auth_err := _check_auth(request, min_role="viewer"):
        return auth_err
    try:
        crqc = int(request.query_params.get("crqc_year") or os.environ.get("PQC_CRQC_YEAR", "2035") or 2035)
        rate = int(request.query_params.get("eng_day_rate") or 1200)
        team = int(request.query_params.get("team_size") or 3)
    except ValueError:
        return JSONResponse({"error": "crqc_year, eng_day_rate, and team_size must be integers."}, status_code=400)
    return JSONResponse(simulate_migration_roadmap(_store(request), crqc_year=crqc, eng_day_rate=rate, team_size=team))


async def api_evidence_pack_zip(request: Request) -> Response:
    if auth_err := _check_auth(request, min_role="viewer"):
        return auth_err
    org = (request.query_params.get("org") or os.environ.get("PQC_TRUST_ORG_NAME") or "Organization").strip()[:120]
    zip_bytes, manifest = build_auditor_evidence_pack_zip(_store(request), org_name=org)
    atype, aname, ach = _actor_meta(request)
    _store(request).record_activity(
        actor_type=atype, actor_name=aname, channel=ach,
        action="export_evidence_pack", target=org, status="ok",
        summary=f"Generated ML-DSA signed Auditor Evidence Pack ({len(manifest['artifacts'])} artifacts, {manifest['signature_alg']})",
    )
    return Response(
        zip_bytes,
        media_type="application/zip",
        headers={"Content-Disposition": 'attachment; filename="pqc-auditor-evidence-pack.zip"'},
    )


# ------------------------------------------------------------------ organizations (tenant self-service)
async def _json_body(request: Request) -> dict | None:
    try:
        body = await request.json()
    except Exception:  # noqa: BLE001
        return None
    return body if isinstance(body, dict) else None


def _audit(request: Request, action: str, target: str, summary: str) -> None:
    atype, aname, ach = _actor_meta(request)
    _store(request).record_activity(actor_type=atype, actor_name=aname, channel=ach,
                                    action=action, target=target, status="ok", summary=summary)


def _mask_org_secrets(org: dict, *, admin: bool) -> dict:
    settings = dict(org.get("settings") or {})
    if settings.get("github_webhook_secret"):
        if admin:
            settings["github_webhook_secret"] = "********"
        else:
            settings.pop("github_webhook_secret")
    org["settings"] = settings
    return org


async def api_org_get(request: Request) -> JSONResponse:
    if auth_err := _check_auth(request, min_role="viewer"):
        return auth_err
    org = _base_store(request).get_organization(request.state.principal.org_id)
    if org is None:
        return JSONResponse({"error": "Organization not found."}, status_code=404)
    org = _mask_org_secrets(org, admin=request.state.principal.has_role("admin"))
    return JSONResponse({"org": org, "multi_tenant": multi_tenant_enabled()})


async def api_org_update(request: Request) -> JSONResponse:
    if auth_err := _check_auth(request, min_role="admin"):
        return auth_err
    body = await _json_body(request)
    if body is None:
        return JSONResponse({"error": "Request body must be valid JSON."}, status_code=400)
    try:
        org = _base_store(request).update_organization(
            request.state.principal.org_id,
            name=str(body["name"]) if body.get("name") else None,
            settings=body.get("settings") if isinstance(body.get("settings"), dict) else None,
        )
    except (ValueError, TypeError) as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)
    if org is None:
        return JSONResponse({"error": "Organization not found."}, status_code=404)
    _audit(request, "update_org", org["slug"], f"Updated organization settings ({', '.join(sorted(body))}).")
    return JSONResponse({"org": _mask_org_secrets(org, admin=True)})


async def api_org_keys_list(request: Request) -> JSONResponse:
    if auth_err := _check_auth(request, min_role="admin"):
        return auth_err
    return JSONResponse({"api_keys": _store(request).list_api_keys()})


async def api_org_keys_create(request: Request) -> JSONResponse:
    if auth_err := _check_auth(request, min_role="admin"):
        return auth_err
    body = await _json_body(request)
    if body is None:
        return JSONResponse({"error": "Request body must be valid JSON."}, status_code=400)
    principal = request.state.principal
    try:
        rec = _store(request).create_api_key(
            name=str(body.get("name") or ""), role=str(body.get("role") or "operator"),
            created_by=principal.email or principal.name,
        )
    except ValueError as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)
    _audit(request, "create_api_key", rec["name"], f"Created {rec['role']} API key {rec['prefix']}...")
    return JSONResponse({"api_key": rec, "note": "Store this key now; it is shown only once."}, status_code=201)


async def api_org_keys_revoke(request: Request) -> JSONResponse:
    if auth_err := _check_auth(request, min_role="admin"):
        return auth_err
    if not _store(request).revoke_api_key(request.path_params["key_id"]):
        return JSONResponse({"error": "API key not found."}, status_code=404)
    _audit(request, "revoke_api_key", request.path_params["key_id"], "Revoked organization API key.")
    return JSONResponse({"revoked": True})


async def api_org_invites_list(request: Request) -> JSONResponse:
    if auth_err := _check_auth(request, min_role="admin"):
        return auth_err
    return JSONResponse({"invitations": _store(request).list_invitations()})


async def api_org_invites_create(request: Request) -> JSONResponse:
    if auth_err := _check_auth(request, min_role="admin"):
        return auth_err
    body = await _json_body(request)
    if body is None:
        return JSONResponse({"error": "Request body must be valid JSON."}, status_code=400)
    principal = request.state.principal
    try:
        inv = _store(request).create_invitation(
            email=str(body.get("email") or ""), role=str(body.get("role") or "operator"),
            invited_by=principal.email or principal.name,
        )
    except ValueError as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)
    inv["accept_url"] = f"{_base_url(request)}/signup?invite={inv['token']}"
    _audit(request, "invite_member", inv["email"], f"Invited {inv['email']} as {inv['role']}.")
    return JSONResponse({"invitation": inv, "note": "Share accept_url with the invitee; it is shown only once."},
                        status_code=201)


async def api_org_invites_revoke(request: Request) -> JSONResponse:
    if auth_err := _check_auth(request, min_role="admin"):
        return auth_err
    if not _store(request).revoke_invitation(request.path_params["invitation_id"]):
        return JSONResponse({"error": "Invitation not found."}, status_code=404)
    return JSONResponse({"revoked": True})


async def api_invitation_accept(request: Request) -> JSONResponse:
    """A signed-in user joins another organization with an invitation token."""
    base = _base_store(request)
    sess = request.cookies.get(SESSION_COOKIE, "").strip()
    user = base.get_session_user(sess) if sess else None
    if user is None:
        return JSONResponse({"error": "Sign in first, then accept the invitation."}, status_code=401)
    body = await _json_body(request) or {}
    try:
        inv = base.accept_invitation(str(body.get("token") or ""), user["id"], user["email"])
    except ValueError as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)
    base.switch_session_org(sess, inv["org_id"])
    return JSONResponse({"joined": {"org_id": inv["org_id"], "org_name": inv["org_name"], "role": inv["role"]},
                         "orgs": base.list_user_orgs(user["id"])})


async def api_auth_switch_org(request: Request) -> JSONResponse:
    base = _base_store(request)
    sess = request.cookies.get(SESSION_COOKIE, "").strip()
    body = await _json_body(request) or {}
    if not sess or not base.switch_session_org(sess, str(body.get("org_id") or "")):
        return JSONResponse({"error": "Not a member of that organization."}, status_code=403)
    user = base.get_session_user(sess)
    return JSONResponse({"org": {"id": user["org_id"], "name": user["org_name"], "slug": user["org_slug"]},
                         "role": user["role"]})


# ------------------------------------------------------------------ platform operator (no tenant data access)
def _platform_guard(request: Request) -> JSONResponse | None:
    _principal, err = check_platform_admin(request, store=_base_store(request))
    if err is not None:
        return JSONResponse(err[0], status_code=err[1])
    return None


async def api_platform_orgs(request: Request) -> JSONResponse:
    if guard := _platform_guard(request):
        return guard
    orgs = _base_store(request).list_organizations()
    for o in orgs:  # metadata only: never tenant settings or secrets
        o["settings"] = {"trust_public": bool(o["settings"].get("trust_public"))}
    return JSONResponse({"organizations": orgs, "multi_tenant": multi_tenant_enabled()})


async def api_platform_org_update(request: Request) -> JSONResponse:
    if guard := _platform_guard(request):
        return guard
    body = await _json_body(request) or {}
    org_id = request.path_params["org_id"]
    if org_id == DEFAULT_ORG and not multi_tenant_enabled() and body.get("status") == "suspended":
        return JSONResponse({"error": "The default workspace cannot be suspended in single-tenant mode."}, status_code=400)
    try:
        org = _base_store(request).update_organization(org_id, status=body.get("status"))
    except ValueError as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)
    if org is None:
        return JSONResponse({"error": "Organization not found."}, status_code=404)
    return JSONResponse({"org": {k: org[k] for k in ("id", "name", "slug", "status", "plan", "created_at")}})


async def api_platform_org_delete(request: Request) -> JSONResponse:
    if guard := _platform_guard(request):
        return guard
    base = _base_store(request)
    org = base.get_organization(request.path_params["org_id"])
    if org is None:
        return JSONResponse({"error": "Organization not found."}, status_code=404)
    if org["id"] == DEFAULT_ORG and not multi_tenant_enabled():
        return JSONResponse({"error": "The default workspace cannot be deleted in single-tenant mode."}, status_code=400)
    if request.query_params.get("confirm") != org["slug"]:
        return JSONResponse({"error": f"Permanent deletion: repeat with ?confirm={org['slug']}"}, status_code=400)
    getattr(request.app.state, "agility_by_org", {}).pop(org["id"], None)
    return JSONResponse({"deleted": org["id"], "rows": base.delete_organization_data(org["id"])})


def _drift_all_orgs(base: PlatformStore) -> None:
    for org_id in base.list_active_org_ids():
        tenant = base.for_org(org_id)
        allowed = tenant.org_settings().get("allowed_hosts") or None
        try:
            run_drift_check(tenant, reprobe_endpoints=True,
                            probe_fn=lambda target, origin="", _a=allowed: _run_target_probe(target, origin, _a))
        except Exception:  # noqa: BLE001  (one tenant's failure must not stop the others)
            pass


def create_app(db_path: str | Path | None = None) -> Starlette:
    @asynccontextmanager
    async def lifespan(app_inst: Starlette):
        task = None
        try:
            interval = int(os.environ.get("PQC_DRIFT_INTERVAL_SECONDS", "0") or 0)
        except ValueError:
            interval = 0
        if interval > 0:
            async def _drift_loop():
                while True:
                    await asyncio.sleep(interval)
                    try:
                        await asyncio.to_thread(_drift_all_orgs, app_inst.state.store)
                    except Exception:  # noqa: BLE001
                        pass
            task = asyncio.create_task(_drift_loop())
        try:
            yield
        finally:
            if task is not None:
                task.cancel()

    application = Starlette(lifespan=lifespan, routes=[
        Route("/", index, methods=["GET"]),
        Route("/login", login_page, methods=["GET"]),
        Route("/signup", signup_page, methods=["GET"]),
        Route("/trust", trust_center_page, methods=["GET"]),
        Route("/trust/badge.svg", trust_center_badge, methods=["GET"]),
        Route("/api/v1/trust", api_trust_summary, methods=["GET"]),
        Route("/api/v1/trust/verify", api_trust_verify, methods=["GET"]),
        Route("/openapi.json", openapi_json, methods=["GET"]),
        Route("/llms.txt", llms_txt, methods=["GET"]),
        Route("/.well-known/mcp.json", mcp_manifest, methods=["GET"]),
        Route("/api/v1/health", health, methods=["GET"]),
        Route("/api/v1/auth/whoami", api_auth_whoami, methods=["GET"]),
        Route("/api/v1/auth/signup", api_auth_signup, methods=["POST"]),
        Route("/api/v1/auth/login", api_auth_login, methods=["POST"]),
        Route("/api/v1/auth/token-login", api_auth_token_login, methods=["POST"]),
        Route("/api/v1/auth/logout", api_auth_logout, methods=["POST"]),
        Route("/api/v1/users", api_users_list, methods=["GET"]),
        Route("/api/v1/users/{user_id}", api_users_update, methods=["PATCH"]),
        # Organizations: tenant self-service & platform operator
        Route("/api/v1/auth/switch-org", api_auth_switch_org, methods=["POST"]),
        Route("/api/v1/org", api_org_get, methods=["GET"]),
        Route("/api/v1/org", api_org_update, methods=["PATCH"]),
        Route("/api/v1/org/api-keys", api_org_keys_list, methods=["GET"]),
        Route("/api/v1/org/api-keys", api_org_keys_create, methods=["POST"]),
        Route("/api/v1/org/api-keys/{key_id}", api_org_keys_revoke, methods=["DELETE"]),
        Route("/api/v1/org/invitations", api_org_invites_list, methods=["GET"]),
        Route("/api/v1/org/invitations", api_org_invites_create, methods=["POST"]),
        Route("/api/v1/org/invitations/{invitation_id}", api_org_invites_revoke, methods=["DELETE"]),
        Route("/api/v1/invitations/accept", api_invitation_accept, methods=["POST"]),
        Route("/api/v1/platform/orgs", api_platform_orgs, methods=["GET"]),
        Route("/api/v1/platform/orgs/{org_id}", api_platform_org_update, methods=["PATCH"]),
        Route("/api/v1/platform/orgs/{org_id}", api_platform_org_delete, methods=["DELETE"]),
        Route("/api/v1/activity", api_activity_list, methods=["GET"]),
        Route("/api/v1/probe", api_probe, methods=["POST"]),
        Route("/api/v1/scan", api_scan, methods=["POST"]),
        Route("/api/v1/cbom/analyze", api_cbom_analyze, methods=["POST"]),
        Route("/api/v1/verify", api_verify, methods=["POST"]),
        # Continuous PQC Compliance Platform ("Vanta for PQC")
        Route("/api/v1/compliance", api_compliance, methods=["GET"]),
        Route("/api/v1/compliance/report", api_compliance_report, methods=["GET"]),
        Route("/api/v1/endpoints", api_endpoints_list, methods=["GET"]),
        Route("/api/v1/endpoints/{endpoint_id}", api_endpoints_delete, methods=["DELETE"]),
        Route("/api/v1/waivers", api_waivers_list, methods=["GET"]),
        Route("/api/v1/waivers", api_waivers_create, methods=["POST"]),
        Route("/api/v1/waivers/{waiver_id}", api_waivers_update, methods=["PATCH"]),
        Route("/api/v1/vendors", api_vendors_list, methods=["GET"]),
        Route("/api/v1/vendors", api_vendors_create, methods=["POST"]),
        Route("/api/v1/vendors/{vendor_id}/probe", api_vendor_probe, methods=["POST"]),
        Route("/api/v1/attestations", api_attestations_list, methods=["GET"]),
        Route("/api/v1/attestations", api_attestations_create, methods=["POST"]),
        Route("/api/v1/attestations/{att_id}", api_attestation_get, methods=["GET"]),
        Route("/api/v1/attestations/{att_id}/verify", api_attestation_verify, methods=["GET"]),
        # Stage 3: Managed Runtime Crypto-Agility, Passive Shadow-Crypto Telemetry & PQC Canary Rollout
        Route("/api/v1/agility/policies", api_agility_policies_list, methods=["GET"]),
        Route("/api/v1/agility/policies", api_agility_policies_create, methods=["POST"]),
        Route("/api/v1/agility/policies/{policy_name}/rotate", api_agility_policy_rotate, methods=["POST"]),
        Route("/api/v1/agility/encrypt", api_agility_encrypt, methods=["POST"]),
        Route("/api/v1/agility/decrypt", api_agility_decrypt, methods=["POST"]),
        Route("/api/v1/agility/reencrypt-batch", api_agility_reencrypt_batch, methods=["POST"]),
        Route("/api/v1/runtime/flows", api_runtime_flows_list, methods=["GET"]),
        Route("/api/v1/runtime/flows", api_runtime_flows_ingest, methods=["POST"]),
        Route("/api/v1/runtime/parse-hello", api_runtime_parse_hello, methods=["POST"]),
        Route("/api/v1/canary", api_canary_list, methods=["GET"]),
        Route("/api/v1/canary/run", api_canary_run, methods=["POST"]),
        # Stage 5: Enterprise Drift Monitor, Alerts & Webhooks
        Route("/api/v1/alerts", api_alerts_list, methods=["GET"]),
        Route("/api/v1/alerts/{alert_id}/ack", api_alert_ack, methods=["POST"]),
        Route("/api/v1/monitor/run", api_monitor_run, methods=["POST"]),
        Route("/api/v1/webhooks", api_webhooks_list, methods=["GET"]),
        Route("/api/v1/webhooks", api_webhooks_create, methods=["POST"]),
        Route("/api/v1/webhooks/{webhook_id}", api_webhooks_delete, methods=["DELETE"]),
        # Stage 6: 10x Breakthroughs (PKI Lab, Binary/OCI Scanner, GitHub PR Bot, ROI Simulator & Auditor Evidence Pack)
        Route("/api/v1/pki/stress-test", api_pki_stress_test, methods=["POST"]),
        Route("/api/v1/scan/artifact", api_scan_artifact, methods=["POST"]),
        Route("/api/v1/integrations/github/pr", api_github_pr, methods=["POST"]),
        Route("/api/v1/integrations/github/webhook", api_github_webhook, methods=["POST"]),
        Route("/api/v1/roadmap/simulate", api_roadmap_simulate, methods=["GET"]),
        Route("/api/v1/compliance/evidence-pack.zip", api_evidence_pack_zip, methods=["GET"]),
    ])
    store = PlatformStore(db_path)
    application.state.store = store.unscoped() if store.multi_tenant else store
    return application


app = create_app()
