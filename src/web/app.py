"""PQC Security Suite Web Control Plane & REST API (Starlette ASGI).

Environment configuration:
  PQC_WEB_API_KEY         Optional bearer / X-API-Key secret protecting /api/v1/*
  PQC_WEB_ALLOW_PRIVATE   Set "true" to allow probing private/loopback/RFC1918 IPs (VPC deployments)
  PQC_WEB_ALLOWED_HOSTS   Optional comma-separated host allowlist (supports *.domain wildcards)
  PQC_WEB_SCAN_ROOT       Optional mounted directory allowed for POST /api/v1/scan
"""
from __future__ import annotations

import hmac
import ipaddress
import os
import shutil
import socket
import subprocess
import tempfile
import zipfile
from collections import Counter
from pathlib import Path

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse
from starlette.routing import Route

from src.agents.artifacts import verify_audit_pack
from src.cbom.repo_scanner import scan_repository
from src.cbom.risk_and_bom import build_cyclonedx_1_7_cbom, validate_cyclonedx_cbom
from src.cbom.sarif import cbom_to_sarif
from src.redteam.findings import endpoint_findings
from src.redteam.identity_probe import probe_identity
from src.redteam.ssh_probe import probe_ssh_kex
from src.redteam.targets import TargetError, host_matches, parse_target
from src.redteam.tls_probe import probe_endpoint_pqc
from src.web.ui import DASHBOARD_HTML

MAX_UPLOAD_BYTES = 25 * 1024 * 1024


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


def _check_probe_policy(host: str) -> str | None:
    """Enforce optional allowlist and SSRF private-IP protection. Returns error message or None."""
    allowlist_raw = os.environ.get("PQC_WEB_ALLOWED_HOSTS", "").strip()
    if allowlist_raw:
        patterns = [p.strip().lower() for p in allowlist_raw.split(",") if p.strip()]
        if not any(host_matches(host, pat) for pat in patterns):
            return f"Host {host!r} is not in PQC_WEB_ALLOWED_HOSTS."

    if os.environ.get("PQC_WEB_ALLOW_PRIVATE", "").lower() in ("1", "true", "yes"):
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
        pass  # let the probe report unreachable cleanly if DNS fails
    return None


def _check_auth(request: Request) -> JSONResponse | None:
    expected = os.environ.get("PQC_WEB_API_KEY", "").strip()
    if not expected:
        return None
    header = request.headers.get("authorization", "")
    token = header.removeprefix("Bearer ").strip() if header.startswith("Bearer ") else request.headers.get("x-api-key", "").strip()
    if not token or not hmac.compare_digest(token, expected):
        return JSONResponse({"error": "Unauthorized: provide a valid Bearer token or X-API-Key."}, status_code=401)
    return None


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


def summarize_cbom(cbom: dict) -> dict:
    comps = cbom.get("components") or []
    vuln, safe, suppressed, mosca_now = 0, 0, 0, 0
    by_prio: Counter = Counter()
    for c in comps:
        props = {p["name"]: p["value"] for p in c.get("properties") or []}
        lvl = ((c.get("cryptoProperties") or {}).get("algorithmProperties") or {}).get("nistQuantumSecurityLevel", 0)
        if lvl > 0:
            safe += 1
        else:
            vuln += 1
        if props.get("pqc:suppressed") == "true":
            suppressed += 1
        if props.get("pqc:mosca") == "AT RISK NOW" and props.get("pqc:suppressed") != "true":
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


async def index(request: Request) -> HTMLResponse:
    return HTMLResponse(DASHBOARD_HTML)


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
        "version": "2.3.0",
        "liboqs_version": liboqs_ver,
        "openssl_mlkem": openssl_mlkem,
        "scan_root_configured": bool(os.environ.get("PQC_WEB_SCAN_ROOT", "").strip()),
        "auth_enabled": bool(os.environ.get("PQC_WEB_API_KEY", "").strip()),
    })


async def api_probe(request: Request) -> JSONResponse:
    if auth_err := _check_auth(request):
        return auth_err
    try:
        body = await request.json()
    except Exception:  # noqa: BLE001
        return JSONResponse({"error": "Request body must be valid JSON."}, status_code=400)
    raw_target = str(body.get("target") or "").strip()
    origin = str(body.get("origin") or "").strip()
    if not raw_target:
        return JSONResponse({"error": "Missing required field 'target'."}, status_code=400)
    try:
        t = parse_target(raw_target)
    except TargetError as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)
    if t.wildcard:
        return JSONResponse({"error": "Wildcard targets cannot be probed directly; specify a concrete hostname."}, status_code=400)
    if policy_err := _check_probe_policy(t.host):
        return JSONResponse({"error": policy_err}, status_code=403)
    if origin:
        try:
            ot = parse_target(origin)
        except TargetError as exc:
            return JSONResponse({"error": f"Invalid origin: {exc}"}, status_code=400)
        if origin_err := _check_probe_policy(ot.host):
            return JSONResponse({"error": origin_err}, status_code=403)

    if t.protocol == "ssh":
        res = probe_ssh_kex(t.host, t.port, include_transcripts=False)
    elif t.protocol == "oidc":
        res = probe_identity(t.host, t.port)
    else:
        res = probe_endpoint_pqc(t.host, t.port, origin or None, include_transcripts=False, starttls=t.starttls, deep=True)

    cbom_findings = [f.to_dict() for f in endpoint_findings(res)]
    return JSONResponse({"probe": res, "grade": grade_endpoint(res), "findings": cbom_findings})


async def api_scan(request: Request) -> JSONResponse:
    if auth_err := _check_auth(request):
        return auth_err
    scan_root_raw = os.environ.get("PQC_WEB_SCAN_ROOT", "").strip()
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

    findings, ledger = scan_repository(target)
    cbom = build_cyclonedx_1_7_cbom(findings)
    schema_errors = validate_cyclonedx_cbom(cbom)
    sarif = cbom_to_sarif(cbom)
    return JSONResponse({
        "summary": summarize_cbom(cbom),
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
    schema_errors = validate_cyclonedx_cbom(cbom)
    sarif = cbom_to_sarif(cbom)
    return JSONResponse({
        "summary": summarize_cbom(cbom),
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


def create_app() -> Starlette:
    return Starlette(routes=[
        Route("/", index, methods=["GET"]),
        Route("/api/v1/health", health, methods=["GET"]),
        Route("/api/v1/probe", api_probe, methods=["POST"]),
        Route("/api/v1/scan", api_scan, methods=["POST"]),
        Route("/api/v1/cbom/analyze", api_cbom_analyze, methods=["POST"]),
        Route("/api/v1/verify", api_verify, methods=["POST"]),
    ])


app = create_app()
