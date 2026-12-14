"""PQC Security Suite Continuous Compliance Control Plane & REST API (Starlette ASGI).

Environment configuration:
  PQC_DB_PATH             SQLite database path (default /tmp/pqc-platform.db)
  PQC_WEB_API_KEY         Optional bearer / X-API-Key secret protecting /api/v1/*
  PQC_WEB_ALLOW_PRIVATE   Set "true" to allow probing private/loopback/RFC1918 IPs (VPC deployments)
  PQC_WEB_ALLOWED_HOSTS   Optional comma-separated host allowlist (supports *.domain wildcards)
  PQC_WEB_SCAN_ROOT       Optional mounted directory allowed for POST /api/v1/scan
  PQC_SIGNING_KEY         Optional persistent ML-DSA prover key for signed attestations
  PQC_SIGNING_KEY_PASSPHRASE Optional passphrase for encrypted ML-DSA prover key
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
from starlette.responses import HTMLResponse, JSONResponse, PlainTextResponse
from starlette.routing import Route

from src.agents.artifacts import verify_audit_pack
from src.cbom.repo_scanner import scan_repository
from src.cbom.risk_and_bom import build_cyclonedx_1_7_cbom, validate_cyclonedx_cbom
from src.cbom.sarif import cbom_to_sarif
from src.platform.frameworks import (
    create_signed_attestation,
    evaluate_compliance,
    render_board_report_markdown,
    verify_attestation_record,
)
from src.platform.store import PlatformStore
from src.redteam.findings import endpoint_findings
from src.redteam.identity_probe import probe_identity
from src.redteam.ssh_probe import probe_ssh_kex
from src.redteam.targets import TargetError, host_matches, parse_target
from src.redteam.tls_probe import probe_endpoint_pqc
from src.web.ui import DASHBOARD_HTML

MAX_UPLOAD_BYTES = 25 * 1024 * 1024


def _store(request: Request) -> PlatformStore:
    st = getattr(request.app.state, "store", None)
    if st is None:
        st = PlatformStore()
        request.app.state.store = st
    return st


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
        pass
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


def _run_target_probe(raw_target: str, origin: str = "") -> tuple[dict | None, str | None, int]:
    try:
        t = parse_target(raw_target)
    except TargetError as exc:
        return None, str(exc), 400
    if t.wildcard:
        return None, "Wildcard targets cannot be probed directly; specify a concrete hostname.", 400
    if policy_err := _check_probe_policy(t.host):
        return None, policy_err, 403
    if origin:
        try:
            ot = parse_target(origin)
        except TargetError as exc:
            return None, f"Invalid origin: {exc}", 400
        if origin_err := _check_probe_policy(ot.host):
            return None, origin_err, 403

    if t.protocol == "ssh":
        res = probe_ssh_kex(t.host, t.port, include_transcripts=False)
    elif t.protocol == "oidc":
        res = probe_identity(t.host, t.port)
    else:
        res = probe_endpoint_pqc(t.host, t.port, origin or None, include_transcripts=False, starttls=t.starttls, deep=True)
    return res, None, 200


# ------------------------------------------------------------------ core endpoints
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
        "version": "2.4.0",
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
    res, err, code = _run_target_probe(raw_target, origin)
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
    cbom_findings = [f.to_dict() for f in endpoint_findings(res)]
    return JSONResponse({"probe": res, "grade": grade, "findings": cbom_findings})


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

    store = _store(request)
    findings, ledger = scan_repository(target)
    cbom = build_cyclonedx_1_7_cbom(findings)
    schema_errors = validate_cyclonedx_cbom(cbom)
    sarif = cbom_to_sarif(cbom)
    summary = summarize_cbom(cbom, store.active_waiver_fingerprints())
    repo_label = subpath or target.name or "mounted-repo"
    scan_rec = store.record_scan(repo_label, cbom, ledger, summary, not schema_errors)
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
    if auth_err := _check_auth(request):
        return auth_err
    try:
        body = await request.json()
        rec = _store(request).create_waiver(
            fingerprint=str(body.get("fingerprint") or ""),
            reason=str(body.get("reason") or ""),
            algorithm=str(body.get("algorithm") or ""),
            location=str(body.get("location") or ""),
            compensating_control=str(body.get("compensating_control") or ""),
            owner=str(body.get("owner") or ""),
            reviewer=str(body.get("reviewer") or ""),
            expires_at=str(body.get("expires_at") or ""),
            status=str(body.get("status") or "pending"),
        )
    except (ValueError, TypeError) as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)
    return JSONResponse({"waiver": rec}, status_code=201)


async def api_waivers_update(request: Request) -> JSONResponse:
    if auth_err := _check_auth(request):
        return auth_err
    try:
        body = await request.json()
        rec = _store(request).update_waiver_status(
            request.path_params["waiver_id"],
            str(body.get("status") or ""),
            reviewer=str(body.get("reviewer") or ""),
        )
    except (ValueError, TypeError) as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)
    if rec is None:
        return JSONResponse({"error": "Waiver not found."}, status_code=404)
    return JSONResponse({"waiver": rec})


async def api_vendors_list(request: Request) -> JSONResponse:
    if auth_err := _check_auth(request):
        return auth_err
    only_ref = request.query_params.get("only_referenced") in ("1", "true", "yes")
    return JSONResponse({"vendors": _store(request).list_vendors(only_referenced=only_ref)})


async def api_vendors_create(request: Request) -> JSONResponse:
    if auth_err := _check_auth(request):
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
    if auth_err := _check_auth(request):
        return auth_err
    store = _store(request)
    vid = request.path_params["vendor_id"]
    vendor = store.get_vendor(vid)
    if vendor is None:
        return JSONResponse({"error": f"Unknown vendor {vid!r}."}, status_code=404)
    res, err, code = _run_target_probe(vendor["primary_host"])
    if err:
        return JSONResponse({"error": err}, status_code=code)
    grade = grade_endpoint(res)
    updated = store.update_vendor_probe(vid, res, grade)
    return JSONResponse({"vendor": updated, "probe": res, "grade": grade})


async def api_attestations_list(request: Request) -> JSONResponse:
    if auth_err := _check_auth(request):
        return auth_err
    return JSONResponse({"attestations": _store(request).list_attestations(limit=25)})


async def api_attestations_create(request: Request) -> JSONResponse:
    if auth_err := _check_auth(request):
        return auth_err
    try:
        body = await request.json() if (await request.body()) else {}
    except Exception:  # noqa: BLE001
        return JSONResponse({"error": "Request body must be valid JSON."}, status_code=400)
    org_name = str((body or {}).get("org_name") or "Organization").strip()[:120]
    period = str((body or {}).get("period") or "").strip()[:32]
    att = create_signed_attestation(_store(request), org_name=org_name, period=period)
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


def create_app(db_path: str | Path | None = None) -> Starlette:
    application = Starlette(routes=[
        Route("/", index, methods=["GET"]),
        Route("/api/v1/health", health, methods=["GET"]),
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
    ])
    application.state.store = PlatformStore(db_path)
    return application


app = create_app()
