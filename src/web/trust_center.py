"""Breakthrough 1: Public Verifiable PQC Trust Center & Embeddable SVG Badge.

Gives every customer a customer-facing Trust Center (`GET /trust`, `GET /api/v1/trust`,
`GET /trust/badge.svg`, `GET /api/v1/trust/verify`) that proves live Post-Quantum
Cryptography readiness and FIPS 204 ML-DSA attestation authenticity to enterprise
prospects, banks, and regulators — without leaking internal file paths or secrets.
"""
from __future__ import annotations

import html
import os
from datetime import datetime, timezone

from src.platform.frameworks import evaluate_compliance, verify_attestation_record
from src.platform.store import PlatformStore


def trust_center_is_public() -> bool:
    return os.environ.get("PQC_TRUST_PUBLIC", "true").strip().lower() not in ("0", "false", "no")


def _trust_grade(score: float, has_valid_attestation: bool) -> str:
    if score >= 95.0 and has_valid_attestation:
        return "A+"
    if score >= 85.0:
        return "A"
    if score >= 70.0:
        return "B"
    if score >= 50.0:
        return "C"
    if score >= 25.0:
        return "D"
    return "F"


def build_trust_summary(store: PlatformStore, org_name: str | None = None) -> dict:
    """Build a zero-leak public Trust Center payload safe for external enterprise prospects."""
    posture = evaluate_compliance(store)
    atts = store.list_attestations(limit=1)
    latest_att = None
    att_verified = False
    if atts:
        full_att = store.get_attestation(atts[0]["id"])
        if full_att:
            ver = verify_attestation_record(full_att)
            att_verified = bool(ver.get("valid"))
            latest_att = {
                "id": full_att["id"],
                "org_name": full_att["org_name"],
                "period": full_att["period"],
                "overall_score": full_att["overall_score"],
                "signature_alg": full_att["signature_alg"],
                "public_key_sha256": full_att["public_key_sha256"],
                "created_at": full_att["created_at"],
                "verified": att_verified,
            }

    resolved_org = (
        (org_name or "").strip()
        or (latest_att["org_name"] if latest_att else "")
        or os.environ.get("PQC_TRUST_ORG_NAME", "").strip()
        or "Organization"
    )
    score = float(posture["overall_compliance_pct"])
    grade = _trust_grade(score, att_verified)

    # Sanitized public frameworks (aggregate counts only — no internal code file paths)
    public_frameworks = [
        {
            "id": fw["id"],
            "name": fw["name"],
            "deadline": fw["deadline"],
            "score_pct": fw["score_pct"],
            "counts": fw["counts"],
        }
        for fw in posture["frameworks"]
    ]

    # Publicly monitored endpoints (never expose internal origin IPs)
    public_endpoints = [
        {
            "target": ep["target"],
            "protocol": ep["protocol"],
            "grade": ep.get("last_grade") or "—",
            "verdict": ep.get("last_verdict") or "UNPROBED",
            "key_exchange": ep.get("key_exchange") or "—",
            "symmetric_cnsa2": ep.get("symmetric_cnsa2"),
            "last_probed_at": ep.get("last_probed_at"),
        }
        for ep in store.list_endpoints()
    ]

    ov = posture["overview"]
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "org_name": resolved_org,
        "grade": grade,
        "overall_compliance_pct": score,
        "ml_dsa_attested": att_verified,
        "latest_attestation": latest_att,
        "metrics": {
            "endpoints_monitored": ov["endpoints_monitored"],
            "endpoints_pq_ready": ov["endpoints_pq_ready"],
            "repos_monitored": ov["repos_monitored"],
            "vendors_probed": ov["vendors_probed"],
            "vendors_referenced": ov["vendors_referenced"],
        },
        "frameworks": public_frameworks,
        "endpoints": public_endpoints,
    }


def render_trust_badge_svg(summary: dict) -> str:
    """Render a crisp, zero-dependency shields-style embeddable SVG PQC Trust Badge."""
    grade = str(summary.get("grade") or "F")
    score = summary.get("overall_compliance_pct", 0.0)
    signed = bool(summary.get("ml_dsa_attested"))
    left = "PQC Verified" if signed else "PQC Readiness"
    right = f"Grade {grade} · {score}%{' · ML-DSA' if signed else ''}"

    color = (
        "#16a34a" if grade.startswith("A")
        else "#0284c7" if grade == "B"
        else "#ca8a04" if grade == "C"
        else "#ea580c" if grade == "D"
        else "#dc2626"
    )
    lw = max(84, len(left) * 7 + 18)
    rw = max(110, len(right) * 6 + 22)
    tw = lw + rw
    e_left = html.escape(left)
    e_right = html.escape(right)
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{tw}" height="22" role="img" aria-label="{e_left}: {e_right}">'
        f'<title>{e_left}: {e_right}</title>'
        f'<clipPath id="r"><rect width="{tw}" height="22" rx="4" fill="#fff"/></clipPath>'
        f'<g clip-path="url(#r)">'
        f'<rect width="{lw}" height="22" fill="#18181b"/>'
        f'<rect x="{lw}" width="{rw}" height="22" fill="{color}"/>'
        f'</g>'
        f'<g fill="#ffffff" text-anchor="middle" font-family="-apple-system,BlinkMacSystemFont,Segoe UI,sans-serif" font-size="11" font-weight="600">'
        f'<text x="{lw / 2:.1f}" y="15">{e_left}</text>'
        f'<text x="{lw + rw / 2:.1f}" y="15">{e_right}</text>'
        f'</g></svg>'
    )


def render_trust_center_html(summary: dict, base_url: str) -> str:
    """Render the 100% air-gap, shadcn/ui Zinc public PQC Trust Center page."""
    e = html.escape
    clean_base = base_url.rstrip("/")
    org = e(summary["org_name"])
    grade = e(summary["grade"])
    score = e(str(summary["overall_compliance_pct"]))
    att = summary.get("latest_attestation")
    m = summary["metrics"]

    grade_cls = (
        "ok" if summary["grade"].startswith("A")
        else "info" if summary["grade"] == "B"
        else "warn" if summary["grade"] == "C"
        else "err"
    )

    fw_cards = "".join(
        f"""<div class="fw">
          <div class="fw-top">
            <div><div class="fw-name">{e(fw['name'])}</div><div class="muted">{e(fw['deadline'])}</div></div>
            <div class="fw-pct">{e(str(fw['score_pct']))}%</div>
          </div>
          <div class="bar"><div class="bar-fill" style="width:{fw['score_pct']}%;background:{'#16a34a' if fw['score_pct']>=80 else ('#ca8a04' if fw['score_pct']>=50 else '#dc2626')}"></div></div>
          <div class="muted">{fw['counts']['pass']} pass · {fw['counts']['partial']} partial · {fw['counts']['fail']} fail</div>
        </div>"""
        for fw in summary["frameworks"]
    )

    ep_rows = "".join(
        f"""<tr>
          <td><code>{e(ep['target'])}</code></td>
          <td>{e(ep['protocol'])}</td>
          <td><span class="badge {'ok' if str(ep['grade']).startswith('A') else 'warn'}">{e(str(ep['grade']))}</span></td>
          <td><code>{e(str(ep['verdict']))}</code></td>
          <td><code>{e(str(ep['key_exchange']))}</code></td>
        </tr>"""
        for ep in summary["endpoints"]
    ) or '<tr><td colspan="5" class="muted" style="text-align:center;padding:18px">No public endpoints published yet.</td></tr>'

    if att:
        att_html = f"""<div class="att-box">
          <div>
            <div style="font-weight:600;font-size:14px">FIPS 204 {e(att['signature_alg'])} Signed Quarterly Attestation</div>
            <div class="muted">ID: <code>{e(att['id'])}</code> · Period: <strong>{e(att['period'])}</strong> · Key SHA-256: <code>{e(att['public_key_sha256'][:20])}…</code></div>
          </div>
          <button class="btn" onclick="verifyLive()">Verify ML-DSA Signature</button>
        </div>
        <div id="ver-out"></div>"""
    else:
        att_html = '<div class="muted">No quarterly ML-DSA attestation signed yet. Issue one in the Control Plane Compliance tab.</div>'

    md_badge = f"[![PQC Verified]({clean_base}/trust/badge.svg)]({clean_base}/trust)"

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>{org} — Post-Quantum Cryptography Trust Center</title>
<style>
  :root {{ --bg:#ffffff; --fg:#09090b; --muted:#71717a; --surface:#f4f4f5; --border:#e4e4e7; --primary:#18181b; --primary-fg:#fafafa; --ok-bg:#f0fdf4; --ok-fg:#15803d; --ok-bd:#bbf7d0; --info-bg:#f0f9ff; --info-fg:#0369a1; --warn-bg:#fefce8; --warn-fg:#a16207; --err-bg:#fef2f2; --err-fg:#b91c1c; }}
  [data-theme="dark"] {{ --bg:#09090b; --fg:#fafafa; --muted:#a1a1aa; --surface:#18181b; --border:#27272a; --primary:#fafafa; --primary-fg:#18181b; --ok-bg:rgba(22,163,74,0.14); --ok-fg:#4ade80; --ok-bd:rgba(34,197,94,0.28); --info-bg:rgba(2,132,199,0.16); --info-fg:#38bdf8; --warn-bg:rgba(202,138,4,0.16); --warn-fg:#facc15; --err-bg:rgba(220,38,38,0.16); --err-fg:#f87171; }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; background:var(--bg); color:var(--fg); font-size:14px; line-height:1.5; }}
  .topbar {{ position:sticky; top:0; z-index:20; background:color-mix(in srgb, var(--bg) 92%, transparent); backdrop-filter:blur(10px); border-bottom:1px solid var(--border); }}
  .topbar-inner {{ max-width:960px; margin:0 auto; padding:0 20px; height:56px; display:flex; align-items:center; justify-content:space-between; gap:12px; flex-wrap:wrap; }}
  .brand {{ display:flex; align-items:center; gap:9px; font-weight:600; font-size:14.5px; color:var(--fg); text-decoration:none; letter-spacing:-0.02em; }}
  .brand-icon {{ width:26px; height:26px; border-radius:6px; background:var(--primary); color:var(--primary-fg); display:inline-flex; align-items:center; justify-content:center; }}
  .topnav {{ display:flex; align-items:center; gap:6px; flex-wrap:wrap; }}
  .navlink {{ display:inline-flex; align-items:center; gap:5px; padding:5px 10px; border-radius:6px; font-size:12.5px; font-weight:500; color:var(--muted); text-decoration:none; border:1px solid transparent; }}
  .navlink:hover {{ background:var(--surface); color:var(--fg); }}
  .navlink.primary {{ border-color:var(--border); color:var(--fg); background:var(--bg); }}
  .wrap {{ max-width:960px; margin:0 auto; padding:28px 20px 64px; }}
  .hero {{ display:flex; align-items:center; justify-content:space-between; gap:20px; flex-wrap:wrap; padding-bottom:22px; border-bottom:1px solid var(--border); margin-bottom:24px; }}
  .grade-pill {{ width:64px; height:64px; border-radius:12px; display:flex; align-items:center; justify-content:center; font-size:28px; font-weight:700; font-family:ui-monospace,monospace; border:1px solid var(--border); }}
  .grade-pill.ok {{ background:var(--ok-bg); color:var(--ok-fg); border-color:var(--ok-bd); }}
  .grade-pill.info {{ background:var(--info-bg); color:var(--info-fg); }}
  .grade-pill.warn {{ background:var(--warn-bg); color:var(--warn-fg); }}
  .grade-pill.err {{ background:var(--err-bg); color:var(--err-fg); }}
  .card {{ border:1px solid var(--border); border-radius:10px; padding:20px; margin-bottom:18px; }}
  .card h2 {{ margin:0 0 12px; font-size:16px; letter-spacing:-0.02em; }}
  .kpis {{ display:grid; grid-template-columns:repeat(4,minmax(0,1fr)); gap:12px; margin-bottom:18px; }}
  .kpi {{ border:1px solid var(--border); border-radius:10px; padding:14px; }}
  .kpi-val {{ font-size:22px; font-weight:700; margin-top:4px; }}
  .fws {{ display:grid; grid-template-columns:repeat(2,minmax(0,1fr)); gap:12px; }}
  .fw {{ border:1px solid var(--border); border-radius:8px; padding:14px; }}
  .fw-top {{ display:flex; justify-content:space-between; align-items:flex-start; }}
  .fw-name {{ font-weight:600; }}
  .fw-pct {{ font-family:ui-monospace,monospace; font-weight:700; font-size:18px; }}
  .bar {{ height:6px; border-radius:999px; background:var(--surface); overflow:hidden; margin:10px 0 8px; }}
  .bar-fill {{ height:100%; border-radius:999px; }}
  .muted {{ color:var(--muted); font-size:12.5px; }}
  .att-box {{ display:flex; align-items:center; justify-content:space-between; gap:12px; flex-wrap:wrap; }}
  .btn {{ background:var(--primary); color:var(--primary-fg); border:none; border-radius:7px; padding:8px 14px; font-size:13px; font-weight:500; cursor:pointer; }}
  .btn:hover {{ opacity:0.9; }}
  .badge {{ display:inline-block; padding:2px 8px; border-radius:6px; font-family:ui-monospace,monospace; font-size:11.5px; font-weight:600; }}
  .badge.ok {{ background:var(--ok-bg); color:var(--ok-fg); }}
  .badge.warn {{ background:var(--warn-bg); color:var(--warn-fg); }}
  table {{ width:100%; border-collapse:collapse; font-size:13px; }}
  th, td {{ text-align:left; padding:9px 10px; border-bottom:1px solid var(--border); }}
  th {{ background:var(--surface); color:var(--muted); font-size:12px; }}
  code {{ font-family:ui-monospace,monospace; font-size:12px; background:var(--surface); padding:2px 5px; border-radius:4px; }}
  .alert-ok {{ margin-top:12px; padding:10px 12px; border-radius:8px; background:var(--ok-bg); color:var(--ok-fg); border:1px solid var(--ok-bd); font-size:13px; }}
  .alert-err {{ margin-top:12px; padding:10px 12px; border-radius:8px; background:var(--err-bg); color:var(--err-fg); font-size:13px; }}
  @media (max-width:720px) {{ .kpis, .fws {{ grid-template-columns:1fr; }} }}
</style>
</head>
<body>
<header class="topbar">
  <div class="topbar-inner">
    <a class="brand" href="/">
      <span class="brand-icon" aria-hidden="true">
        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
      </span>
      <span>PQC Security Suite</span>
    </a>
    <nav class="topnav" aria-label="Trust Center Navigation">
      <a class="navlink primary" href="/">&larr; Control Plane</a>
      <a class="navlink" href="/#probe">Live Endpoints</a>
      <a class="navlink" href="/#canary">Canary &amp; PKI Lab</a>
      <a class="navlink" href="/#agents">AI Agents &amp; MCP</a>
      <button class="navlink primary" style="cursor:pointer" onclick="toggleTrustTheme()" title="Toggle theme">Theme</button>
    </nav>
  </div>
</header>
<div class="wrap">
  <div class="hero">
    <div style="display:flex;align-items:center;gap:14px">
      <div class="grade-pill {grade_cls}">{grade}</div>
      <div>
        <div class="muted" style="text-transform:uppercase;letter-spacing:0.06em;font-weight:600">Post-Quantum Cryptography Trust Center</div>
        <h1 style="margin:2px 0;font-size:24px;letter-spacing:-0.03em">{org}</h1>
        <div class="muted">Live FIPS 203/204/205 posture · Verified by PQC Security Suite</div>
      </div>
    </div>
    <img src="/trust/badge.svg" alt="PQC Verified Badge" />
  </div>

  <div class="kpis">
    <div class="kpi"><div class="muted">Overall PQC Score</div><div class="kpi-val">{score}%</div></div>
    <div class="kpi"><div class="muted">PQC-Ready Endpoints</div><div class="kpi-val">{m['endpoints_pq_ready']} / {m['endpoints_monitored']}</div></div>
    <div class="kpi"><div class="muted">Repositories Monitored</div><div class="kpi-val">{m['repos_monitored']}</div></div>
    <div class="kpi"><div class="muted">Vendors Probed</div><div class="kpi-val">{m['vendors_probed']} / {m['vendors_referenced']}</div></div>
  </div>

  <div class="card">
    <h2>Cryptographic Attestation Proof</h2>
    {att_html}
  </div>

  <div class="card">
    <h2>Regulatory Readiness Scorecards</h2>
    <div class="fws">{fw_cards}</div>
  </div>

  <div class="card">
    <h2>Continuously Monitored Perimeter Endpoints</h2>
    <div style="overflow-x:auto">
      <table>
        <thead><tr><th>Endpoint</th><th>Protocol</th><th>Grade</th><th>Verdict</th><th>Negotiated Key Exchange</th></tr></thead>
        <tbody>{ep_rows}</tbody>
      </table>
    </div>
  </div>

  <div class="card">
    <h2>Embed PQC Trust Badge</h2>
    <div class="muted" style="margin-bottom:8px">Embed this live SVG badge in enterprise security questionnaires, docs, or READMEs:</div>
    <code style="display:block;padding:10px;overflow-x:auto">{e(md_badge)}</code>
  </div>
</div>
<script>
function setTrustTheme(t) {{ document.documentElement.setAttribute('data-theme', t); localStorage.setItem('pqc-theme', t); }}
function toggleTrustTheme() {{ setTrustTheme(document.documentElement.getAttribute('data-theme') === 'dark' ? 'light' : 'dark'); }}
setTrustTheme(localStorage.getItem('pqc-theme') || 'light');
async function verifyLive() {{
  const out = document.getElementById('ver-out');
  out.innerHTML = '<div class="muted" style="margin-top:10px">Verifying FIPS 204 ML-DSA signature…</div>';
  const d = await (await fetch('/api/v1/trust/verify')).json();
  out.innerHTML = d.valid
    ? `<div class="alert-ok"><strong>VALID ${{d.signature_alg}} signature</strong> on attestation <code>${{d.attestation_id}}</code> (key SHA-256 <code>${{d.public_key_sha256.slice(0,20)}}…</code>).</div>`
    : `<div class="alert-err">Verification failed: ${{(d.problems || [d.error || 'unknown']).join('; ')}}</div>`;
}}
</script>
</body>
</html>"""
