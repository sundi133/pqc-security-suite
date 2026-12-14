"""Proactive Continuous PQC Drift Monitor & Webhook Alert Dispatcher.

Runs on-demand (`POST /api/v1/monitor/run`) or on a background interval
(`PQC_DRIFT_INTERVAL_SECONDS`) to detect:
  1. Expired or expiring-soon cryptographic waivers (default warning window: 14 days)
  2. Undocumented shadow-crypto runtime flows (classical HNDL, draft Kyber, TLS 1.2)
  3. Live endpoint PQC regressions (when `reprobe_endpoints=True`)
  4. Active unwaived Mosca `AT RISK NOW` cryptographic assets

New alerts are deduplicated against open alerts, persisted to SQLite, and delivered to
configured Slack or generic JSON webhooks (with optional HMAC-SHA256 `X-PQC-Signature`).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import urllib.request
from datetime import date, datetime, timedelta, timezone

from src.platform.frameworks import evaluate_compliance
from src.platform.store import PlatformStore


def _webhook_matches(webhook: dict, category: str) -> bool:
    ev = webhook.get("events") or ["*"]
    return "*" in ev or category in ev


def deliver_webhook(webhook: dict, alert: dict) -> bool:
    """Deliver an alert to a Slack or generic JSON webhook with optional HMAC-SHA256 signature."""
    fmt = webhook.get("format", "generic")
    if fmt == "slack":
        payload_obj = {
            "text": (
                f"*[PQC Drift · {alert['severity'].upper()}]* {alert['title']}\n"
                f"Target: `{alert.get('target') or 'n/a'}` · Category: `{alert['category']}`\n"
                f"{alert.get('detail', '')}"
            )
        }
    else:
        payload_obj = {"event": "pqc.drift.alert", "alert": alert}

    body = json.dumps(payload_obj, sort_keys=True).encode("utf-8")
    headers = {"Content-Type": "application/json", "User-Agent": "pqc-security-suite/2.7"}
    secret = webhook.get("secret") or ""
    if secret:
        sig = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
        headers["X-PQC-Signature"] = f"sha256={sig}"

    req = urllib.request.Request(webhook["url"], data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=6) as resp:
            return 200 <= getattr(resp, "status", 200) < 300
    except Exception:  # noqa: BLE001
        return False


def run_drift_check(
    store: PlatformStore,
    *,
    reprobe_endpoints: bool = False,
    probe_fn=None,
    warn_days: int | None = None,
) -> dict:
    """Evaluate drift signals, persist deduplicated alerts, and fan out to webhooks."""
    days_win = warn_days if warn_days is not None else int(os.environ.get("PQC_WAIVER_WARN_DAYS", "14") or 14)
    today = datetime.now(timezone.utc).date()
    cutoff = today + timedelta(days=days_win)

    open_alerts = store.list_alerts(limit=200, only_open=True)
    open_keys = {(a["category"], a["target"], a["title"]) for a in open_alerts}
    webhooks = store.list_webhooks(only_enabled=True, include_secret=True)

    candidates: list[dict] = []

    # 1. Waiver expiry & upcoming expiry
    for w in store.list_waivers():
        st = w["effective_status"]
        target = w["location"] or w["fingerprint"]
        if st == "expired":
            candidates.append({
                "severity": "high",
                "category": "waiver_expired",
                "title": f"Cryptographic waiver {w['id']} has expired",
                "detail": f"Finding {w['fingerprint']} ({target}) expired on {w['expires_at']}; renew with human review or remediate.",
                "target": target,
            })
        elif st == "approved" and w.get("expires_at"):
            try:
                exp_d = date.fromisoformat(w["expires_at"][:10])
                if today <= exp_d <= cutoff:
                    candidates.append({
                        "severity": "medium",
                        "category": "waiver_expiring",
                        "title": f"Waiver {w['id']} expires within {days_win} days ({w['expires_at']})",
                        "detail": f"Approved exception for {w['fingerprint']} ({target}) owned by {w.get('owner') or 'unassigned'} expires soon.",
                        "target": target,
                    })
            except ValueError:
                pass

    # 2. Undocumented quantum-vulnerable shadow-crypto runtime flows
    shadow_vuln = [
        f for f in store.list_runtime_flows(limit=200, only_shadow=True)
        if f["pqc_status"] != "PQC_HYBRID"
    ]
    seen_shadow_hosts: set[str] = set()
    for f in shadow_vuln:
        h = f["dst_host"]
        if h in seen_shadow_hosts:
            continue
        seen_shadow_hosts.add(h)
        candidates.append({
            "severity": "high",
            "category": "shadow_crypto",
            "title": f"Undocumented shadow-crypto destination: {h}",
            "detail": (
                f"Workload {f['src_workload']} negotiated {f['tls_version']} / {f['negotiated_group']} "
                f"({f['pqc_status']}) to {h}:{f['dst_port']}, which is absent from scanned repos."
            ),
            "target": h,
        })

    # 3. Optional live re-probe regression check on monitored endpoints
    reprobed = 0
    if reprobe_endpoints and probe_fn is not None:
        for ep in store.list_endpoints():
            prev_verdict = ep.get("last_verdict") or ""
            res, err, _code = probe_fn(ep["target"], ep.get("origin") or "")
            if err or res is None:
                continue
            reprobed += 1
            new_verdict = res.get("verdict", "")
            if prev_verdict in ("PQC_HYBRID_READY", "SSH_PQ_HYBRID_READY") and new_verdict != prev_verdict:
                candidates.append({
                    "severity": "critical",
                    "category": "endpoint_regression",
                    "title": f"PQC regression on {ep['target']} ({prev_verdict} -> {new_verdict})",
                    "detail": res.get("remediation") or f"Endpoint dropped from {prev_verdict} to {new_verdict}.",
                    "target": ep["target"],
                })

    # 4. Active unwaived Mosca AT RISK NOW exposure
    posture = evaluate_compliance(store)
    mosca_now = posture["overview"]["mosca_at_risk_now"]
    if mosca_now > 0:
        candidates.append({
            "severity": "high",
            "category": "mosca_risk",
            "title": f"{mosca_now} cryptographic asset(s) are Mosca AT RISK NOW",
            "detail": "Harvest-Now-Decrypt-Later exposure exceeds the configured CRQC horizon; prioritize P0 remediation or formally waive.",
            "target": "compliance-posture",
        })

    created: list[dict] = []
    deliveries = 0
    for item in candidates:
        key = (item["category"], item["target"], item["title"])
        if key in open_keys:
            continue
        open_keys.add(key)
        sent = 0
        for wh in webhooks:
            if _webhook_matches(wh, item["category"]):
                if deliver_webhook(wh, item):
                    sent += 1
                    deliveries += 1
        rec = store.record_alert(
            severity=item["severity"],
            category=item["category"],
            title=item["title"],
            detail=item["detail"],
            target=item["target"],
            delivered_count=sent,
        )
        created.append(rec)

    store.record_activity(
        actor_type="system",
        actor_name="drift-monitor",
        channel="sensor",
        action="drift_check",
        target="control-plane",
        status="ok",
        summary=f"Drift check evaluated {len(candidates)} signal(s): {len(created)} new alert(s), {deliveries} webhook deliveries.",
    )
    return {
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "signals_found": len(candidates),
        "new_alerts": len(created),
        "webhooks_delivered": deliveries,
        "endpoints_reprobed": reprobed,
        "alerts": created,
    }
