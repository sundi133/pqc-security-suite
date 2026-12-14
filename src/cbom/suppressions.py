"""Repository-level PQC business context and audited suppressions (.pqc.yaml).

Lets engineering and security teams:
  * override data shelf-life (`data_ttl_years`) per path glob so Mosca timelines
    reflect real business retention (e.g. 15y payments vs 1y dev scripts)
  * suppress known non-production / test-probe findings by fingerprint or path glob
    with a mandatory `reason`, optional `reviewer`, and optional `expires` ISO date
    (expired suppressions automatically re-open)

Suppressed findings stay in the CBOM and SARIF (as official SARIF `suppressions`)
for full auditability, but do not fail the CI gate.
"""
from __future__ import annotations

import fnmatch
import re
from datetime import date, datetime, timezone
from pathlib import Path

import yaml

from src.cbom.ast_scanner import CryptoFinding
from src.cbom.risk_and_bom import fingerprint

POLICY_FILENAMES = (".pqc.yaml", ".pqc.yml")


def load_repo_policy(root: Path, explicit_path: str | Path | None = None) -> dict:
    """Load `.pqc.yaml` from `root` (or `explicit_path`). Returns {} when absent."""
    candidates = [Path(explicit_path)] if explicit_path else [root / name for name in POLICY_FILENAMES]
    for p in candidates:
        if p.is_file():
            try:
                data = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
                if isinstance(data, dict):
                    return {**data, "_policy_file": str(p)}
            except (OSError, yaml.YAMLError):
                return {}
    return {}


def _is_expired(expires: str | None, today: date) -> bool:
    if not expires:
        return False
    try:
        return date.fromisoformat(str(expires)[:10]) < today
    except ValueError:
        return False


def _file_part(location: str) -> str:
    return re.sub(r":\d+$", "", location or "")


def apply_repo_policy(
    findings: list[CryptoFinding],
    policy: dict,
    *,
    today: date | None = None,
) -> dict:
    """Apply `data_ttl_overrides` and `suppressions` in-place. Returns summary stats."""
    if not policy:
        return {"loaded": False, "ttl_overrides_applied": 0, "suppressed": 0, "expired_suppressions": 0}

    now_date = today or datetime.now(timezone.utc).date()
    ttl_rules = [r for r in (policy.get("data_ttl_overrides") or []) if isinstance(r, dict)]
    sup_rules = [r for r in (policy.get("suppressions") or []) if isinstance(r, dict)]

    ttl_applied = 0
    suppressed_count = 0
    expired_seen = sum(1 for r in sup_rules if _is_expired(r.get("expires"), now_date))

    for f in findings:
        rel = _file_part(f.location)
        for rule in ttl_rules:
            pat = rule.get("path")
            ttl = rule.get("data_ttl_years")
            if pat and ttl is not None and fnmatch.fnmatch(rel, str(pat)):
                f.data_ttl_years = max(0, min(int(ttl), 100))
                f.context["ttl_override"] = str(pat)
                ttl_applied += 1
                break

        fp = fingerprint(f)
        for rule in sup_rules:
            reason = str(rule.get("reason") or "").strip()
            if not reason:
                continue  # audit rule: suppressions must state a reason
            if _is_expired(rule.get("expires"), now_date):
                continue
            r_fp = rule.get("fingerprint")
            r_path = rule.get("path")
            r_alg = rule.get("algorithm")
            if not r_fp and not r_path:
                continue
            if r_fp and str(r_fp) != fp:
                continue
            if r_path and not fnmatch.fnmatch(rel, str(r_path)):
                continue
            if r_alg and str(r_alg).lower() not in f.algorithm.lower():
                continue
            f.context["suppressed"] = True
            f.context["suppression_reason"] = reason[:300]
            if rule.get("reviewer"):
                f.context["suppression_reviewer"] = str(rule["reviewer"])[:120]
            if rule.get("expires"):
                f.context["suppression_expires"] = str(rule["expires"])[:32]
            suppressed_count += 1
            break

    return {
        "loaded": True,
        "policy_file": policy.get("_policy_file", ""),
        "ttl_overrides_applied": ttl_applied,
        "suppressed": suppressed_count,
        "expired_suppressions": expired_seen,
    }
