"""Multi-tenant SaaS mode switches and per-organization policy helpers.

Single-tenant (default): one workspace per deployment, everything lives in the `default`
organization, and every existing behaviour (open local mode, env API keys, mounted scan root,
VPC private probing) is unchanged.

Multi-tenant (`PQC_MULTI_TENANT=true`, e.g. a shared Railway deployment):
  * every request is bound to exactly one organization; tenant data is never readable across orgs
  * sign-up creates a new organization (or joins one through an invitation)
  * authentication is always required (no open mode)
  * org-scoped API keys (`pqc_...`) replace the deployment-wide env keys for tenant APIs;
    `PQC_PLATFORM_ADMIN_KEY` unlocks the platform-operator endpoints only
  * private / internal network probing is always refused (shared egress)
  * the shared mounted scan root is disabled; scans arrive as uploaded CBOMs or artifacts
  * per-organization probe allowlists and rate limits apply
"""
from __future__ import annotations

import os
import re
import threading
import time

DEFAULT_ORG = "default"

ORG_SETTING_KEYS = (
    "allowed_hosts",          # list[str] of host patterns (supports *.domain wildcards)
    "trust_public",           # bool: publish /trust?org=<slug> without sign-in
    "trust_org_name",         # str: display name on the public Trust Center
    "github_webhook_secret",  # str: per-org secret for the GitHub webhook endpoint
    "waiver_warn_days",       # int: drift monitor waiver-expiry warning window
)


def _truthy(val: str) -> bool:
    return val.strip().lower() in ("1", "true", "yes", "on")


def multi_tenant_enabled() -> bool:
    return _truthy(os.environ.get("PQC_MULTI_TENANT", ""))


def slugify(name: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", name.strip().lower()).strip("-")
    return slug[:40] or "org"


def sanitize_org_settings(raw: dict | None, *, current: dict | None = None) -> dict:
    """Validate an org settings patch; unknown keys are rejected, values are type-checked."""
    out = dict(current or {})
    for key, val in (raw or {}).items():
        if key not in ORG_SETTING_KEYS:
            raise ValueError(f"Unknown organization setting {key!r}.")
        if key == "allowed_hosts":
            if isinstance(val, str):
                val = [p for p in (x.strip() for x in val.split(",")) if p]
            if not isinstance(val, list) or not all(isinstance(x, str) for x in val):
                raise ValueError("'allowed_hosts' must be a list of host patterns.")
            out[key] = [x.strip().lower()[:255] for x in val if x.strip()][:200]
        elif key == "trust_public":
            out[key] = bool(val)
        elif key == "waiver_warn_days":
            out[key] = max(1, min(365, int(val)))
        else:
            out[key] = str(val or "").strip()[:256]
    return out


class RateLimiter:
    """In-process sliding-window limiter keyed by organization (one replica; use Redis to scale out)."""

    def __init__(self) -> None:
        self._hits: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    @staticmethod
    def limit_per_minute() -> int:
        try:
            return max(0, int(os.environ.get("PQC_ORG_RATE_LIMIT_PER_MIN", "60") or 60))
        except ValueError:
            return 60

    def allow(self, key: str, limit: int | None = None, window: float = 60.0) -> bool:
        cap = self.limit_per_minute() if limit is None else limit
        if cap <= 0:
            return True
        now = time.monotonic()
        with self._lock:
            hits = [t for t in self._hits.get(key, []) if now - t < window]
            if len(hits) >= cap:
                self._hits[key] = hits
                return False
            hits.append(now)
            self._hits[key] = hits
            return True

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()
