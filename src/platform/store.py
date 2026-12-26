"""Multi-tenant persistence for the Continuous PQC Compliance Platform.

SQLite by default (zero external dependencies: air-gapped, BYO-VPC with a PVC) or Postgres
when `DATABASE_URL` is set (shared multi-tenant SaaS, e.g. Railway). Every tenant row carries
an `org_id`; a store instance is bound to one organization (`store.for_org(org_id)`) and every
tenant query filters on it, so one organization can never read or modify another's data.
A store bound to no organization refuses tenant queries outright (fail closed).

Tracks:
  * Monitored repositories & live endpoints (continuous inventory)
  * Timestamped scan & probe snapshots (historical readiness & HNDL trends)
  * GRC waiver / exception governance (pending -> approved / rejected / revoked / expired)
  * Third-Party Vendor PQC Intelligence Graph (seeded + auto-linked from outbound repo hosts)
  * ML-DSA signed quarterly compliance attestations (verifiable by attestation ID)
  * Organizations, memberships, org-scoped API keys, invitations, users and browser sessions
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import uuid
from contextlib import contextmanager
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

from src.platform.db import INTEGRITY_ERRORS, Database, database_url_from_env
from src.platform.tenancy import DEFAULT_ORG, multi_tenant_enabled, sanitize_org_settings, slugify
from src.platform.vendors import SEED_VENDORS, match_vendor_for_host
from src.runtime.keyring_vault import inspect_keyring_blob, open_keyring, seal_keyring


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def default_db_path() -> Path:
    raw = os.environ.get("PQC_DB_PATH", "").strip()
    if raw:
        return Path(raw)
    return Path("/tmp/pqc-platform.db")


def _sha256(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL DEFAULT 'default',
    created_at TEXT NOT NULL,
    repo_name TEXT NOT NULL,
    files_scanned INTEGER NOT NULL DEFAULT 0,
    files_seen INTEGER NOT NULL DEFAULT 0,
    total_assets INTEGER NOT NULL DEFAULT 0,
    vulnerable INTEGER NOT NULL DEFAULT 0,
    safe INTEGER NOT NULL DEFAULT 0,
    suppressed INTEGER NOT NULL DEFAULT 0,
    mosca_at_risk_now INTEGER NOT NULL DEFAULT 0,
    compliant_pct REAL NOT NULL DEFAULT 100.0,
    hndl_weight INTEGER NOT NULL DEFAULT 0,
    schema_valid INTEGER NOT NULL DEFAULT 1,
    cbom_json TEXT NOT NULL,
    ledger_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS endpoints (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL DEFAULT 'default',
    target TEXT NOT NULL,
    origin TEXT NOT NULL DEFAULT '',
    protocol TEXT NOT NULL DEFAULT 'tls',
    owner TEXT NOT NULL DEFAULT '',
    environment TEXT NOT NULL DEFAULT 'production',
    last_probed_at TEXT,
    last_verdict TEXT,
    last_grade TEXT,
    key_exchange TEXT,
    cipher TEXT,
    symmetric_cnsa2 INTEGER,
    pq_cert INTEGER,
    last_probe_json TEXT,
    UNIQUE (org_id, target)
);

CREATE TABLE IF NOT EXISTS probe_history (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL DEFAULT 'default',
    probed_at TEXT NOT NULL,
    target TEXT NOT NULL,
    protocol TEXT NOT NULL,
    verdict TEXT NOT NULL,
    grade TEXT NOT NULL,
    key_exchange TEXT NOT NULL,
    cipher TEXT NOT NULL,
    symmetric_cnsa2 INTEGER NOT NULL DEFAULT 0,
    probe_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS waivers (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL DEFAULT 'default',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    algorithm TEXT NOT NULL DEFAULT '',
    location TEXT NOT NULL DEFAULT '',
    reason TEXT NOT NULL,
    compensating_control TEXT NOT NULL DEFAULT '',
    owner TEXT NOT NULL DEFAULT '',
    reviewer TEXT NOT NULL DEFAULT '',
    expires_at TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'pending'
);

CREATE TABLE IF NOT EXISTS vendors (
    org_id TEXT NOT NULL DEFAULT 'default',
    vendor_id TEXT NOT NULL,
    name TEXT NOT NULL,
    category TEXT NOT NULL DEFAULT 'saas',
    primary_host TEXT NOT NULL,
    oidc_host TEXT NOT NULL DEFAULT '',
    roadmap_note TEXT NOT NULL DEFAULT '',
    discovered_in_repos TEXT NOT NULL DEFAULT '[]',
    referenced_hosts TEXT NOT NULL DEFAULT '[]',
    last_probed_at TEXT,
    last_verdict TEXT,
    last_grade TEXT,
    key_exchange TEXT,
    cipher TEXT,
    symmetric_cnsa2 INTEGER,
    last_probe_json TEXT,
    PRIMARY KEY (org_id, vendor_id)
);

CREATE TABLE IF NOT EXISTS attestations (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL DEFAULT 'default',
    created_at TEXT NOT NULL,
    org_name TEXT NOT NULL,
    period TEXT NOT NULL,
    overall_score REAL NOT NULL,
    signature_alg TEXT NOT NULL,
    public_key_sha256 TEXT NOT NULL,
    public_key_hex TEXT NOT NULL,
    signature_hex TEXT NOT NULL,
    payload_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS agility_policies (
    org_id TEXT NOT NULL DEFAULT 'default',
    name TEXT NOT NULL,
    kem_alg TEXT NOT NULL,
    hybrid_mode INTEGER NOT NULL DEFAULT 1,
    sig_alg TEXT NOT NULL DEFAULT 'ML-DSA-65',
    active_key_id TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    rotation_days INTEGER NOT NULL DEFAULT 90,
    description TEXT NOT NULL DEFAULT '',
    keyring_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (org_id, name)
);

CREATE TABLE IF NOT EXISTS reencrypt_jobs (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL DEFAULT 'default',
    created_at TEXT NOT NULL,
    policy_name TEXT NOT NULL,
    target_key_id TEXT NOT NULL,
    target_alg TEXT NOT NULL,
    total INTEGER NOT NULL DEFAULT 0,
    upgraded INTEGER NOT NULL DEFAULT 0,
    already_current INTEGER NOT NULL DEFAULT 0,
    failed INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS runtime_flows (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL DEFAULT 'default',
    observed_at TEXT NOT NULL,
    src_workload TEXT NOT NULL DEFAULT '',
    dst_host TEXT NOT NULL,
    dst_port INTEGER NOT NULL DEFAULT 443,
    protocol TEXT NOT NULL DEFAULT 'tls',
    tls_version TEXT NOT NULL DEFAULT '',
    negotiated_group TEXT NOT NULL DEFAULT '',
    cipher TEXT NOT NULL DEFAULT '',
    sni TEXT NOT NULL DEFAULT '',
    pqc_status TEXT NOT NULL DEFAULT 'CLASSICAL_HNDL',
    symmetric_cnsa2 INTEGER NOT NULL DEFAULT 0,
    shadow INTEGER NOT NULL DEFAULT 0,
    record_bytes INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS canary_runs (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL DEFAULT 'default',
    ran_at TEXT NOT NULL,
    target TEXT NOT NULL,
    verdict TEXT NOT NULL,
    hybrid_ms REAL,
    classical_ms REAL,
    overhead_ms REAL,
    chain_bytes INTEGER NOT NULL DEFAULT 0,
    projected_mldsa_bytes INTEGER NOT NULL DEFAULT 0,
    result_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS agent_events (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL DEFAULT 'default',
    created_at TEXT NOT NULL,
    actor_type TEXT NOT NULL DEFAULT 'human',
    actor_name TEXT NOT NULL DEFAULT 'user',
    channel TEXT NOT NULL DEFAULT 'ui',
    action TEXT NOT NULL,
    target TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'ok',
    summary TEXT NOT NULL DEFAULT '',
    details_json TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS alert_webhooks (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL DEFAULT 'default',
    created_at TEXT NOT NULL,
    name TEXT NOT NULL,
    url TEXT NOT NULL,
    format TEXT NOT NULL DEFAULT 'generic',
    secret TEXT NOT NULL DEFAULT '',
    events_json TEXT NOT NULL DEFAULT '["*"]',
    enabled INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS alerts (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL DEFAULT 'default',
    created_at TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'high',
    category TEXT NOT NULL,
    title TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '',
    target TEXT NOT NULL DEFAULT '',
    acknowledged INTEGER NOT NULL DEFAULT 0,
    delivered_count INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'operator',
    password_hash TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    org_id TEXT NOT NULL DEFAULT 'default',
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS organizations (
    id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    name TEXT NOT NULL,
    slug TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL DEFAULT 'active',
    plan TEXT NOT NULL DEFAULT 'standard',
    settings_json TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS memberships (
    org_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'viewer',
    active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    PRIMARY KEY (org_id, user_id)
);

CREATE TABLE IF NOT EXISTS api_keys (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    name TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'operator',
    prefix TEXT NOT NULL,
    key_hash TEXT NOT NULL UNIQUE,
    created_by TEXT NOT NULL DEFAULT '',
    last_used_at TEXT,
    revoked INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS invitations (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    email TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'operator',
    token_hash TEXT NOT NULL UNIQUE,
    invited_by TEXT NOT NULL DEFAULT '',
    expires_at TEXT NOT NULL,
    accepted_at TEXT
);
"""

TENANT_TABLES = (
    "scans", "endpoints", "probe_history", "waivers", "vendors", "attestations", "agility_policies",
    "reencrypt_jobs", "runtime_flows", "canary_runs", "agent_events", "alert_webhooks", "alerts",
)

INDEXES = [f"CREATE INDEX IF NOT EXISTS idx_{t}_org ON {t} (org_id)" for t in TENANT_TABLES] + [
    "CREATE INDEX IF NOT EXISTS idx_memberships_user ON memberships (user_id)",
    "CREATE INDEX IF NOT EXISTS idx_api_keys_org ON api_keys (org_id)",
    "CREATE INDEX IF NOT EXISTS idx_invitations_org ON invitations (org_id)",
    "CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions (user_id)",
]

ROLES = ("viewer", "operator", "approver", "admin")
API_KEY_PREFIX = "pqc_"


class TenantScopeError(RuntimeError):
    """Raised when tenant data is accessed through a store that is not bound to an organization."""


def _table_ddl(table: str) -> str:
    m = re.search(rf"CREATE TABLE IF NOT EXISTS {table} \((.*?)\n\);", SCHEMA, re.S)
    if not m:
        raise KeyError(table)
    return f"CREATE TABLE IF NOT EXISTS {table} ({m.group(1)}\n)"


class PlatformStore:
    """Tenant-scoped store.

    `PlatformStore(path)` is bound to the `default` organization (single-tenant deployments and
    existing callers). `store.for_org(org_id)` returns a view bound to another organization that
    shares the same database; `store.unscoped()` can manage identities but not tenant data.
    """

    def __init__(self, db_path: str | Path | None = None, *, database_url: str | None = None,
                 org_id: str | None = DEFAULT_ORG, multi_tenant: bool | None = None,
                 _db: Database | None = None):
        self.multi_tenant = multi_tenant_enabled() if multi_tenant is None else bool(multi_tenant)
        if _db is not None:
            self.db = _db
        else:
            # An explicit path always means SQLite (tests, air-gapped); otherwise honour DATABASE_URL.
            url = database_url if database_url is not None else ("" if db_path is not None else database_url_from_env())
            path = None if url else (Path(db_path) if db_path is not None else default_db_path())
            self.db = Database(path=path, url=url)
            self._init()
        self.path = self.db.path
        self.org_id = org_id

    # ------------------------------------------------------------------ tenancy plumbing
    def for_org(self, org_id: str) -> "PlatformStore":
        if not org_id:
            raise TenantScopeError("An organization id is required.")
        return PlatformStore(org_id=org_id, multi_tenant=self.multi_tenant, _db=self.db)

    def unscoped(self) -> "PlatformStore":
        return PlatformStore(org_id=None, multi_tenant=self.multi_tenant, _db=self.db)

    def _org(self) -> str:
        if not self.org_id:
            raise TenantScopeError("Tenant data access requires a store bound to an organization (store.for_org).")
        return self.org_id

    @contextmanager
    def _conn(self):
        with self.db.connect() as conn:
            yield conn

    def _init(self) -> None:
        with self._conn() as conn:
            if self.db.is_postgres:
                # Serialize schema setup across replicas booting at the same time.
                conn.execute("SELECT pg_advisory_xact_lock(724391157)")
            legacy_rows = self._migrate_legacy(conn)
            self.db.executescript(conn, SCHEMA)
            for stmt in INDEXES:
                conn.execute(stmt)
            if not self.multi_tenant or legacy_rows:
                self._ensure_org(conn, DEFAULT_ORG, "Default workspace", DEFAULT_ORG)
                # Users from a pre-tenancy database become members of the default workspace.
                conn.execute(
                    """INSERT INTO memberships (org_id, user_id, role, active, created_at)
                       SELECT ?, id, role, active, created_at FROM users WHERE 1 = 1
                       ON CONFLICT (org_id, user_id) DO NOTHING""",
                    (DEFAULT_ORG,),
                )

    def _migrate_legacy(self, conn) -> int:
        """Rebuild pre-tenancy SQLite tables with an org_id column (existing rows -> `default`)."""
        if self.db.is_postgres:
            return 0
        moved = 0
        for table in TENANT_TABLES:
            if not self.db.table_exists(conn, table):
                continue
            cols = self.db.columns(conn, table)
            if "org_id" in cols:
                continue
            moved += int(conn.execute(f"SELECT COUNT(*) AS cnt FROM {table}").fetchone()["cnt"])
            conn.execute(f"ALTER TABLE {table} RENAME TO {table}__legacy")
            conn.execute(_table_ddl(table))
            col_list = ", ".join(cols)
            conn.execute(f"INSERT INTO {table} (org_id, {col_list}) SELECT 'default', {col_list} FROM {table}__legacy")
            conn.execute(f"DROP TABLE {table}__legacy")
        if self.db.table_exists(conn, "sessions") and "org_id" not in self.db.columns(conn, "sessions"):
            conn.execute("ALTER TABLE sessions ADD COLUMN org_id TEXT NOT NULL DEFAULT 'default'")
        if self.db.table_exists(conn, "users") and not self.db.table_exists(conn, "memberships"):
            moved += int(conn.execute("SELECT COUNT(*) AS cnt FROM users").fetchone()["cnt"])
        return moved

    @staticmethod
    def _seed_vendors(conn, org_id: str) -> None:
        for v in SEED_VENDORS:
            conn.execute(
                """INSERT INTO vendors (org_id, vendor_id, name, category, primary_host, oidc_host, roadmap_note)
                   VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT (org_id, vendor_id) DO NOTHING""",
                (org_id, v.vendor_id, v.name, v.category, v.primary_host, v.oidc_host, v.roadmap_note),
            )

    def _ensure_org(self, conn, org_id: str, name: str, slug: str) -> None:
        conn.execute(
            """INSERT INTO organizations (id, created_at, name, slug, status, plan, settings_json)
               VALUES (?, ?, ?, ?, 'active', 'standard', '{}') ON CONFLICT (id) DO NOTHING""",
            (org_id, _now(), name, slug),
        )
        self._seed_vendors(conn, org_id)

    # ------------------------------------------------------------------ organizations
    @staticmethod
    def _decode_org(row) -> dict:
        d = dict(row)
        d["settings"] = json.loads(d.pop("settings_json") or "{}")
        return d

    def create_organization(self, name: str, slug: str | None = None, settings: dict | None = None) -> dict:
        clean = (name or "").strip()[:120]
        if len(clean) < 2:
            raise ValueError("Organization name must be at least 2 characters.")
        base = slugify(slug or clean)
        if base == DEFAULT_ORG:
            base = "org-default"
        oid = f"org-{uuid.uuid4().hex[:12]}"
        cfg = sanitize_org_settings(settings or {})
        with self._conn() as conn:
            cand = base
            for _ in range(20):
                if conn.execute("SELECT 1 FROM organizations WHERE slug = ?", (cand,)).fetchone() is None:
                    break
                cand = f"{base}-{secrets.token_hex(2)}"
            conn.execute(
                """INSERT INTO organizations (id, created_at, name, slug, status, plan, settings_json)
                   VALUES (?, ?, ?, ?, 'active', 'standard', ?)""",
                (oid, _now(), clean, cand, json.dumps(cfg)),
            )
            self._seed_vendors(conn, oid)
        return self.get_organization(oid)

    def get_organization(self, org_id: str) -> dict | None:
        if not org_id:
            return None
        with self._conn() as conn:
            row = conn.execute("SELECT * FROM organizations WHERE id = ?", (org_id,)).fetchone()
        return self._decode_org(row) if row else None

    def get_organization_by_slug(self, slug: str) -> dict | None:
        with self._conn() as conn:
            row = conn.execute("SELECT * FROM organizations WHERE slug = ?", ((slug or "").strip().lower(),)).fetchone()
        return self._decode_org(row) if row else None

    def list_organizations(self) -> list[dict]:
        with self._conn() as conn:
            rows = conn.execute(
                """SELECT o.*, (SELECT COUNT(*) FROM memberships m WHERE m.org_id = o.id AND m.active = 1) AS member_count
                   FROM organizations o ORDER BY o.created_at ASC"""
            ).fetchall()
        return [self._decode_org(r) for r in rows]

    def list_active_org_ids(self) -> list[str]:
        with self._conn() as conn:
            rows = conn.execute("SELECT id FROM organizations WHERE status = 'active' ORDER BY created_at").fetchall()
        return [r["id"] for r in rows]

    def update_organization(self, org_id: str, *, name: str | None = None, status: str | None = None,
                            settings: dict | None = None) -> dict | None:
        org = self.get_organization(org_id)
        if org is None:
            return None
        new_name = (name.strip()[:120] if name is not None else org["name"]) or org["name"]
        new_status = status if status is not None else org["status"]
        if new_status not in ("active", "suspended"):
            raise ValueError(f"Invalid organization status: {new_status!r}")
        new_settings = (
            sanitize_org_settings(settings, current=org["settings"]) if settings is not None else org["settings"]
        )
        with self._conn() as conn:
            conn.execute(
                "UPDATE organizations SET name = ?, status = ?, settings_json = ? WHERE id = ?",
                (new_name, new_status, json.dumps(new_settings), org_id),
            )
        return self.get_organization(org_id)

    def org_settings(self) -> dict:
        org = self.get_organization(self._org())
        return (org or {}).get("settings") or {}

    def delete_organization_data(self, org_id: str) -> dict:
        """Tenant offboarding: permanently remove every row owned by an organization."""
        if not org_id:
            raise TenantScopeError("An organization id is required.")
        counts: dict[str, int] = {}
        with self._conn() as conn:
            for table in TENANT_TABLES + ("memberships", "api_keys", "invitations", "sessions"):
                counts[table] = conn.execute(f"DELETE FROM {table} WHERE org_id = ?", (org_id,)).rowcount
            counts["organizations"] = conn.execute("DELETE FROM organizations WHERE id = ?", (org_id,)).rowcount
        return counts

    # ------------------------------------------------------------------ scans
    def record_scan(self, repo_name: str, cbom: dict, ledger: dict | None, summary: dict, schema_valid: bool) -> dict:
        org = self._org()
        sid = f"scan-{uuid.uuid4().hex[:10]}"
        now = _now()
        comps = cbom.get("components") or []
        hndl_weight = sum(
            int(next((p["value"] for p in c.get("properties") or [] if p["name"] == "pqc:hndl-score"), 0))
            for c in comps
            if ((c.get("cryptoProperties") or {}).get("algorithmProperties") or {}).get("nistQuantumSecurityLevel", 0) == 0
        )
        with self._conn() as conn:
            conn.execute(
                """INSERT INTO scans (id, org_id, created_at, repo_name, files_scanned, files_seen, total_assets,
                   vulnerable, safe, suppressed, mosca_at_risk_now, compliant_pct, hndl_weight, schema_valid,
                   cbom_json, ledger_json)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    sid, org, now, repo_name,
                    int((ledger or {}).get("files_scanned", 0)),
                    int((ledger or {}).get("files_seen", 0)),
                    int(summary.get("total_assets", 0)),
                    int(summary.get("vulnerable", 0)),
                    int(summary.get("safe", 0)),
                    int(summary.get("suppressed", 0)),
                    int(summary.get("mosca_at_risk_now", 0)),
                    float(summary.get("compliant_pct", 100.0)),
                    hndl_weight,
                    1 if schema_valid else 0,
                    json.dumps(cbom),
                    json.dumps(ledger or {}),
                ),
            )
        # Auto-link discovered outbound hosts into the Vendor PQC Intelligence Graph
        outbound = (ledger or {}).get("outbound_endpoints") or {}
        if outbound:
            self.link_outbound_vendors(repo_name, list(outbound.keys()))
        return {"id": sid, "created_at": now, "repo_name": repo_name, **summary, "hndl_weight": hndl_weight}

    def list_scans(self, limit: int = 30) -> list[dict]:
        with self._conn() as conn:
            rows = conn.execute(
                """SELECT id, created_at, repo_name, files_scanned, files_seen, total_assets,
                          vulnerable, safe, suppressed, mosca_at_risk_now, compliant_pct, hndl_weight, schema_valid
                   FROM scans WHERE org_id = ? ORDER BY created_at DESC LIMIT ?""",
                (self._org(), limit),
            ).fetchall()
        return [dict(r) | {"schema_valid": bool(r["schema_valid"])} for r in rows]

    def latest_scans_by_repo(self) -> list[dict]:
        org = self._org()
        with self._conn() as conn:
            rows = conn.execute(
                """SELECT s.* FROM scans s
                   INNER JOIN (SELECT repo_name, MAX(created_at) AS mx FROM scans WHERE org_id = ? GROUP BY repo_name) g
                   ON s.repo_name = g.repo_name AND s.created_at = g.mx
                   WHERE s.org_id = ?
                   ORDER BY s.created_at DESC""",
                (org, org),
            ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d.pop("org_id", None)
            d["cbom"] = json.loads(d.pop("cbom_json"))
            d["ledger"] = json.loads(d.pop("ledger_json"))
            d["schema_valid"] = bool(d["schema_valid"])
            out.append(d)
        return out

    # ------------------------------------------------------------------ endpoints & probes
    def record_probe(self, target: str, probe: dict, grade: dict, origin: str = "", save_monitored: bool = False,
                     owner: str = "", environment: str = "production") -> dict:
        org = self._org()
        pid = f"prb-{uuid.uuid4().hex[:10]}"
        now = _now()
        proto = probe.get("protocol", "tls")
        verdict = probe.get("verdict", "UNKNOWN")
        letter = grade.get("letter", "F")
        kex = probe.get("key_exchange", "NONE")
        cipher = probe.get("cipher", "NONE")
        cnsa_sym = 1 if probe.get("symmetric_cnsa2_compliant") else 0
        pq_cert = 1 if (probe.get("certificate") or {}).get("pq_certificate") else 0
        with self._conn() as conn:
            conn.execute(
                """INSERT INTO probe_history (id, org_id, probed_at, target, protocol, verdict, grade, key_exchange,
                   cipher, symmetric_cnsa2, probe_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (pid, org, now, target, proto, verdict, letter, kex, cipher, cnsa_sym, json.dumps(probe)),
            )
            existing = conn.execute(
                "SELECT id FROM endpoints WHERE org_id = ? AND target = ?", (org, target)
            ).fetchone()
            if save_monitored or existing:
                eid = existing["id"] if existing else f"ep-{uuid.uuid4().hex[:8]}"
                conn.execute(
                    """INSERT INTO endpoints (id, org_id, target, origin, protocol, owner, environment, last_probed_at,
                       last_verdict, last_grade, key_exchange, cipher, symmetric_cnsa2, pq_cert, last_probe_json)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                       ON CONFLICT (org_id, target) DO UPDATE SET
                         origin=CASE WHEN excluded.origin != '' THEN excluded.origin ELSE endpoints.origin END,
                         protocol=excluded.protocol,
                         owner=CASE WHEN excluded.owner != '' THEN excluded.owner ELSE endpoints.owner END,
                         environment=CASE WHEN excluded.environment != '' THEN excluded.environment ELSE endpoints.environment END,
                         last_probed_at=excluded.last_probed_at,
                         last_verdict=excluded.last_verdict,
                         last_grade=excluded.last_grade,
                         key_exchange=excluded.key_exchange,
                         cipher=excluded.cipher,
                         symmetric_cnsa2=excluded.symmetric_cnsa2,
                         pq_cert=excluded.pq_cert,
                         last_probe_json=excluded.last_probe_json""",
                    (eid, org, target, origin, proto, owner, environment, now, verdict, letter, kex, cipher,
                     cnsa_sym, pq_cert, json.dumps(probe)),
                )
        # Also update matching vendor if this host belongs to a vendor in the graph
        host_only = target.split("://")[-1].split("/")[0].split(":")[0].lower()
        self.update_vendor_probe_by_host(host_only, probe, grade)
        return {"id": pid, "probed_at": now, "target": target, "verdict": verdict, "grade": letter}

    def list_endpoints(self) -> list[dict]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT * FROM endpoints WHERE org_id = ? ORDER BY last_probed_at DESC", (self._org(),)
            ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d.pop("org_id", None)
            d["symmetric_cnsa2"] = bool(d["symmetric_cnsa2"]) if d["symmetric_cnsa2"] is not None else None
            d["pq_cert"] = bool(d["pq_cert"]) if d["pq_cert"] is not None else None
            d.pop("last_probe_json", None)
            out.append(d)
        return out

    def delete_endpoint(self, endpoint_id: str) -> bool:
        with self._conn() as conn:
            cur = conn.execute("DELETE FROM endpoints WHERE id = ? AND org_id = ?", (endpoint_id, self._org()))
            return cur.rowcount > 0

    def list_probe_history(self, limit: int = 30) -> list[dict]:
        with self._conn() as conn:
            rows = conn.execute(
                """SELECT id, probed_at, target, protocol, verdict, grade, key_exchange, cipher, symmetric_cnsa2
                   FROM probe_history WHERE org_id = ? ORDER BY probed_at DESC LIMIT ?""",
                (self._org(), limit),
            ).fetchall()
        return [dict(r) | {"symmetric_cnsa2": bool(r["symmetric_cnsa2"])} for r in rows]

    # ------------------------------------------------------------------ waivers (GRC governance)
    @staticmethod
    def _effective_status(row: dict, today: date | None = None) -> str:
        st = row["status"]
        exp = (row.get("expires_at") or "").strip()
        if st == "approved" and exp:
            try:
                if date.fromisoformat(exp[:10]) < (today or datetime.now(timezone.utc).date()):
                    return "expired"
            except ValueError:
                pass
        return st

    def create_waiver(self, *, fingerprint: str, reason: str, algorithm: str = "", location: str = "",
                      compensating_control: str = "", owner: str = "", reviewer: str = "",
                      expires_at: str = "", status: str = "pending") -> dict:
        org = self._org()
        if not fingerprint.strip() or not reason.strip():
            raise ValueError("Both 'fingerprint' and 'reason' are required to create a waiver.")
        if status not in ("pending", "approved", "rejected", "revoked"):
            raise ValueError(f"Invalid waiver status: {status!r}")
        wid = f"wvr-{uuid.uuid4().hex[:8]}"
        now = _now()
        with self._conn() as conn:
            conn.execute(
                """INSERT INTO waivers (id, org_id, created_at, updated_at, fingerprint, algorithm, location,
                   reason, compensating_control, owner, reviewer, expires_at, status)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (wid, org, now, now, fingerprint.strip(), algorithm.strip(), location.strip(),
                 reason.strip()[:500], compensating_control.strip()[:500], owner.strip()[:120],
                 reviewer.strip()[:120], expires_at.strip()[:32], status),
            )
        return self.get_waiver(wid)

    def _waiver_dict(self, row) -> dict:
        d = dict(row)
        d.pop("org_id", None)
        d["effective_status"] = self._effective_status(d)
        return d

    def get_waiver(self, waiver_id: str) -> dict | None:
        with self._conn() as conn:
            row = conn.execute("SELECT * FROM waivers WHERE id = ? AND org_id = ?", (waiver_id, self._org())).fetchone()
        return self._waiver_dict(row) if row else None

    def update_waiver_status(self, waiver_id: str, status: str, reviewer: str = "") -> dict | None:
        if status not in ("pending", "approved", "rejected", "revoked"):
            raise ValueError(f"Invalid waiver status: {status!r}")
        now = _now()
        with self._conn() as conn:
            cur = conn.execute(
                """UPDATE waivers SET status = ?, reviewer = CASE WHEN ? != '' THEN ? ELSE reviewer END,
                   updated_at = ? WHERE id = ? AND org_id = ?""",
                (status, reviewer, reviewer, now, waiver_id, self._org()),
            )
            if cur.rowcount == 0:
                return None
        return self.get_waiver(waiver_id)

    def list_waivers(self) -> list[dict]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT * FROM waivers WHERE org_id = ? ORDER BY updated_at DESC", (self._org(),)
            ).fetchall()
        return [self._waiver_dict(r) for r in rows]

    def active_waiver_fingerprints(self) -> set[str]:
        return {w["fingerprint"] for w in self.list_waivers() if w["effective_status"] == "approved"}

    # ------------------------------------------------------------------ third-party vendor PQC graph
    def upsert_vendor(self, *, vendor_id: str, name: str, primary_host: str, category: str = "saas",
                      oidc_host: str = "", roadmap_note: str = "") -> dict:
        org = self._org()
        vid = vendor_id.strip().lower().replace(" ", "-")
        with self._conn() as conn:
            conn.execute(
                """INSERT INTO vendors (org_id, vendor_id, name, category, primary_host, oidc_host, roadmap_note)
                   VALUES (?, ?, ?, ?, ?, ?, ?)
                   ON CONFLICT (org_id, vendor_id) DO UPDATE SET
                     name=excluded.name, category=excluded.category, primary_host=excluded.primary_host,
                     oidc_host=excluded.oidc_host, roadmap_note=excluded.roadmap_note""",
                (org, vid, name.strip(), category.strip(), primary_host.strip().lower(), oidc_host.strip().lower(),
                 roadmap_note.strip()),
            )
        return self.get_vendor(vid)

    def get_vendor(self, vendor_id: str) -> dict | None:
        with self._conn() as conn:
            row = conn.execute(
                "SELECT * FROM vendors WHERE org_id = ? AND vendor_id = ?", (self._org(), vendor_id)
            ).fetchone()
        return self._decode_vendor(row) if row else None

    @staticmethod
    def _decode_vendor(row) -> dict:
        d = dict(row)
        d.pop("org_id", None)
        d["discovered_in_repos"] = json.loads(d["discovered_in_repos"] or "[]")
        d["referenced_hosts"] = json.loads(d["referenced_hosts"] or "[]")
        d["symmetric_cnsa2"] = bool(d["symmetric_cnsa2"]) if d["symmetric_cnsa2"] is not None else None
        d.pop("last_probe_json", None)
        return d

    def link_outbound_vendors(self, repo_name: str, hosts: list[str]) -> int:
        org = self._org()
        linked = 0
        with self._conn() as conn:
            for host in hosts:
                h = host.lower().strip().rstrip(".")
                seed = match_vendor_for_host(h)
                vid = seed.vendor_id if seed else "host-" + h.replace(".", "-")[:48]
                row = conn.execute(
                    "SELECT discovered_in_repos, referenced_hosts FROM vendors WHERE org_id = ? AND vendor_id = ?",
                    (org, vid),
                ).fetchone()
                if row:
                    repos = sorted(set(json.loads(row["discovered_in_repos"] or "[]")) | {repo_name})
                    rhosts = sorted(set(json.loads(row["referenced_hosts"] or "[]")) | {h})
                    conn.execute(
                        "UPDATE vendors SET discovered_in_repos = ?, referenced_hosts = ? WHERE org_id = ? AND vendor_id = ?",
                        (json.dumps(repos), json.dumps(rhosts), org, vid),
                    )
                    linked += 1
                elif seed is None:
                    # Auto-register unknown external host as a discovered third-party vendor
                    conn.execute(
                        """INSERT INTO vendors (org_id, vendor_id, name, category, primary_host, roadmap_note,
                           discovered_in_repos, referenced_hosts) VALUES (?, ?, ?, 'discovered', ?, ?, ?, ?)""",
                        (org, vid, h, h, "Discovered via outbound repository dependency scan.",
                         json.dumps([repo_name]), json.dumps([h])),
                    )
                    linked += 1
        return linked

    def update_vendor_probe(self, vendor_id: str, probe: dict, grade: dict) -> dict | None:
        now = _now()
        with self._conn() as conn:
            cur = conn.execute(
                """UPDATE vendors SET last_probed_at=?, last_verdict=?, last_grade=?, key_exchange=?,
                   cipher=?, symmetric_cnsa2=?, last_probe_json=? WHERE org_id=? AND vendor_id=?""",
                (now, probe.get("verdict"), grade.get("letter"), probe.get("key_exchange"),
                 probe.get("cipher"), 1 if probe.get("symmetric_cnsa2_compliant") else 0,
                 json.dumps(probe), self._org(), vendor_id),
            )
            if cur.rowcount == 0:
                return None
        return self.get_vendor(vendor_id)

    def update_vendor_probe_by_host(self, host: str, probe: dict, grade: dict) -> None:
        seed = match_vendor_for_host(host)
        if seed:
            self.update_vendor_probe(seed.vendor_id, probe, grade)
            return
        with self._conn() as conn:
            row = conn.execute(
                "SELECT vendor_id FROM vendors WHERE org_id = ? AND primary_host = ?", (self._org(), host)
            ).fetchone()
        if row:
            self.update_vendor_probe(row["vendor_id"], probe, grade)

    def list_vendors(self, only_referenced: bool = False) -> list[dict]:
        with self._conn() as conn:
            rows = conn.execute(
                """SELECT * FROM vendors WHERE org_id = ? ORDER BY
                   CASE WHEN discovered_in_repos != '[]' THEN 0 ELSE 1 END,
                   CASE WHEN last_probed_at IS NOT NULL THEN 0 ELSE 1 END,
                   name ASC""",
                (self._org(),),
            ).fetchall()
        out = [self._decode_vendor(r) for r in rows]
        if only_referenced:
            out = [v for v in out if v["discovered_in_repos"]]
        return out

    # ------------------------------------------------------------------ signed quarterly attestations
    def record_attestation(self, *, org_name: str, period: str, overall_score: float, signature_alg: str,
                           public_key_sha256: str, public_key_hex: str, signature_hex: str, payload: dict) -> dict:
        org = self._org()
        aid = f"att-{datetime.now(timezone.utc):%Y%m%d}-{uuid.uuid4().hex[:8]}"
        now = _now()
        with self._conn() as conn:
            conn.execute(
                """INSERT INTO attestations (id, org_id, created_at, org_name, period, overall_score, signature_alg,
                   public_key_sha256, public_key_hex, signature_hex, payload_json)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (aid, org, now, org_name, period, float(overall_score), signature_alg,
                 public_key_sha256, public_key_hex, signature_hex, json.dumps(payload, sort_keys=True, indent=2)),
            )
        return self.get_attestation(aid)

    def get_attestation(self, att_id: str) -> dict | None:
        with self._conn() as conn:
            row = conn.execute(
                "SELECT * FROM attestations WHERE id = ? AND org_id = ?", (att_id, self._org())
            ).fetchone()
        if not row:
            return None
        d = dict(row)
        d.pop("org_id", None)
        d["payload"] = json.loads(d.pop("payload_json"))
        return d

    def list_attestations(self, limit: int = 25) -> list[dict]:
        with self._conn() as conn:
            rows = conn.execute(
                """SELECT id, created_at, org_name, period, overall_score, signature_alg, public_key_sha256
                   FROM attestations WHERE org_id = ? ORDER BY created_at DESC LIMIT ?""",
                (self._org(), limit),
            ).fetchall()
        return [dict(r) for r in rows]

    # ------------------------------------------------------------------ Stage 3: managed crypto-agility policies
    def _keyring_aad_name(self, name: str) -> str:
        # Bind sealed keyrings to their tenant so a blob copied into another org's row will not open.
        # The default org keeps the bare name, so keyrings sealed before multi-tenancy still open.
        org = self._org()
        return name if org == DEFAULT_ORG else f"{org}/{name}"

    def _decode_policy(self, row, include_keyring: bool = False) -> dict:
        d = dict(row)
        d.pop("org_id", None)
        raw_blob = d.pop("keyring_json") or "{}"
        encrypted, key_ids, backend = inspect_keyring_blob(raw_blob)
        d["hybrid_mode"] = bool(d["hybrid_mode"])
        d["key_count"] = len(key_ids)
        d["key_ids"] = key_ids
        d["keyring_encrypted"] = encrypted
        d["keyring_backend"] = backend
        if include_keyring:
            d["keyring"] = open_keyring(self._keyring_aad_name(d["name"]), raw_blob)
            d["key_count"] = len(d["keyring"])
            d["key_ids"] = list(d["keyring"].keys())
        return d

    def save_agility_policy(
        self,
        *,
        name: str,
        kem_alg: str,
        hybrid_mode: bool,
        sig_alg: str,
        active_key_id: str,
        rotation_days: int,
        description: str,
        keyring: dict,
        version: int,
    ) -> dict:
        org = self._org()
        now = _now()
        sealed = seal_keyring(self._keyring_aad_name(name), keyring)
        with self._conn() as conn:
            conn.execute(
                """INSERT INTO agility_policies (org_id, name, kem_alg, hybrid_mode, sig_alg, active_key_id,
                   version, rotation_days, description, keyring_json, created_at, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                   ON CONFLICT (org_id, name) DO UPDATE SET
                     kem_alg=excluded.kem_alg,
                     hybrid_mode=excluded.hybrid_mode,
                     sig_alg=excluded.sig_alg,
                     active_key_id=excluded.active_key_id,
                     version=excluded.version,
                     rotation_days=excluded.rotation_days,
                     description=excluded.description,
                     keyring_json=excluded.keyring_json,
                     updated_at=excluded.updated_at""",
                (
                    org, name, kem_alg, 1 if hybrid_mode else 0, sig_alg, active_key_id,
                    int(version), int(rotation_days), description, sealed, now, now,
                ),
            )
        return self.get_agility_policy(name, include_keyring=False)

    def get_agility_policy(self, name: str, include_keyring: bool = False) -> dict | None:
        with self._conn() as conn:
            row = conn.execute(
                "SELECT * FROM agility_policies WHERE org_id = ? AND name = ?", (self._org(), name)
            ).fetchone()
        return self._decode_policy(row, include_keyring=include_keyring) if row else None

    def list_agility_policies(self) -> list[dict]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT * FROM agility_policies WHERE org_id = ? ORDER BY name ASC", (self._org(),)
            ).fetchall()
        return [self._decode_policy(r, include_keyring=False) for r in rows]

    def record_reencrypt_job(
        self,
        *,
        policy_name: str,
        target_key_id: str,
        target_alg: str,
        total: int,
        upgraded: int,
        already_current: int,
        failed: int,
    ) -> dict:
        org = self._org()
        jid = f"reenc-{uuid.uuid4().hex[:8]}"
        now = _now()
        with self._conn() as conn:
            conn.execute(
                """INSERT INTO reencrypt_jobs (id, org_id, created_at, policy_name, target_key_id, target_alg,
                   total, upgraded, already_current, failed) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (jid, org, now, policy_name, target_key_id, target_alg,
                 int(total), int(upgraded), int(already_current), int(failed)),
            )
        return {
            "id": jid, "created_at": now, "policy_name": policy_name,
            "target_key_id": target_key_id, "target_alg": target_alg,
            "total": int(total), "upgraded": int(upgraded),
            "already_current": int(already_current), "failed": int(failed),
        }

    def list_reencrypt_jobs(self, limit: int = 25) -> list[dict]:
        with self._conn() as conn:
            rows = conn.execute(
                """SELECT id, created_at, policy_name, target_key_id, target_alg, total, upgraded,
                          already_current, failed
                   FROM reencrypt_jobs WHERE org_id = ? ORDER BY created_at DESC LIMIT ?""",
                (self._org(), limit),
            ).fetchall()
        return [dict(r) for r in rows]

    # ------------------------------------------------------------------ Stage 3: passive runtime shadow-crypto flows
    def known_inventory_hosts(self) -> set[str]:
        """Hostnames known via scanned repository outbound deps or continuously monitored endpoints."""
        hosts: set[str] = set()
        for ep in self.list_endpoints():
            h = ep["target"].split("://")[-1].split("/")[0].split(":")[0].lower().strip("[]").rstrip(".")
            if h:
                hosts.add(h)
        for s in self.latest_scans_by_repo():
            for h in (s.get("ledger") or {}).get("outbound_endpoints") or {}:
                clean = str(h).lower().split(":")[0].strip("[]").rstrip(".")
                if clean:
                    hosts.add(clean)
        for v in self.list_vendors(only_referenced=True):
            for h in [v["primary_host"], *(v.get("referenced_hosts") or [])]:
                clean = str(h).lower().split(":")[0].strip("[]").rstrip(".")
                if clean:
                    hosts.add(clean)
        return hosts

    def record_runtime_flow(
        self,
        *,
        src_workload: str,
        dst_host: str,
        dst_port: int = 443,
        protocol: str = "tls",
        tls_version: str = "",
        negotiated_group: str = "",
        cipher: str = "",
        sni: str = "",
        pqc_status: str = "CLASSICAL_HNDL",
        symmetric_cnsa2: bool = False,
        shadow: bool = False,
        record_bytes: int = 0,
    ) -> dict:
        org = self._org()
        fid = f"flow-{uuid.uuid4().hex[:10]}"
        now = _now()
        with self._conn() as conn:
            conn.execute(
                """INSERT INTO runtime_flows (id, org_id, observed_at, src_workload, dst_host, dst_port, protocol,
                   tls_version, negotiated_group, cipher, sni, pqc_status, symmetric_cnsa2, shadow, record_bytes)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    fid, org, now, src_workload[:160], dst_host.lower()[:255], int(dst_port), protocol[:16],
                    tls_version[:32], negotiated_group[:64], cipher[:80], sni[:255],
                    pqc_status[:32], 1 if symmetric_cnsa2 else 0, 1 if shadow else 0, int(record_bytes),
                ),
            )
        return {
            "id": fid, "observed_at": now, "src_workload": src_workload, "dst_host": dst_host.lower(),
            "dst_port": int(dst_port), "protocol": protocol, "tls_version": tls_version,
            "negotiated_group": negotiated_group, "cipher": cipher, "sni": sni,
            "pqc_status": pqc_status, "symmetric_cnsa2": bool(symmetric_cnsa2),
            "shadow": bool(shadow), "record_bytes": int(record_bytes),
        }

    def list_runtime_flows(self, limit: int = 50, only_shadow: bool = False) -> list[dict]:
        org = self._org()
        with self._conn() as conn:
            if only_shadow:
                rows = conn.execute(
                    "SELECT * FROM runtime_flows WHERE org_id = ? AND shadow = 1 ORDER BY observed_at DESC LIMIT ?",
                    (org, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM runtime_flows WHERE org_id = ? ORDER BY observed_at DESC LIMIT ?", (org, limit)
                ).fetchall()
        out = []
        for r in rows:
            d = dict(r) | {"symmetric_cnsa2": bool(r["symmetric_cnsa2"]), "shadow": bool(r["shadow"])}
            d.pop("org_id", None)
            out.append(d)
        return out

    # ------------------------------------------------------------------ Stage 3: PQC canary rollout runs
    def record_canary_run(self, result: dict) -> dict:
        org = self._org()
        cid = f"cnr-{uuid.uuid4().hex[:8]}"
        ran_at = result.get("ran_at") or _now()
        lat = result.get("latency") or {}
        cs = result.get("certificate_sizing") or {}
        with self._conn() as conn:
            conn.execute(
                """INSERT INTO canary_runs (id, org_id, ran_at, target, verdict, hybrid_ms, classical_ms,
                   overhead_ms, chain_bytes, projected_mldsa_bytes, result_json)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    cid, org, ran_at, result.get("target", ""), result.get("verdict", "ROLLOUT_BLOCKED"),
                    lat.get("hybrid_ms"), lat.get("classical_ms"), lat.get("overhead_ms"),
                    int(cs.get("chain_der_bytes") or 0), int(cs.get("ml_dsa_65_projected_bytes") or 0),
                    json.dumps(result),
                ),
            )
        return {
            "id": cid, "ran_at": ran_at, "target": result.get("target", ""),
            "verdict": result.get("verdict", ""), "hybrid_ms": lat.get("hybrid_ms"),
            "classical_ms": lat.get("classical_ms"), "overhead_ms": lat.get("overhead_ms"),
            "chain_bytes": int(cs.get("chain_der_bytes") or 0),
            "projected_mldsa_bytes": int(cs.get("ml_dsa_65_projected_bytes") or 0),
        }

    def list_canary_runs(self, limit: int = 25) -> list[dict]:
        with self._conn() as conn:
            rows = conn.execute(
                """SELECT id, ran_at, target, verdict, hybrid_ms, classical_ms, overhead_ms,
                          chain_bytes, projected_mldsa_bytes
                   FROM canary_runs WHERE org_id = ? ORDER BY ran_at DESC LIMIT ?""",
                (self._org(), limit),
            ).fetchall()
        return [dict(r) for r in rows]

    # ------------------------------------------------------------------ Stage 4: unified human + agent activity log
    def record_activity(
        self,
        *,
        action: str,
        actor_type: str = "human",
        actor_name: str = "user",
        channel: str = "ui",
        target: str = "",
        status: str = "ok",
        summary: str = "",
        details: dict | None = None,
    ) -> dict:
        org = self._org()
        eid = f"evt-{uuid.uuid4().hex[:10]}"
        now = _now()
        at = actor_type if actor_type in ("human", "agent", "sensor", "system") else "human"
        ch = channel if channel in ("ui", "api", "mcp", "cli", "sensor") else "api"
        st = status if status in ("ok", "pending_approval", "blocked", "error") else "ok"
        with self._conn() as conn:
            conn.execute(
                """INSERT INTO agent_events (id, org_id, created_at, actor_type, actor_name, channel, action,
                   target, status, summary, details_json)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    eid, org, now, at, actor_name[:120], ch, action[:80], target[:255], st,
                    summary[:400], json.dumps(details or {}, default=str),
                ),
            )
        return {
            "id": eid, "created_at": now, "actor_type": at, "actor_name": actor_name[:120],
            "channel": ch, "action": action[:80], "target": target[:255], "status": st,
            "summary": summary[:400], "details": details or {},
        }

    def list_activity(self, limit: int = 50, actor_type: str | None = None) -> list[dict]:
        org = self._org()
        with self._conn() as conn:
            if actor_type and actor_type in ("human", "agent", "sensor", "system"):
                rows = conn.execute(
                    "SELECT * FROM agent_events WHERE org_id = ? AND actor_type = ? ORDER BY created_at DESC LIMIT ?",
                    (org, actor_type, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM agent_events WHERE org_id = ? ORDER BY created_at DESC LIMIT ?",
                    (org, limit),
                ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d.pop("org_id", None)
            try:
                d["details"] = json.loads(d.pop("details_json") or "{}")
            except Exception:  # noqa: BLE001
                d["details"] = {}
            out.append(d)
        return out

    # ------------------------------------------------------------------ Stage 5: drift alerts & webhooks
    def create_webhook(
        self,
        *,
        name: str,
        url: str,
        fmt: str = "generic",
        secret: str = "",
        events: list[str] | None = None,
    ) -> dict:
        org = self._org()
        if not name.strip() or not url.strip():
            raise ValueError("Both 'name' and 'url' are required.")
        if fmt not in ("generic", "slack"):
            raise ValueError(f"Unsupported webhook format: {fmt!r}")
        wid = f"whk-{uuid.uuid4().hex[:8]}"
        now = _now()
        ev = events if events else ["*"]
        with self._conn() as conn:
            conn.execute(
                """INSERT INTO alert_webhooks (id, org_id, created_at, name, url, format, secret, events_json, enabled)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1)""",
                (wid, org, now, name.strip()[:120], url.strip()[:500], fmt, secret.strip()[:256], json.dumps(ev)),
            )
        return {
            "id": wid, "created_at": now, "name": name.strip()[:120], "url": url.strip()[:500],
            "format": fmt, "has_secret": bool(secret.strip()), "events": ev, "enabled": True,
        }

    def list_webhooks(self, *, only_enabled: bool = False, include_secret: bool = False) -> list[dict]:
        org = self._org()
        with self._conn() as conn:
            q = (
                "SELECT * FROM alert_webhooks WHERE org_id = ? AND enabled = 1 ORDER BY created_at DESC"
                if only_enabled
                else "SELECT * FROM alert_webhooks WHERE org_id = ? ORDER BY created_at DESC"
            )
            rows = conn.execute(q, (org,)).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d.pop("org_id", None)
            sec = d.pop("secret") or ""
            d["has_secret"] = bool(sec)
            if include_secret:
                d["secret"] = sec
            d["events"] = json.loads(d.pop("events_json") or '["*"]')
            d["enabled"] = bool(d["enabled"])
            out.append(d)
        return out

    def delete_webhook(self, webhook_id: str) -> bool:
        with self._conn() as conn:
            cur = conn.execute("DELETE FROM alert_webhooks WHERE id = ? AND org_id = ?", (webhook_id, self._org()))
            return cur.rowcount > 0

    def record_alert(
        self,
        *,
        severity: str,
        category: str,
        title: str,
        detail: str = "",
        target: str = "",
        delivered_count: int = 0,
    ) -> dict:
        org = self._org()
        aid = f"alrt-{uuid.uuid4().hex[:8]}"
        now = _now()
        sev = severity if severity in ("critical", "high", "medium", "low") else "high"
        with self._conn() as conn:
            conn.execute(
                """INSERT INTO alerts (id, org_id, created_at, severity, category, title, detail, target,
                   acknowledged, delivered_count) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?)""",
                (aid, org, now, sev, category[:64], title[:200], detail[:500], target[:255], int(delivered_count)),
            )
        return {
            "id": aid, "created_at": now, "severity": sev, "category": category[:64],
            "title": title[:200], "detail": detail[:500], "target": target[:255],
            "acknowledged": False, "delivered_count": int(delivered_count),
        }

    @staticmethod
    def _alert_dict(row) -> dict:
        d = dict(row) | {"acknowledged": bool(row["acknowledged"])}
        d.pop("org_id", None)
        return d

    def list_alerts(self, limit: int = 50, only_open: bool = False) -> list[dict]:
        org = self._org()
        with self._conn() as conn:
            if only_open:
                rows = conn.execute(
                    "SELECT * FROM alerts WHERE org_id = ? AND acknowledged = 0 ORDER BY created_at DESC LIMIT ?",
                    (org, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM alerts WHERE org_id = ? ORDER BY created_at DESC LIMIT ?", (org, limit)
                ).fetchall()
        return [self._alert_dict(r) for r in rows]

    def acknowledge_alert(self, alert_id: str) -> dict | None:
        org = self._org()
        with self._conn() as conn:
            cur = conn.execute("UPDATE alerts SET acknowledged = 1 WHERE id = ? AND org_id = ?", (alert_id, org))
            if cur.rowcount == 0:
                return None
            row = conn.execute("SELECT * FROM alerts WHERE id = ? AND org_id = ?", (alert_id, org)).fetchone()
        return self._alert_dict(row) if row else None

    # ------------------------------------------------------------------ users, memberships & sessions
    @staticmethod
    def _hash_password(password: str) -> str:
        salt = secrets.token_bytes(16)
        n, r, p = 16384, 8, 1
        dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=n, r=r, p=p, dklen=32)
        return f"scrypt${n}${r}${p}${salt.hex()}${dk.hex()}"

    @staticmethod
    def _verify_password(password: str, stored: str) -> bool:
        try:
            parts = stored.split("$")
            if len(parts) != 6 or parts[0] != "scrypt":
                return False
            n, r, p = int(parts[1]), int(parts[2]), int(parts[3])
            salt = bytes.fromhex(parts[4])
            expected = bytes.fromhex(parts[5])
            actual = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=n, r=r, p=p, dklen=len(expected))
            return hmac.compare_digest(actual, expected)
        except Exception:  # noqa: BLE001
            return False

    @staticmethod
    def _public_user(row) -> dict:
        d = dict(row)
        d.pop("password_hash", None)
        d["active"] = bool(d.get("active", 1))
        return d

    def user_count(self) -> int:
        """Members of this store's organization (all users for an unscoped store)."""
        with self._conn() as conn:
            if self.org_id:
                row = conn.execute(
                    "SELECT COUNT(*) AS cnt FROM memberships WHERE org_id = ?", (self.org_id,)
                ).fetchone()
            else:
                row = conn.execute("SELECT COUNT(*) AS cnt FROM users").fetchone()
        return int(row["cnt"]) if row else 0

    def get_user_by_email(self, email: str) -> dict | None:
        with self._conn() as conn:
            row = conn.execute("SELECT * FROM users WHERE email = ?", (email.strip().lower(),)).fetchone()
        return self._public_user(row) if row else None

    def create_user(
        self,
        *,
        email: str,
        name: str,
        password: str,
        role: str | None = None,
        org_id: str | None = None,
    ) -> dict:
        """Create a user and add them to `org_id` (default: this store's organization).

        The first member of an organization is always bootstrapped as admin; later members get
        `role`, or `PQC_DEFAULT_SIGNUP_ROLE` (default operator).
        """
        clean_email = email.strip().lower()
        clean_name = name.strip() or clean_email.split("@")[0]
        if "@" not in clean_email or len(clean_email) < 5:
            raise ValueError("Please provide a valid email address.")
        if len(password or "") < 8:
            raise ValueError("Password must be at least 8 characters long.")

        default_role = os.environ.get("PQC_DEFAULT_SIGNUP_ROLE", "operator").strip().lower()
        if default_role not in ROLES:
            default_role = "operator"
        target_org = org_id or self.org_id

        pw_hash = self._hash_password(password)
        uid = f"usr-{uuid.uuid4().hex[:10]}"
        now = _now()

        with self._conn() as conn:
            assigned_role = role or default_role
            if target_org:
                members = int(conn.execute(
                    "SELECT COUNT(*) AS cnt FROM memberships WHERE org_id = ?", (target_org,)
                ).fetchone()["cnt"])
                if members == 0:
                    assigned_role = "admin"
            if assigned_role not in ROLES:
                raise ValueError(f"Invalid role: {assigned_role!r}")
            if conn.execute("SELECT 1 FROM users WHERE email = ?", (clean_email[:180],)).fetchone() is not None:
                raise ValueError(f"An account with email {clean_email!r} already exists.")
            try:
                conn.execute(
                    """INSERT INTO users (id, created_at, email, name, role, password_hash, active)
                       VALUES (?, ?, ?, ?, ?, ?, 1)""",
                    (uid, now, clean_email[:180], clean_name[:120], assigned_role, pw_hash),
                )
                if target_org:
                    conn.execute(
                        """INSERT INTO memberships (org_id, user_id, role, active, created_at)
                           VALUES (?, ?, ?, 1, ?)""",
                        (target_org, uid, assigned_role, now),
                    )
            except INTEGRITY_ERRORS as exc:
                raise ValueError(f"An account with email {clean_email!r} already exists.") from exc
            row = conn.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
        return self._public_user(row)

    def verify_user_credentials(self, email: str, password: str) -> dict | None:
        clean_email = email.strip().lower()
        if not clean_email or not password:
            return None
        with self._conn() as conn:
            row = conn.execute("SELECT * FROM users WHERE email = ? AND active = 1", (clean_email,)).fetchone()
        if not row:
            return None
        if not self._verify_password(password, row["password_hash"]):
            return None
        return self._public_user(row)

    def add_membership(self, org_id: str, user_id: str, role: str) -> dict:
        if role not in ROLES:
            raise ValueError(f"Invalid role: {role!r}")
        with self._conn() as conn:
            conn.execute(
                """INSERT INTO memberships (org_id, user_id, role, active, created_at) VALUES (?, ?, ?, 1, ?)
                   ON CONFLICT (org_id, user_id) DO UPDATE SET role = excluded.role, active = 1""",
                (org_id, user_id, role, _now()),
            )
        return {"org_id": org_id, "user_id": user_id, "role": role}

    def get_membership(self, org_id: str, user_id: str) -> dict | None:
        with self._conn() as conn:
            row = conn.execute(
                """SELECT m.org_id, m.user_id, m.role, m.active, o.name AS org_name, o.slug AS org_slug,
                          o.status AS org_status
                   FROM memberships m INNER JOIN organizations o ON o.id = m.org_id
                   WHERE m.org_id = ? AND m.user_id = ?""",
                (org_id, user_id),
            ).fetchone()
        if not row:
            return None
        d = dict(row)
        d["active"] = bool(d["active"])
        return d

    def list_user_orgs(self, user_id: str) -> list[dict]:
        with self._conn() as conn:
            rows = conn.execute(
                """SELECT o.id AS org_id, o.name AS org_name, o.slug AS org_slug, m.role
                   FROM memberships m INNER JOIN organizations o ON o.id = m.org_id
                   WHERE m.user_id = ? AND m.active = 1 AND o.status = 'active'
                   ORDER BY m.created_at ASC""",
                (user_id,),
            ).fetchall()
        return [dict(r) for r in rows]

    def list_users(self) -> list[dict]:
        """Members of this store's organization, with their organization role."""
        with self._conn() as conn:
            rows = conn.execute(
                """SELECT u.id, u.created_at, u.email, u.name, m.role, m.active
                   FROM memberships m INNER JOIN users u ON u.id = m.user_id
                   WHERE m.org_id = ? ORDER BY m.created_at ASC""",
                (self._org(),),
            ).fetchall()
        return [self._public_user(r) for r in rows]

    def update_user_role(self, user_id: str, role: str, active: bool | None = None) -> dict | None:
        """Change a member's role (and membership status) within this store's organization."""
        if role not in ROLES:
            raise ValueError(f"Invalid role: {role!r}")
        org = self._org()
        with self._conn() as conn:
            if active is None:
                cur = conn.execute(
                    "UPDATE memberships SET role = ? WHERE org_id = ? AND user_id = ?", (role, org, user_id)
                )
            else:
                cur = conn.execute(
                    "UPDATE memberships SET role = ?, active = ? WHERE org_id = ? AND user_id = ?",
                    (role, 1 if active else 0, org, user_id),
                )
            if cur.rowcount == 0:
                return None
            if org == DEFAULT_ORG and not self.multi_tenant:
                # Single-tenant: keep the legacy account-wide role/active flags in step.
                if active is None:
                    conn.execute("UPDATE users SET role = ? WHERE id = ?", (role, user_id))
                else:
                    conn.execute("UPDATE users SET role = ?, active = ? WHERE id = ?", (role, 1 if active else 0, user_id))
            if active is False:
                conn.execute("DELETE FROM sessions WHERE user_id = ? AND org_id = ?", (user_id, org))
            row = conn.execute(
                """SELECT u.id, u.created_at, u.email, u.name, m.role, m.active
                   FROM memberships m INNER JOIN users u ON u.id = m.user_id
                   WHERE m.org_id = ? AND m.user_id = ?""",
                (org, user_id),
            ).fetchone()
        return self._public_user(row) if row else None

    def create_session(self, user_id: str, ttl_hours: int = 72, org_id: str | None = None) -> str:
        raw_token = secrets.token_urlsafe(32)
        token_hash = _sha256(raw_token)
        now = datetime.now(timezone.utc)
        exp = now + timedelta(hours=ttl_hours)
        with self._conn() as conn:
            conn.execute(
                "INSERT INTO sessions (token_hash, user_id, org_id, created_at, expires_at) VALUES (?, ?, ?, ?, ?)",
                (token_hash, user_id, org_id or self.org_id or DEFAULT_ORG, now.isoformat(), exp.isoformat()),
            )
        return raw_token

    def get_session_user(self, raw_token: str) -> dict | None:
        """Resolve a session to its user, bound organization and organization role (or None)."""
        if not raw_token:
            return None
        now = _now()
        with self._conn() as conn:
            row = conn.execute(
                """SELECT u.id, u.created_at, u.email, u.name, u.active, m.role, s.org_id,
                          o.name AS org_name, o.slug AS org_slug
                   FROM sessions s
                   INNER JOIN users u ON u.id = s.user_id
                   INNER JOIN memberships m ON m.user_id = s.user_id AND m.org_id = s.org_id
                   INNER JOIN organizations o ON o.id = s.org_id
                   WHERE s.token_hash = ? AND s.expires_at > ? AND u.active = 1 AND m.active = 1
                         AND o.status = 'active'""",
                (_sha256(raw_token), now),
            ).fetchone()
        return self._public_user(row) if row else None

    def switch_session_org(self, raw_token: str, org_id: str) -> bool:
        user = self.get_session_user(raw_token)
        if user is None:
            return False
        mem = self.get_membership(org_id, user["id"])
        if mem is None or not mem["active"] or mem["org_status"] != "active":
            return False
        with self._conn() as conn:
            conn.execute("UPDATE sessions SET org_id = ? WHERE token_hash = ?", (org_id, _sha256(raw_token)))
        return True

    def delete_session(self, raw_token: str) -> None:
        if not raw_token:
            return
        with self._conn() as conn:
            conn.execute("DELETE FROM sessions WHERE token_hash = ?", (_sha256(raw_token),))

    # ------------------------------------------------------------------ org-scoped API keys
    def create_api_key(self, *, name: str, role: str = "operator", created_by: str = "") -> dict:
        """Create an org-scoped API key. The raw key is returned once and only its SHA-256 is stored."""
        org = self._org()
        if role not in ROLES:
            raise ValueError(f"Invalid role: {role!r}")
        if not name.strip():
            raise ValueError("API key 'name' is required.")
        raw = API_KEY_PREFIX + secrets.token_urlsafe(32)
        kid = f"key-{uuid.uuid4().hex[:10]}"
        now = _now()
        with self._conn() as conn:
            conn.execute(
                """INSERT INTO api_keys (id, org_id, created_at, name, role, prefix, key_hash, created_by, revoked)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0)""",
                (kid, org, now, name.strip()[:120], role, raw[:12], _sha256(raw), created_by[:120]),
            )
        return {"id": kid, "name": name.strip()[:120], "role": role, "prefix": raw[:12], "created_at": now,
                "key": raw}

    def list_api_keys(self) -> list[dict]:
        with self._conn() as conn:
            rows = conn.execute(
                """SELECT id, created_at, name, role, prefix, created_by, last_used_at, revoked
                   FROM api_keys WHERE org_id = ? ORDER BY created_at DESC""",
                (self._org(),),
            ).fetchall()
        return [dict(r) | {"revoked": bool(r["revoked"])} for r in rows]

    def revoke_api_key(self, key_id: str) -> bool:
        with self._conn() as conn:
            cur = conn.execute("UPDATE api_keys SET revoked = 1 WHERE id = ? AND org_id = ?", (key_id, self._org()))
            return cur.rowcount > 0

    def resolve_api_key(self, raw: str) -> dict | None:
        """Look up an org API key by its hash (constant-time compare of the stored digest)."""
        if not raw or not raw.startswith(API_KEY_PREFIX):
            return None
        digest = _sha256(raw)
        with self._conn() as conn:
            row = conn.execute(
                """SELECT k.id, k.org_id, k.name, k.role, k.key_hash, o.name AS org_name, o.slug AS org_slug
                   FROM api_keys k INNER JOIN organizations o ON o.id = k.org_id
                   WHERE k.key_hash = ? AND k.revoked = 0 AND o.status = 'active'""",
                (digest,),
            ).fetchone()
            if not row or not hmac.compare_digest(row["key_hash"], digest):
                return None
            conn.execute("UPDATE api_keys SET last_used_at = ? WHERE id = ?", (_now(), row["id"]))
        d = dict(row)
        d.pop("key_hash", None)
        return d

    # ------------------------------------------------------------------ invitations
    def create_invitation(self, *, email: str, role: str = "operator", invited_by: str = "",
                          ttl_days: int = 7) -> dict:
        org = self._org()
        clean_email = email.strip().lower()
        if "@" not in clean_email:
            raise ValueError("Please provide a valid email address.")
        if role not in ROLES:
            raise ValueError(f"Invalid role: {role!r}")
        raw = "inv_" + secrets.token_urlsafe(24)
        iid = f"inv-{uuid.uuid4().hex[:10]}"
        now = datetime.now(timezone.utc)
        with self._conn() as conn:
            conn.execute(
                """INSERT INTO invitations (id, org_id, created_at, email, role, token_hash, invited_by, expires_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (iid, org, now.isoformat(), clean_email[:180], role, _sha256(raw), invited_by[:120],
                 (now + timedelta(days=ttl_days)).isoformat()),
            )
        return {"id": iid, "email": clean_email, "role": role, "token": raw,
                "expires_at": (now + timedelta(days=ttl_days)).isoformat()}

    def list_invitations(self) -> list[dict]:
        with self._conn() as conn:
            rows = conn.execute(
                """SELECT id, created_at, email, role, invited_by, expires_at, accepted_at
                   FROM invitations WHERE org_id = ? ORDER BY created_at DESC""",
                (self._org(),),
            ).fetchall()
        return [dict(r) for r in rows]

    def revoke_invitation(self, invitation_id: str) -> bool:
        with self._conn() as conn:
            cur = conn.execute(
                "DELETE FROM invitations WHERE id = ? AND org_id = ? AND accepted_at IS NULL",
                (invitation_id, self._org()),
            )
            return cur.rowcount > 0

    def get_pending_invitation(self, raw_token: str) -> dict | None:
        if not raw_token:
            return None
        with self._conn() as conn:
            row = conn.execute(
                """SELECT i.id, i.org_id, i.email, i.role, i.expires_at, o.name AS org_name, o.slug AS org_slug
                   FROM invitations i INNER JOIN organizations o ON o.id = i.org_id
                   WHERE i.token_hash = ? AND i.accepted_at IS NULL AND i.expires_at > ? AND o.status = 'active'""",
                (_sha256(raw_token), _now()),
            ).fetchone()
        return dict(row) if row else None

    def accept_invitation(self, raw_token: str, user_id: str, user_email: str) -> dict:
        inv = self.get_pending_invitation(raw_token)
        if inv is None:
            raise ValueError("Invitation is invalid, expired or already used.")
        if inv["email"] != user_email.strip().lower():
            raise ValueError("This invitation was issued to a different email address.")
        self.add_membership(inv["org_id"], user_id, inv["role"])
        with self._conn() as conn:
            conn.execute("UPDATE invitations SET accepted_at = ? WHERE id = ?", (_now(), inv["id"]))
        return inv
