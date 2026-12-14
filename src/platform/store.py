"""SQLite-backed persistence for the Continuous PQC Compliance Platform.

Zero external database dependencies — works identically in Cloud (Railway/Cloud Run),
BYO-VPC Kubernetes (with a PVC), and 100% air-gapped environments.

Tracks:
  * Monitored repositories & live endpoints (continuous inventory)
  * Timestamped scan & probe snapshots (historical readiness & HNDL trends)
  * GRC waiver / exception governance (pending -> approved / rejected / revoked / expired)
  * Third-Party Vendor PQC Intelligence Graph (seeded + auto-linked from outbound repo hosts)
  * ML-DSA signed quarterly compliance attestations (verifiable by attestation ID)
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

from src.platform.vendors import SEED_VENDORS, match_vendor_for_host
from src.runtime.keyring_vault import inspect_keyring_blob, open_keyring, seal_keyring


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def default_db_path() -> Path:
    raw = os.environ.get("PQC_DB_PATH", "").strip()
    if raw:
        return Path(raw)
    return Path("/tmp/pqc-platform.db")


SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id TEXT PRIMARY KEY,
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
    target TEXT NOT NULL UNIQUE,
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
    last_probe_json TEXT
);

CREATE TABLE IF NOT EXISTS probe_history (
    id TEXT PRIMARY KEY,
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
    vendor_id TEXT PRIMARY KEY,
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
    last_probe_json TEXT
);

CREATE TABLE IF NOT EXISTS attestations (
    id TEXT PRIMARY KEY,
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
    name TEXT PRIMARY KEY,
    kem_alg TEXT NOT NULL,
    hybrid_mode INTEGER NOT NULL DEFAULT 1,
    sig_alg TEXT NOT NULL DEFAULT 'ML-DSA-65',
    active_key_id TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    rotation_days INTEGER NOT NULL DEFAULT 90,
    description TEXT NOT NULL DEFAULT '',
    keyring_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS reencrypt_jobs (
    id TEXT PRIMARY KEY,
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
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);
"""


class PlatformStore:
    def __init__(self, db_path: str | Path | None = None):
        self.path = Path(db_path) if db_path is not None else default_db_path()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._init()

    @contextmanager
    def _conn(self):
        conn = sqlite3.connect(str(self.path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA busy_timeout=5000")
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    def _init(self) -> None:
        with self._conn() as conn:
            conn.executescript(SCHEMA)
            # Seed known SaaS/Cloud/AI/Payment/Identity vendors idempotently
            for v in SEED_VENDORS:
                conn.execute(
                    """INSERT OR IGNORE INTO vendors (vendor_id, name, category, primary_host, oidc_host, roadmap_note)
                       VALUES (?, ?, ?, ?, ?, ?)""",
                    (v.vendor_id, v.name, v.category, v.primary_host, v.oidc_host, v.roadmap_note),
                )

    # ------------------------------------------------------------------ scans
    def record_scan(self, repo_name: str, cbom: dict, ledger: dict | None, summary: dict, schema_valid: bool) -> dict:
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
                """INSERT INTO scans (id, created_at, repo_name, files_scanned, files_seen, total_assets,
                   vulnerable, safe, suppressed, mosca_at_risk_now, compliant_pct, hndl_weight, schema_valid,
                   cbom_json, ledger_json)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    sid, now, repo_name,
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
                   FROM scans ORDER BY created_at DESC LIMIT ?""",
                (limit,),
            ).fetchall()
        return [dict(r) | {"schema_valid": bool(r["schema_valid"])} for r in rows]

    def latest_scans_by_repo(self) -> list[dict]:
        with self._conn() as conn:
            rows = conn.execute(
                """SELECT s.* FROM scans s
                   INNER JOIN (SELECT repo_name, MAX(created_at) AS mx FROM scans GROUP BY repo_name) g
                   ON s.repo_name = g.repo_name AND s.created_at = g.mx
                   ORDER BY s.created_at DESC"""
            ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["cbom"] = json.loads(d.pop("cbom_json"))
            d["ledger"] = json.loads(d.pop("ledger_json"))
            d["schema_valid"] = bool(d["schema_valid"])
            out.append(d)
        return out

    # ------------------------------------------------------------------ endpoints & probes
    def record_probe(self, target: str, probe: dict, grade: dict, origin: str = "", save_monitored: bool = False,
                     owner: str = "", environment: str = "production") -> dict:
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
                """INSERT INTO probe_history (id, probed_at, target, protocol, verdict, grade, key_exchange,
                   cipher, symmetric_cnsa2, probe_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (pid, now, target, proto, verdict, letter, kex, cipher, cnsa_sym, json.dumps(probe)),
            )
            existing = conn.execute("SELECT id FROM endpoints WHERE target = ?", (target,)).fetchone()
            if save_monitored or existing:
                eid = existing["id"] if existing else f"ep-{uuid.uuid4().hex[:8]}"
                conn.execute(
                    """INSERT INTO endpoints (id, target, origin, protocol, owner, environment, last_probed_at,
                       last_verdict, last_grade, key_exchange, cipher, symmetric_cnsa2, pq_cert, last_probe_json)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                       ON CONFLICT(target) DO UPDATE SET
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
                    (eid, target, origin, proto, owner, environment, now, verdict, letter, kex, cipher,
                     cnsa_sym, pq_cert, json.dumps(probe)),
                )
        # Also update matching vendor if this host belongs to a vendor in the graph
        host_only = target.split("://")[-1].split("/")[0].split(":")[0].lower()
        self.update_vendor_probe_by_host(host_only, probe, grade)
        return {"id": pid, "probed_at": now, "target": target, "verdict": verdict, "grade": letter}

    def list_endpoints(self) -> list[dict]:
        with self._conn() as conn:
            rows = conn.execute("SELECT * FROM endpoints ORDER BY last_probed_at DESC").fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["symmetric_cnsa2"] = bool(d["symmetric_cnsa2"]) if d["symmetric_cnsa2"] is not None else None
            d["pq_cert"] = bool(d["pq_cert"]) if d["pq_cert"] is not None else None
            d.pop("last_probe_json", None)
            out.append(d)
        return out

    def delete_endpoint(self, endpoint_id: str) -> bool:
        with self._conn() as conn:
            cur = conn.execute("DELETE FROM endpoints WHERE id = ?", (endpoint_id,))
            return cur.rowcount > 0

    def list_probe_history(self, limit: int = 30) -> list[dict]:
        with self._conn() as conn:
            rows = conn.execute(
                """SELECT id, probed_at, target, protocol, verdict, grade, key_exchange, cipher, symmetric_cnsa2
                   FROM probe_history ORDER BY probed_at DESC LIMIT ?""",
                (limit,),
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
        if not fingerprint.strip() or not reason.strip():
            raise ValueError("Both 'fingerprint' and 'reason' are required to create a waiver.")
        if status not in ("pending", "approved", "rejected", "revoked"):
            raise ValueError(f"Invalid waiver status: {status!r}")
        wid = f"wvr-{uuid.uuid4().hex[:8]}"
        now = _now()
        with self._conn() as conn:
            conn.execute(
                """INSERT INTO waivers (id, created_at, updated_at, fingerprint, algorithm, location,
                   reason, compensating_control, owner, reviewer, expires_at, status)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (wid, now, now, fingerprint.strip(), algorithm.strip(), location.strip(),
                 reason.strip()[:500], compensating_control.strip()[:500], owner.strip()[:120],
                 reviewer.strip()[:120], expires_at.strip()[:32], status),
            )
        return self.get_waiver(wid)

    def get_waiver(self, waiver_id: str) -> dict | None:
        with self._conn() as conn:
            row = conn.execute("SELECT * FROM waivers WHERE id = ?", (waiver_id,)).fetchone()
        if not row:
            return None
        d = dict(row)
        d["effective_status"] = self._effective_status(d)
        return d

    def update_waiver_status(self, waiver_id: str, status: str, reviewer: str = "") -> dict | None:
        if status not in ("pending", "approved", "rejected", "revoked"):
            raise ValueError(f"Invalid waiver status: {status!r}")
        now = _now()
        with self._conn() as conn:
            cur = conn.execute(
                """UPDATE waivers SET status = ?, reviewer = CASE WHEN ? != '' THEN ? ELSE reviewer END,
                   updated_at = ? WHERE id = ?""",
                (status, reviewer, reviewer, now, waiver_id),
            )
            if cur.rowcount == 0:
                return None
        return self.get_waiver(waiver_id)

    def list_waivers(self) -> list[dict]:
        with self._conn() as conn:
            rows = conn.execute("SELECT * FROM waivers ORDER BY updated_at DESC").fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["effective_status"] = self._effective_status(d)
            out.append(d)
        return out

    def active_waiver_fingerprints(self) -> set[str]:
        return {w["fingerprint"] for w in self.list_waivers() if w["effective_status"] == "approved"}

    # ------------------------------------------------------------------ third-party vendor PQC graph
    def upsert_vendor(self, *, vendor_id: str, name: str, primary_host: str, category: str = "saas",
                      oidc_host: str = "", roadmap_note: str = "") -> dict:
        vid = vendor_id.strip().lower().replace(" ", "-")
        with self._conn() as conn:
            conn.execute(
                """INSERT INTO vendors (vendor_id, name, category, primary_host, oidc_host, roadmap_note)
                   VALUES (?, ?, ?, ?, ?, ?)
                   ON CONFLICT(vendor_id) DO UPDATE SET
                     name=excluded.name, category=excluded.category, primary_host=excluded.primary_host,
                     oidc_host=excluded.oidc_host, roadmap_note=excluded.roadmap_note""",
                (vid, name.strip(), category.strip(), primary_host.strip().lower(), oidc_host.strip().lower(), roadmap_note.strip()),
            )
        return self.get_vendor(vid)

    def get_vendor(self, vendor_id: str) -> dict | None:
        with self._conn() as conn:
            row = conn.execute("SELECT * FROM vendors WHERE vendor_id = ?", (vendor_id,)).fetchone()
        return self._decode_vendor(row) if row else None

    @staticmethod
    def _decode_vendor(row) -> dict:
        d = dict(row)
        d["discovered_in_repos"] = json.loads(d["discovered_in_repos"] or "[]")
        d["referenced_hosts"] = json.loads(d["referenced_hosts"] or "[]")
        d["symmetric_cnsa2"] = bool(d["symmetric_cnsa2"]) if d["symmetric_cnsa2"] is not None else None
        d.pop("last_probe_json", None)
        return d

    def link_outbound_vendors(self, repo_name: str, hosts: list[str]) -> int:
        linked = 0
        with self._conn() as conn:
            for host in hosts:
                h = host.lower().strip().rstrip(".")
                seed = match_vendor_for_host(h)
                if seed:
                    vid = seed.vendor_id
                    row = conn.execute("SELECT discovered_in_repos, referenced_hosts FROM vendors WHERE vendor_id = ?", (vid,)).fetchone()
                    if not row:
                        continue
                    repos = sorted(set(json.loads(row["discovered_in_repos"] or "[]")) | {repo_name})
                    rhosts = sorted(set(json.loads(row["referenced_hosts"] or "[]")) | {h})
                    conn.execute(
                        "UPDATE vendors SET discovered_in_repos = ?, referenced_hosts = ? WHERE vendor_id = ?",
                        (json.dumps(repos), json.dumps(rhosts), vid),
                    )
                    linked += 1
                else:
                    # Auto-register unknown external host as a discovered third-party vendor
                    vid = "host-" + h.replace(".", "-")[:48]
                    row = conn.execute("SELECT discovered_in_repos, referenced_hosts FROM vendors WHERE vendor_id = ?", (vid,)).fetchone()
                    if row:
                        repos = sorted(set(json.loads(row["discovered_in_repos"] or "[]")) | {repo_name})
                        rhosts = sorted(set(json.loads(row["referenced_hosts"] or "[]")) | {h})
                        conn.execute(
                            "UPDATE vendors SET discovered_in_repos = ?, referenced_hosts = ? WHERE vendor_id = ?",
                            (json.dumps(repos), json.dumps(rhosts), vid),
                        )
                    else:
                        conn.execute(
                            """INSERT INTO vendors (vendor_id, name, category, primary_host, roadmap_note,
                               discovered_in_repos, referenced_hosts) VALUES (?, ?, 'discovered', ?, ?, ?, ?)""",
                            (vid, h, h, "Discovered via outbound repository dependency scan.",
                             json.dumps([repo_name]), json.dumps([h])),
                        )
                    linked += 1
        return linked

    def update_vendor_probe(self, vendor_id: str, probe: dict, grade: dict) -> dict | None:
        now = _now()
        with self._conn() as conn:
            cur = conn.execute(
                """UPDATE vendors SET last_probed_at=?, last_verdict=?, last_grade=?, key_exchange=?,
                   cipher=?, symmetric_cnsa2=?, last_probe_json=? WHERE vendor_id=?""",
                (now, probe.get("verdict"), grade.get("letter"), probe.get("key_exchange"),
                 probe.get("cipher"), 1 if probe.get("symmetric_cnsa2_compliant") else 0,
                 json.dumps(probe), vendor_id),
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
            row = conn.execute("SELECT vendor_id FROM vendors WHERE primary_host = ?", (host,)).fetchone()
        if row:
            self.update_vendor_probe(row["vendor_id"], probe, grade)

    def list_vendors(self, only_referenced: bool = False) -> list[dict]:
        with self._conn() as conn:
            rows = conn.execute(
                """SELECT * FROM vendors ORDER BY
                   CASE WHEN discovered_in_repos != '[]' THEN 0 ELSE 1 END,
                   CASE WHEN last_probed_at IS NOT NULL THEN 0 ELSE 1 END,
                   name ASC"""
            ).fetchall()
        out = [self._decode_vendor(r) for r in rows]
        if only_referenced:
            out = [v for v in out if v["discovered_in_repos"]]
        return out

    # ------------------------------------------------------------------ signed quarterly attestations
    def record_attestation(self, *, org_name: str, period: str, overall_score: float, signature_alg: str,
                           public_key_sha256: str, public_key_hex: str, signature_hex: str, payload: dict) -> dict:
        aid = f"att-{datetime.now(timezone.utc):%Y%m%d}-{uuid.uuid4().hex[:8]}"
        now = _now()
        with self._conn() as conn:
            conn.execute(
                """INSERT INTO attestations (id, created_at, org_name, period, overall_score, signature_alg,
                   public_key_sha256, public_key_hex, signature_hex, payload_json)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (aid, now, org_name, period, float(overall_score), signature_alg,
                 public_key_sha256, public_key_hex, signature_hex, json.dumps(payload, sort_keys=True, indent=2)),
            )
        return self.get_attestation(aid)

    def get_attestation(self, att_id: str) -> dict | None:
        with self._conn() as conn:
            row = conn.execute("SELECT * FROM attestations WHERE id = ?", (att_id,)).fetchone()
        if not row:
            return None
        d = dict(row)
        d["payload"] = json.loads(d.pop("payload_json"))
        return d

    def list_attestations(self, limit: int = 25) -> list[dict]:
        with self._conn() as conn:
            rows = conn.execute(
                """SELECT id, created_at, org_name, period, overall_score, signature_alg, public_key_sha256
                   FROM attestations ORDER BY created_at DESC LIMIT ?""",
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]

    # ------------------------------------------------------------------ Stage 3: managed crypto-agility policies
    @staticmethod
    def _decode_policy(row, include_keyring: bool = False) -> dict:
        d = dict(row)
        raw_blob = d.pop("keyring_json") or "{}"
        encrypted, key_ids, backend = inspect_keyring_blob(raw_blob)
        d["hybrid_mode"] = bool(d["hybrid_mode"])
        d["key_count"] = len(key_ids)
        d["key_ids"] = key_ids
        d["keyring_encrypted"] = encrypted
        d["keyring_backend"] = backend
        if include_keyring:
            d["keyring"] = open_keyring(d["name"], raw_blob)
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
        now = _now()
        sealed = seal_keyring(name, keyring)
        with self._conn() as conn:
            conn.execute(
                """INSERT INTO agility_policies (name, kem_alg, hybrid_mode, sig_alg, active_key_id,
                   version, rotation_days, description, keyring_json, created_at, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                   ON CONFLICT(name) DO UPDATE SET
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
                    name, kem_alg, 1 if hybrid_mode else 0, sig_alg, active_key_id,
                    int(version), int(rotation_days), description, sealed, now, now,
                ),
            )
        return self.get_agility_policy(name, include_keyring=False)

    def get_agility_policy(self, name: str, include_keyring: bool = False) -> dict | None:
        with self._conn() as conn:
            row = conn.execute("SELECT * FROM agility_policies WHERE name = ?", (name,)).fetchone()
        return self._decode_policy(row, include_keyring=include_keyring) if row else None

    def list_agility_policies(self) -> list[dict]:
        with self._conn() as conn:
            rows = conn.execute("SELECT * FROM agility_policies ORDER BY name ASC").fetchall()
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
        jid = f"reenc-{uuid.uuid4().hex[:8]}"
        now = _now()
        with self._conn() as conn:
            conn.execute(
                """INSERT INTO reencrypt_jobs (id, created_at, policy_name, target_key_id, target_alg,
                   total, upgraded, already_current, failed) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (jid, now, policy_name, target_key_id, target_alg,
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
                "SELECT * FROM reencrypt_jobs ORDER BY created_at DESC LIMIT ?", (limit,)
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
        fid = f"flow-{uuid.uuid4().hex[:10]}"
        now = _now()
        with self._conn() as conn:
            conn.execute(
                """INSERT INTO runtime_flows (id, observed_at, src_workload, dst_host, dst_port, protocol,
                   tls_version, negotiated_group, cipher, sni, pqc_status, symmetric_cnsa2, shadow, record_bytes)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    fid, now, src_workload[:160], dst_host.lower()[:255], int(dst_port), protocol[:16],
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
        with self._conn() as conn:
            if only_shadow:
                rows = conn.execute(
                    "SELECT * FROM runtime_flows WHERE shadow = 1 ORDER BY observed_at DESC LIMIT ?", (limit,)
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM runtime_flows ORDER BY observed_at DESC LIMIT ?", (limit,)
                ).fetchall()
        return [
            dict(r) | {"symmetric_cnsa2": bool(r["symmetric_cnsa2"]), "shadow": bool(r["shadow"])}
            for r in rows
        ]

    # ------------------------------------------------------------------ Stage 3: PQC canary rollout runs
    def record_canary_run(self, result: dict) -> dict:
        cid = f"cnr-{uuid.uuid4().hex[:8]}"
        ran_at = result.get("ran_at") or _now()
        lat = result.get("latency") or {}
        cs = result.get("certificate_sizing") or {}
        with self._conn() as conn:
            conn.execute(
                """INSERT INTO canary_runs (id, ran_at, target, verdict, hybrid_ms, classical_ms,
                   overhead_ms, chain_bytes, projected_mldsa_bytes, result_json)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    cid, ran_at, result.get("target", ""), result.get("verdict", "ROLLOUT_BLOCKED"),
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
                   FROM canary_runs ORDER BY ran_at DESC LIMIT ?""",
                (limit,),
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
        eid = f"evt-{uuid.uuid4().hex[:10]}"
        now = _now()
        at = actor_type if actor_type in ("human", "agent", "sensor", "system") else "human"
        ch = channel if channel in ("ui", "api", "mcp", "cli", "sensor") else "api"
        st = status if status in ("ok", "pending_approval", "blocked", "error") else "ok"
        with self._conn() as conn:
            conn.execute(
                """INSERT INTO agent_events (id, created_at, actor_type, actor_name, channel, action,
                   target, status, summary, details_json)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    eid, now, at, actor_name[:120], ch, action[:80], target[:255], st,
                    summary[:400], json.dumps(details or {}, default=str),
                ),
            )
        return {
            "id": eid, "created_at": now, "actor_type": at, "actor_name": actor_name[:120],
            "channel": ch, "action": action[:80], "target": target[:255], "status": st,
            "summary": summary[:400], "details": details or {},
        }

    def list_activity(self, limit: int = 50, actor_type: str | None = None) -> list[dict]:
        with self._conn() as conn:
            if actor_type and actor_type in ("human", "agent", "sensor", "system"):
                rows = conn.execute(
                    "SELECT * FROM agent_events WHERE actor_type = ? ORDER BY created_at DESC LIMIT ?",
                    (actor_type, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM agent_events ORDER BY created_at DESC LIMIT ?",
                    (limit,),
                ).fetchall()
        out = []
        for r in rows:
            d = dict(r)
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
        if not name.strip() or not url.strip():
            raise ValueError("Both 'name' and 'url' are required.")
        if fmt not in ("generic", "slack"):
            raise ValueError(f"Unsupported webhook format: {fmt!r}")
        wid = f"whk-{uuid.uuid4().hex[:8]}"
        now = _now()
        ev = events if events else ["*"]
        with self._conn() as conn:
            conn.execute(
                """INSERT INTO alert_webhooks (id, created_at, name, url, format, secret, events_json, enabled)
                   VALUES (?, ?, ?, ?, ?, ?, ?, 1)""",
                (wid, now, name.strip()[:120], url.strip()[:500], fmt, secret.strip()[:256], json.dumps(ev)),
            )
        return {
            "id": wid, "created_at": now, "name": name.strip()[:120], "url": url.strip()[:500],
            "format": fmt, "has_secret": bool(secret.strip()), "events": ev, "enabled": True,
        }

    def list_webhooks(self, *, only_enabled: bool = False, include_secret: bool = False) -> list[dict]:
        with self._conn() as conn:
            q = (
                "SELECT * FROM alert_webhooks WHERE enabled = 1 ORDER BY created_at DESC"
                if only_enabled
                else "SELECT * FROM alert_webhooks ORDER BY created_at DESC"
            )
            rows = conn.execute(q).fetchall()
        out = []
        for r in rows:
            d = dict(r)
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
            cur = conn.execute("DELETE FROM alert_webhooks WHERE id = ?", (webhook_id,))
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
        aid = f"alrt-{uuid.uuid4().hex[:8]}"
        now = _now()
        sev = severity if severity in ("critical", "high", "medium", "low") else "high"
        with self._conn() as conn:
            conn.execute(
                """INSERT INTO alerts (id, created_at, severity, category, title, detail, target,
                   acknowledged, delivered_count) VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)""",
                (aid, now, sev, category[:64], title[:200], detail[:500], target[:255], int(delivered_count)),
            )
        return {
            "id": aid, "created_at": now, "severity": sev, "category": category[:64],
            "title": title[:200], "detail": detail[:500], "target": target[:255],
            "acknowledged": False, "delivered_count": int(delivered_count),
        }

    def list_alerts(self, limit: int = 50, only_open: bool = False) -> list[dict]:
        with self._conn() as conn:
            if only_open:
                rows = conn.execute(
                    "SELECT * FROM alerts WHERE acknowledged = 0 ORDER BY created_at DESC LIMIT ?", (limit,)
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM alerts ORDER BY created_at DESC LIMIT ?", (limit,)
                ).fetchall()
        return [dict(r) | {"acknowledged": bool(r["acknowledged"])} for r in rows]

    def acknowledge_alert(self, alert_id: str) -> dict | None:
        with self._conn() as conn:
            cur = conn.execute("UPDATE alerts SET acknowledged = 1 WHERE id = ?", (alert_id,))
            if cur.rowcount == 0:
                return None
            row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        return (dict(row) | {"acknowledged": bool(row["acknowledged"])}) if row else None

    # ------------------------------------------------------------------ users & browser sessions (scrypt + hashed tokens)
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
        with self._conn() as conn:
            row = conn.execute("SELECT COUNT(*) AS cnt FROM users").fetchone()
        return int(row["cnt"]) if row else 0

    def create_user(
        self,
        *,
        email: str,
        name: str,
        password: str,
        role: str | None = None,
    ) -> dict:
        clean_email = email.strip().lower()
        clean_name = name.strip() or clean_email.split("@")[0]
        if "@" not in clean_email or len(clean_email) < 5:
            raise ValueError("Please provide a valid email address.")
        if len(password or "") < 8:
            raise ValueError("Password must be at least 8 characters long.")

        default_role = os.environ.get("PQC_DEFAULT_SIGNUP_ROLE", "operator").strip().lower()
        if default_role not in ("viewer", "operator", "approver", "admin"):
            default_role = "operator"

        pw_hash = self._hash_password(password)
        uid = f"usr-{uuid.uuid4().hex[:10]}"
        now = _now()

        with self._conn() as conn:
            existing_count = int(conn.execute("SELECT COUNT(*) AS cnt FROM users").fetchone()["cnt"])
            # First account created on a fresh instance automatically bootstraps as admin
            assigned_role = "admin" if existing_count == 0 else (role or default_role)
            if assigned_role not in ("viewer", "operator", "approver", "admin"):
                raise ValueError(f"Invalid role: {assigned_role!r}")
            try:
                conn.execute(
                    """INSERT INTO users (id, created_at, email, name, role, password_hash, active)
                       VALUES (?, ?, ?, ?, ?, ?, 1)""",
                    (uid, now, clean_email[:180], clean_name[:120], assigned_role, pw_hash),
                )
            except sqlite3.IntegrityError as exc:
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

    def list_users(self) -> list[dict]:
        with self._conn() as conn:
            rows = conn.execute("SELECT * FROM users ORDER BY created_at ASC").fetchall()
        return [self._public_user(r) for r in rows]

    def update_user_role(self, user_id: str, role: str, active: bool | None = None) -> dict | None:
        if role not in ("viewer", "operator", "approver", "admin"):
            raise ValueError(f"Invalid role: {role!r}")
        with self._conn() as conn:
            if active is None:
                cur = conn.execute("UPDATE users SET role = ? WHERE id = ?", (role, user_id))
            else:
                cur = conn.execute("UPDATE users SET role = ?, active = ? WHERE id = ?", (role, 1 if active else 0, user_id))
            if cur.rowcount == 0:
                return None
            row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        return self._public_user(row) if row else None

    def create_session(self, user_id: str, ttl_hours: int = 72) -> str:
        raw_token = secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(raw_token.encode("ascii")).hexdigest()
        now = datetime.now(timezone.utc)
        exp = now + timedelta(hours=ttl_hours)
        with self._conn() as conn:
            conn.execute(
                "INSERT INTO sessions (token_hash, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)",
                (token_hash, user_id, now.isoformat(), exp.isoformat()),
            )
        return raw_token

    def get_session_user(self, raw_token: str) -> dict | None:
        if not raw_token:
            return None
        token_hash = hashlib.sha256(raw_token.encode("ascii")).hexdigest()
        now = _now()
        with self._conn() as conn:
            row = conn.execute(
                """SELECT u.* FROM sessions s
                   INNER JOIN users u ON u.id = s.user_id
                   WHERE s.token_hash = ? AND s.expires_at > ? AND u.active = 1""",
                (token_hash, now),
            ).fetchone()
        return self._public_user(row) if row else None

    def delete_session(self, raw_token: str) -> None:
        if not raw_token:
            return
        token_hash = hashlib.sha256(raw_token.encode("ascii")).hexdigest()
        with self._conn() as conn:
            conn.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))
