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

import json
import os
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import date, datetime, timezone
from pathlib import Path

from src.platform.vendors import SEED_VENDORS, match_vendor_for_host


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
"""


class PlatformStore:
    def __init__(self, db_path: str | Path | None = None):
        self.path = Path(db_path) if db_path is not None else default_db_path()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._init()

    @contextmanager
    def _conn(self):
        conn = sqlite3.connect(str(self.path))
        conn.row_factory = sqlite3.Row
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
