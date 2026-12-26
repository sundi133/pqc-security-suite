"""Shared multi-tenant SaaS: organization isolation, org API keys, invitations, platform operator."""
from __future__ import annotations

import json
import os
import sqlite3

import pytest
from starlette.testclient import TestClient

from src.platform.store import PlatformStore, TenantScopeError
from src.web import app as web_mod

AUTH_ENV = (
    "PQC_WEB_API_KEY", "PQC_RBAC_KEYS", "PQC_OIDC_JWKS_URL", "PQC_OIDC_PUBLIC_KEY_PEM", "PQC_AUTH_REQUIRED",
    "PQC_ALLOW_SIGNUP", "PQC_DEFAULT_SIGNUP_ROLE", "PQC_MULTI_TENANT", "PQC_PLATFORM_ADMIN_KEY",
    "PQC_ORG_RATE_LIMIT_PER_MIN", "PQC_WEB_ALLOW_PRIVATE", "PQC_WEB_ALLOWED_HOSTS", "PQC_WEB_SCAN_ROOT",
    "PQC_MASTER_KEY", "PQC_KMS_KEY_ID", "DATABASE_URL", "PQC_DATABASE_URL",
)


# Set PQC_TEST_DATABASE_URL=postgresql://... to run these tests against Postgres (tables are dropped first).
PG_URL = os.environ.get("PQC_TEST_DATABASE_URL", "").strip()


def _reset_postgres() -> None:
    import psycopg

    with psycopg.connect(PG_URL, autocommit=True) as conn:
        conn.execute("DROP SCHEMA public CASCADE")
        conn.execute("CREATE SCHEMA public")


def _base(tmp_path, name: str) -> PlatformStore:
    if PG_URL:
        _reset_postgres()
        return PlatformStore(database_url=PG_URL, multi_tenant=True).unscoped()
    return PlatformStore(tmp_path / name, multi_tenant=True).unscoped()


@pytest.fixture
def saas(tmp_path, monkeypatch):
    for k in AUTH_ENV:
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("PQC_MULTI_TENANT", "true")
    monkeypatch.setenv("PQC_PLATFORM_ADMIN_KEY", "platform-operator-key-123")
    monkeypatch.setenv("PQC_ORG_RATE_LIMIT_PER_MIN", "0")
    if PG_URL:
        _reset_postgres()
        monkeypatch.setenv("DATABASE_URL", PG_URL)
        return web_mod.create_app()
    return web_mod.create_app(db_path=tmp_path / "saas.db")


def _signup(app, email, org_name="", **extra):
    c = TestClient(app)
    r = c.post("/api/v1/auth/signup", json={"name": email.split("@")[0], "email": email,
                                            "password": "strong-password-1", "org_name": org_name, **extra})
    return c, r


# ------------------------------------------------------------------ store-level isolation
def test_store_scopes_every_tenant_table_and_fails_closed(tmp_path, monkeypatch):
    for k in AUTH_ENV:
        monkeypatch.delenv(k, raising=False)
    base = _base(tmp_path, "iso.db")
    a = base.for_org(base.create_organization("Acme")["id"])
    b = base.for_org(base.create_organization("Globex")["id"])

    w = a.create_waiver(fingerprint="fp-1", reason="legacy HSM")
    hook = a.create_webhook(name="slack", url="https://hooks.slack.com/services/x")
    alert = a.record_alert(severity="high", category="drift", title="RSA reappeared")
    a.record_activity(action="probe_endpoint", summary="acme only")
    a.record_runtime_flow(src_workload="api", dst_host="pay.acme.test")
    a.upsert_vendor(vendor_id="acme-crm", name="Acme CRM", primary_host="crm.acme.test")
    a.record_scan("acme-repo", {"components": []}, {"outbound_endpoints": {"x.acme.test": 1}}, {"total_assets": 1}, True)

    # B sees none of A's rows ...
    assert b.list_waivers() == [] and b.get_waiver(w["id"]) is None
    assert b.list_webhooks() == [] and b.list_alerts() == [] and b.list_activity() == []
    assert b.list_runtime_flows() == [] and b.list_scans() == [] and b.get_vendor("acme-crm") is None
    # ... and cannot mutate them by id
    assert b.update_waiver_status(w["id"], "approved") is None
    assert b.delete_webhook(hook["id"]) is False
    assert b.acknowledge_alert(alert["id"]) is None
    assert a.get_waiver(w["id"])["status"] == "pending" and len(a.list_webhooks()) == 1

    # Seeded vendors are per organization (same vendor_id, independent rows)
    a.link_outbound_vendors("acme-repo", ["abc.supabase.co"])
    assert a.get_vendor("supabase")["discovered_in_repos"] == ["acme-repo"]
    assert b.get_vendor("supabase")["discovered_in_repos"] == []

    # Same endpoint target may exist in both orgs (per-org uniqueness)
    for st in (a, b):
        st.record_probe("tls://shared.example.com:443", {"verdict": "CLASSICAL"}, {"letter": "C"}, save_monitored=True)
    assert len(a.list_endpoints()) == 1 and len(b.list_endpoints()) == 1

    # A store bound to no organization refuses tenant data access outright
    with pytest.raises(TenantScopeError):
        base.list_waivers()
    with pytest.raises(TenantScopeError):
        base.create_waiver(fingerprint="x", reason="y")

    # Offboarding removes only that tenant's rows
    counts = base.delete_organization_data(b.org_id)
    assert counts["endpoints"] == 1 and len(a.list_endpoints()) == 1


@pytest.mark.skipif(bool(PG_URL), reason="legacy migration applies to pre-tenancy SQLite databases")
def test_legacy_single_tenant_database_migrates_into_default_org(tmp_path, monkeypatch):
    for k in AUTH_ENV:
        monkeypatch.delenv(k, raising=False)
    db = tmp_path / "legacy.db"
    conn = sqlite3.connect(db)
    conn.executescript("""
        CREATE TABLE waivers (id TEXT PRIMARY KEY, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
          fingerprint TEXT NOT NULL, algorithm TEXT NOT NULL DEFAULT '', location TEXT NOT NULL DEFAULT '',
          reason TEXT NOT NULL, compensating_control TEXT NOT NULL DEFAULT '', owner TEXT NOT NULL DEFAULT '',
          reviewer TEXT NOT NULL DEFAULT '', expires_at TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'pending');
        INSERT INTO waivers (id, created_at, updated_at, fingerprint, reason, status)
          VALUES ('wvr-old', '2026-01-01', '2026-01-01', 'fp-old', 'pre-tenancy waiver', 'approved');
        CREATE TABLE endpoints (id TEXT PRIMARY KEY, target TEXT NOT NULL UNIQUE, origin TEXT NOT NULL DEFAULT '',
          protocol TEXT NOT NULL DEFAULT 'tls', owner TEXT NOT NULL DEFAULT '', environment TEXT NOT NULL DEFAULT 'production',
          last_probed_at TEXT, last_verdict TEXT, last_grade TEXT, key_exchange TEXT, cipher TEXT,
          symmetric_cnsa2 INTEGER, pq_cert INTEGER, last_probe_json TEXT);
        INSERT INTO endpoints (id, target) VALUES ('ep-old', 'tls://legacy.example.com:443');
        CREATE TABLE users (id TEXT PRIMARY KEY, created_at TEXT NOT NULL, email TEXT NOT NULL UNIQUE, name TEXT NOT NULL,
          role TEXT NOT NULL DEFAULT 'operator', password_hash TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1);
        INSERT INTO users VALUES ('usr-old', '2026-01-01', 'old@acme.test', 'Old Admin', 'admin', 'x', 1);
        CREATE TABLE sessions (token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL, created_at TEXT NOT NULL, expires_at TEXT NOT NULL);
    """)
    conn.commit()
    conn.close()

    store = PlatformStore(db)
    assert store.org_id == "default"
    assert [w["id"] for w in store.list_waivers()] == ["wvr-old"]
    assert "fp-old" in store.active_waiver_fingerprints()
    assert [e["target"] for e in store.list_endpoints()] == ["tls://legacy.example.com:443"]
    assert [(u["email"], u["role"]) for u in store.list_users()] == [("old@acme.test", "admin")]
    # Upserts keep working against the rebuilt (org_id, target) unique key
    store.record_probe("tls://legacy.example.com:443", {"verdict": "PQC_HYBRID"}, {"letter": "A"}, save_monitored=True)
    assert store.list_endpoints()[0]["last_grade"] == "A"
    # Re-opening is idempotent
    assert len(PlatformStore(db).list_waivers()) == 1


# ------------------------------------------------------------------ web: org sign-up & cross-tenant isolation
def test_signup_creates_isolated_orgs_and_blocks_cross_tenant_access(saas):
    alice, r1 = _signup(saas, "alice@acme.test", "Acme Corp")
    bob, r2 = _signup(saas, "bob@globex.test", "Globex")
    assert r1.status_code == 201 and r2.status_code == 201
    assert r1.json()["user"]["role"] == "admin" and r2.json()["user"]["role"] == "admin"
    acme, globex = r1.json()["org"], r2.json()["org"]
    assert acme["id"] != globex["id"] and acme["slug"] == "acme-corp"

    wv = alice.post("/api/v1/waivers", json={"fingerprint": "fp-acme", "reason": "HSM refresh Q3"}).json()["waiver"]
    hook = alice.post("/api/v1/webhooks", json={"name": "slack", "url": "https://hooks.slack.com/services/x"}).json()["webhook"]
    alert = saas.state.store.for_org(acme["id"]).record_alert(
        severity="high", category="drift", title="RSA reappeared")

    # Bob sees nothing of Acme's
    assert bob.get("/api/v1/waivers").json()["waivers"] == []
    assert bob.get("/api/v1/webhooks").json()["webhooks"] == []
    assert bob.get("/api/v1/alerts").json()["alerts"] == []
    assert all(e["summary"].find("fp-acme") < 0 for e in bob.get("/api/v1/activity").json()["events"])
    assert [u["email"] for u in bob.get("/api/v1/users").json()["users"]] == ["bob@globex.test"]
    # ... and cannot act on Acme's records by id
    assert bob.patch(f"/api/v1/waivers/{wv['id']}", json={"status": "approved"}).status_code == 404
    assert bob.delete(f"/api/v1/webhooks/{hook['id']}").status_code == 404
    assert bob.post(f"/api/v1/alerts/{alert['id']}/ack").status_code == 404
    alice_id = r1.json()["user"]["id"]
    assert bob.patch(f"/api/v1/users/{alice_id}", json={"role": "viewer"}).status_code == 404
    # Acme's data is intact and visible to Acme
    assert [w["id"] for w in alice.get("/api/v1/waivers").json()["waivers"]] == [wv["id"]]
    assert alice.get("/api/v1/waivers").json()["waivers"][0]["status"] == "pending"

    # Compliance posture, vendors and agility policies are per org
    assert bob.get("/api/v1/compliance").status_code == 200
    a_pols = alice.get("/api/v1/agility/policies").json()["policies"]
    b_pols = bob.get("/api/v1/agility/policies").json()["policies"]
    assert {p["name"] for p in a_pols} == {p["name"] for p in b_pols}
    rot = alice.post("/api/v1/agility/policies/pii-15y/rotate", json={})
    assert rot.status_code == 200
    a_ver = next(p for p in alice.get("/api/v1/agility/policies").json()["policies"] if p["name"] == "pii-15y")["version"]
    b_ver = next(p for p in bob.get("/api/v1/agility/policies").json()["policies"] if p["name"] == "pii-15y")["version"]
    assert a_ver == b_ver + 1

    # Last admin cannot demote themselves
    assert alice.patch(f"/api/v1/users/{alice_id}", json={"role": "viewer"}).status_code == 400

    # Anonymous callers get nothing (no open mode in SaaS)
    anon = TestClient(saas)
    assert anon.get("/api/v1/waivers").status_code == 401
    assert anon.get("/", follow_redirects=False).status_code == 302


def test_org_api_keys_env_keys_and_platform_operator(saas, monkeypatch):
    alice, r1 = _signup(saas, "alice@acme.test", "Acme")
    bob, r2 = _signup(saas, "bob@globex.test", "Globex")
    alice.post("/api/v1/waivers", json={"fingerprint": "fp-acme", "reason": "r"})

    created = alice.post("/api/v1/org/api-keys", json={"name": "ci", "role": "operator"})
    assert created.status_code == 201
    key = created.json()["api_key"]["key"]
    assert key.startswith("pqc_")
    listed = alice.get("/api/v1/org/api-keys").json()["api_keys"]
    assert listed[0]["prefix"] == key[:12] and "key" not in listed[0]
    assert bob.get("/api/v1/org/api-keys").json()["api_keys"] == []

    ci = TestClient(saas)
    hdr = {"Authorization": f"Bearer {key}"}
    who = ci.get("/api/v1/auth/whoami", headers=hdr).json()["principal"]
    assert who["auth_mode"] == "org_api_key" and who["org"]["id"] == r1.json()["org"]["id"]
    assert len(ci.get("/api/v1/waivers", headers=hdr).json()["waivers"]) == 1
    assert ci.post("/api/v1/org/api-keys", json={"name": "x"}, headers=hdr).status_code == 403  # operator < admin
    # Bob can't revoke Acme's key; Alice can
    kid = listed[0]["id"]
    assert bob.delete(f"/api/v1/org/api-keys/{kid}").status_code == 404
    assert alice.delete(f"/api/v1/org/api-keys/{kid}").status_code == 200
    assert ci.get("/api/v1/waivers", headers=hdr).status_code == 401

    # Deployment-wide env keys would cross tenants: refused in SaaS mode
    monkeypatch.setenv("PQC_WEB_API_KEY", "legacy-admin")
    assert ci.get("/api/v1/waivers", headers={"Authorization": "Bearer legacy-admin"}).status_code == 401

    # Platform operator: manages orgs, never reads tenant data
    op = {"Authorization": "Bearer platform-operator-key-123"}
    orgs = ci.get("/api/v1/platform/orgs", headers=op).json()["organizations"]
    assert {o["name"] for o in orgs} == {"Acme", "Globex"}
    assert all(set(o["settings"]) == {"trust_public"} for o in orgs)
    assert ci.get("/api/v1/waivers", headers=op).status_code == 403
    assert alice.get("/api/v1/platform/orgs").status_code == 403

    globex_id = r2.json()["org"]["id"]
    assert ci.patch(f"/api/v1/platform/orgs/{globex_id}", json={"status": "suspended"}, headers=op).status_code == 200
    assert bob.get("/api/v1/waivers").status_code == 401  # suspended org: sessions stop working
    assert ci.delete(f"/api/v1/platform/orgs/{globex_id}", headers=op).status_code == 400  # needs ?confirm=<slug>
    gone = ci.delete(f"/api/v1/platform/orgs/{globex_id}?confirm=globex", headers=op)
    assert gone.status_code == 200 and gone.json()["rows"]["memberships"] == 1
    assert len(alice.get("/api/v1/waivers").json()["waivers"]) == 1


def test_invitations_membership_and_org_switching(saas):
    alice, r1 = _signup(saas, "alice@acme.test", "Acme")
    bob, r2 = _signup(saas, "bob@globex.test", "Globex")
    alice.post("/api/v1/waivers", json={"fingerprint": "fp-acme", "reason": "r"})

    inv = alice.post("/api/v1/org/invitations", json={"email": "carol@acme.test", "role": "operator"}).json()["invitation"]
    assert "/signup?invite=inv_" in inv["accept_url"]
    _c, wrong = _signup(saas, "mallory@evil.test", invite_token=inv["token"])
    assert wrong.status_code == 400
    carol, rc = _signup(saas, "carol@acme.test", invite_token=inv["token"])
    assert rc.status_code == 201 and rc.json()["user"]["role"] == "operator"
    assert rc.json()["org"]["id"] == r1.json()["org"]["id"]
    assert len(carol.get("/api/v1/waivers").json()["waivers"]) == 1
    assert carol.get("/api/v1/org/invitations").status_code == 403
    _again, reused = _signup(saas, "carol2@acme.test", invite_token=inv["token"])
    assert reused.status_code == 400

    # Existing user joins a second org, then switches between them
    inv2 = bob.post("/api/v1/org/invitations", json={"email": "alice@acme.test", "role": "viewer"}).json()["invitation"]
    joined = alice.post("/api/v1/invitations/accept", json={"token": inv2["token"]})
    assert joined.status_code == 200 and len(joined.json()["orgs"]) == 2
    assert alice.get("/api/v1/auth/whoami").json()["principal"]["org"]["id"] == r2.json()["org"]["id"]
    assert alice.get("/api/v1/waivers").json()["waivers"] == []
    assert alice.post("/api/v1/waivers", json={"fingerprint": "x", "reason": "y"}).status_code == 403  # viewer there
    assert alice.post("/api/v1/auth/switch-org", json={"org_id": r1.json()["org"]["id"]}).status_code == 200
    assert len(alice.get("/api/v1/waivers").json()["waivers"]) == 1
    assert bob.post("/api/v1/auth/switch-org", json={"org_id": r1.json()["org"]["id"]}).status_code == 403

    # Login picks an org the user belongs to (and honours an explicit choice)
    fresh = TestClient(saas)
    lr = fresh.post("/api/v1/auth/login", json={"email": "alice@acme.test", "password": "strong-password-1",
                                                "org": r2.json()["org"]["slug"]})
    assert lr.status_code == 200 and lr.json()["org"]["id"] == r2.json()["org"]["id"] and lr.json()["user"]["role"] == "viewer"


def test_trust_center_probe_policy_scan_root_and_attestation_binding(saas, monkeypatch):
    alice, r1 = _signup(saas, "alice@acme.test", "Acme")
    bob, _r2 = _signup(saas, "bob@globex.test", "Globex")
    anon = TestClient(saas)

    # Trust Center: private by default (indistinguishable from unknown), opt-in public per org
    assert anon.get("/api/v1/trust?org=acme").status_code == 404
    assert anon.get("/api/v1/trust?org=no-such-org").status_code == 404
    assert bob.get("/api/v1/trust?org=acme").status_code == 404
    assert alice.get("/api/v1/trust?org=acme").status_code == 200
    upd = alice.patch("/api/v1/org", json={"settings": {"trust_public": True, "trust_org_name": "Acme Corporation"}})
    assert upd.status_code == 200
    pub = anon.get("/api/v1/trust?org=acme")
    assert pub.status_code == 200 and pub.json()["org_name"] == "Acme Corporation"
    assert alice.patch("/api/v1/org", json={"settings": {"bogus": 1}}).status_code == 400

    # Private / internal probing is always refused on shared egress
    monkeypatch.setenv("PQC_WEB_ALLOW_PRIVATE", "true")
    assert alice.post("/api/v1/probe", json={"target": "tls://127.0.0.1:443"}).status_code == 403
    # Per-org allowlist is enforced before any network access
    alice.patch("/api/v1/org", json={"settings": {"allowed_hosts": ["*.acme.test"]}})
    res = alice.post("/api/v1/probe", json={"target": "tls://pay.globex.test:443"})
    assert res.status_code == 403 and "organization's probe allowlist" in res.json()["error"]

    # Server-side scan of a shared mount is disabled
    monkeypatch.setenv("PQC_WEB_SCAN_ROOT", "/")
    assert alice.post("/api/v1/scan", json={"path": "/etc"}).status_code == 403

    # Signed attestations carry the tenant's own identity, whatever name the caller passes
    att = alice.post("/api/v1/attestations", json={"org_name": "Globex"})
    assert att.status_code == 201
    full = alice.get(f"/api/v1/attestations/{att.json()['attestation']['id']}").json()["attestation"]
    assert full["org_name"] == "Acme" and full["payload"]["tenant"]["org_id"] == r1.json()["org"]["id"]
    assert bob.get(f"/api/v1/attestations/{full['id']}").status_code == 404


def test_rate_limit_is_per_org_and_signup_can_be_invite_only(saas, monkeypatch):
    alice, _ = _signup(saas, "alice@acme.test", "Acme")
    bob, _ = _signup(saas, "bob@globex.test", "Globex")
    monkeypatch.setenv("PQC_ORG_RATE_LIMIT_PER_MIN", "2")
    codes = [alice.post("/api/v1/waivers", json={"fingerprint": f"f{i}", "reason": "r"}).status_code for i in range(3)]
    assert codes == [201, 201, 429]
    assert bob.post("/api/v1/waivers", json={"fingerprint": "g", "reason": "r"}).status_code == 201
    assert alice.get("/api/v1/waivers").status_code == 200  # reads are not limited

    # Brute-force protection on sign-in (per email), independent of the org write limit
    anon = TestClient(saas)
    tries = [anon.post("/api/v1/auth/login", json={"email": "alice@acme.test", "password": "wrong-pass"}).status_code
             for _ in range(11)]
    assert tries[:10] == [401] * 10 and tries[10] == 429

    monkeypatch.setenv("PQC_ALLOW_SIGNUP", "false")
    _c, r = _signup(saas, "dave@new.test", "New Co")
    assert r.status_code == 403
    monkeypatch.setenv("PQC_ORG_RATE_LIMIT_PER_MIN", "0")
    inv = alice.post("/api/v1/org/invitations", json={"email": "dave@new.test"}).json()["invitation"]
    _c2, r2 = _signup(saas, "dave@new.test", invite_token=inv["token"])
    assert r2.status_code == 201


def test_github_webhook_routes_to_org_with_its_own_secret(saas):
    import hashlib
    import hmac as _hmac

    alice, r1 = _signup(saas, "alice@acme.test", "Acme")
    anon = TestClient(saas)
    body = json.dumps({"repository": {"full_name": "acme/api"}, "sender": {"login": "dev"}}).encode()
    assert anon.post("/api/v1/integrations/github/webhook?org=acme", content=body).status_code == 404
    alice.patch("/api/v1/org", json={"settings": {"github_webhook_secret": "acme-hook-secret"}})
    assert alice.get("/api/v1/org").json()["org"]["settings"]["github_webhook_secret"] == "********"
    sig = "sha256=" + _hmac.new(b"acme-hook-secret", body, hashlib.sha256).hexdigest()
    bad = anon.post("/api/v1/integrations/github/webhook?org=acme", content=body,
                    headers={"x-hub-signature-256": "sha256=00", "x-github-event": "push"})
    assert bad.status_code == 401
    ok = anon.post("/api/v1/integrations/github/webhook?org=acme", content=body,
                   headers={"x-hub-signature-256": sig, "x-github-event": "push"})
    assert ok.status_code == 200 and ok.json()["accepted"] is True
    assert any(e["action"] == "github_push" for e in alice.get("/api/v1/activity").json()["events"])
