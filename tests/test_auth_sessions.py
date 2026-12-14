"""Browser Sign Up / Sign In / Session Cookie / Team RBAC Role Management tests."""
from __future__ import annotations

from starlette.testclient import TestClient

from src.web import app as web_mod


def _clean_auth_env(monkeypatch):
    for k in (
        "PQC_WEB_API_KEY",
        "PQC_RBAC_KEYS",
        "PQC_OIDC_JWKS_URL",
        "PQC_OIDC_PUBLIC_KEY_PEM",
        "PQC_AUTH_REQUIRED",
        "PQC_ALLOW_SIGNUP",
        "PQC_DEFAULT_SIGNUP_ROLE",
    ):
        monkeypatch.delenv(k, raising=False)


def test_signup_bootstrap_admin_session_rbac_and_logout(tmp_path, monkeypatch):
    _clean_auth_env(monkeypatch)
    app = web_mod.create_app(db_path=tmp_path / "auth.db")

    # Fresh instance: /login and /signup render cleanly (100% air-gap, first-run banner)
    anon = TestClient(app)
    lp = anon.get("/login")
    assert lp.status_code == 200
    assert "First-time workspace setup" in lp.text
    assert "cdn.jsdelivr" not in lp.text
    assert anon.get("/signup").status_code == 200

    # 1. First user signs up -> automatically becomes admin & receives HttpOnly pqc_session cookie
    admin_client = TestClient(app)
    su1 = admin_client.post("/api/v1/auth/signup", json={
        "name": "Alice CISO",
        "email": "alice@acme.test",
        "password": "strong-password-1",
    })
    assert su1.status_code == 201
    assert su1.json()["user"]["role"] == "admin"
    assert "password_hash" not in su1.json()["user"]
    assert "pqc_session" in admin_client.cookies

    who = admin_client.get("/api/v1/auth/whoami")
    assert who.status_code == 200
    assert who.json()["principal"]["role"] == "admin"
    assert who.json()["principal"]["auth_mode"] == "session"
    assert who.json()["principal"]["email"] == "alice@acme.test"

    # 2. Now that a user exists, unauthenticated requests are locked down!
    unauth = TestClient(app)
    redir = unauth.get("/", follow_redirects=False)
    assert redir.status_code == 302
    assert redir.headers["location"] == "/login"
    assert unauth.get("/api/v1/compliance").status_code == 401

    # 3. Second user signs up -> defaults to 'operator' (cannot approve waivers or manage users)
    op_client = TestClient(app)
    su2 = op_client.post("/api/v1/auth/signup", json={
        "name": "Bob Dev",
        "email": "bob@acme.test",
        "password": "strong-password-2",
    })
    assert su2.status_code == 201
    bob = su2.json()["user"]
    assert bob["role"] == "operator"

    # Operator can submit a pending waiver, CANNOT approve it or list users
    w = op_client.post("/api/v1/waivers", json={"fingerprint": "fp-bob", "reason": "vendor sdk"})
    assert w.status_code == 201
    wid = w.json()["waiver"]["id"]
    assert op_client.patch(f"/api/v1/waivers/{wid}", json={"status": "approved"}).status_code == 403
    assert op_client.get("/api/v1/users").status_code == 403

    # 4. Admin lists users & promotes Bob to 'approver' -> Bob can now approve waivers!
    users = admin_client.get("/api/v1/users").json()["users"]
    assert len(users) == 2
    prom = admin_client.patch(f"/api/v1/users/{bob['id']}", json={"role": "approver"})
    assert prom.status_code == 200
    assert prom.json()["user"]["role"] == "approver"

    assert op_client.patch(f"/api/v1/waivers/{wid}", json={"status": "approved"}).status_code == 200

    # 5. Wrong password rejected with 401; valid login works
    login_client = TestClient(app)
    assert login_client.post("/api/v1/auth/login", json={"email": "bob@acme.test", "password": "wrong"}).status_code == 401
    ok_login = login_client.post("/api/v1/auth/login", json={"email": "bob@acme.test", "password": "strong-password-2"})
    assert ok_login.status_code == 200
    assert login_client.get("/api/v1/auth/whoami").json()["principal"]["role"] == "approver"

    # 6. Logout revokes session in SQLite so reusing the old cookie fails with 401
    old_cookie = login_client.cookies.get("pqc_session")
    assert login_client.post("/api/v1/auth/logout").status_code == 200
    assert login_client.get("/api/v1/compliance").status_code == 401
    reused = TestClient(app, cookies={"pqc_session": old_cookie})
    assert reused.get("/api/v1/compliance").status_code == 401

    # 7. Disabling self-service signup blocks new accounts with 403
    monkeypatch.setenv("PQC_ALLOW_SIGNUP", "false")
    blocked = TestClient(app).post("/api/v1/auth/signup", json={
        "name": "Eve", "email": "eve@acme.test", "password": "strong-password-3"
    })
    assert blocked.status_code == 403


def test_browser_token_login_with_rbac_key(tmp_path, monkeypatch):
    _clean_auth_env(monkeypatch)
    monkeypatch.setenv("PQC_RBAC_KEYS", "my-approver-key:approver:ciso@acme.test")
    app = web_mod.create_app(db_path=tmp_path / "tok.db")
    client = TestClient(app)

    assert client.get("/", follow_redirects=False).status_code == 302
    assert client.post("/api/v1/auth/token-login", json={"token": "bad-key"}).status_code == 401

    ok = client.post("/api/v1/auth/token-login", json={"token": "my-approver-key"})
    assert ok.status_code == 200
    assert ok.json()["principal"]["role"] == "approver"
    assert client.get("/").status_code == 200
    assert client.get("/api/v1/auth/whoami").json()["principal"]["role"] == "approver"
