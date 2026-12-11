"""Web admin console (ADR 0002, B1): device sign-in for the browser, the read APIs it uses, and its files."""
import io
import json
import time
import urllib.error

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
from conftest import start_session

import app.auth as auth
import app.main as m
from app import webauth

client = TestClient(m.app)
KIM = {"Authorization": "Bearer dev:Kim.Dev"}
ADMIN = {"Authorization": "Bearer dev:secops:tether-admins"}
GATEWAY = {"Authorization": "Bearer gateway-secret"}


def session(headers=KIM, **body):
    r = start_session(client, {"device_id": "mac-1", "agent": "claude", "repo": "git@github.com:co/repo.git", **body}, headers)
    assert r.status_code == 200, r.text
    return r.json()


# --- device sign-in (AUTH_MODE=oidc) ---------------------------------------------------

KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


class FakeIdP:
    """The IdP's device endpoints, as urllib sees them."""

    def __init__(self):
        self.calls, self.pending = [], 1
        self.claims = {"email": "lee@company.com", "hd": "company.com", "email_verified": True}

    def id_token(self):
        now = int(time.time())
        return jwt.encode({"iss": "https://accounts.google.com", "aud": "tether-app", "iat": now, "exp": now + 3600, **self.claims}, KEY, algorithm="RS256")

    def open(self, req, timeout=None):
        form = dict(x.split("=", 1) for x in req.data.decode().split("&"))
        self.calls.append((req.full_url, form))
        if req.full_url.endswith("/device/code"):
            return self.reply(200, {"device_code": "DC-1", "user_code": "ABCD-EFGH", "verification_url": "https://www.google.com/device",
                                    "expires_in": 1800, "interval": 5})
        if form.get("device_code") != "DC-1":
            return self.reply(400, {"error": "invalid_grant"})
        if self.pending:
            self.pending -= 1
            return self.reply(428, {"error": "authorization_pending"})
        return self.reply(200, {"id_token": self.id_token(), "access_token": "at", "expires_in": 3599})

    def reply(self, status, body):
        data = io.BytesIO(json.dumps(body).encode())
        if status != 200:
            raise urllib.error.HTTPError("https://oauth2.googleapis.com", status, "x", {}, data)
        r = io.BufferedReader(data)
        r.status = 200
        return r


@pytest.fixture
def idp(monkeypatch):
    monkeypatch.setenv("AUTH_MODE", "oidc")
    monkeypatch.setenv("OIDC_ISSUER", "https://accounts.google.com")
    monkeypatch.setenv("OIDC_AUDIENCE", "tether-app")
    monkeypatch.setenv("OIDC_CLIENT_SECRET", "GOCSPX-app")
    monkeypatch.setenv("OIDC_HOSTED_DOMAINS", "company.com")
    monkeypatch.setenv("OIDC_JWKS_URL", "https://www.googleapis.com/oauth2/v3/certs")
    monkeypatch.setenv("ADMIN_USERS", "lee@company.com")
    monkeypatch.setattr(auth, "_discovery", lambda issuer: {"device_authorization_endpoint": "https://oauth2.googleapis.com/device/code",
                                                            "token_endpoint": "https://oauth2.googleapis.com/token"})
    pub = KEY.public_key()
    monkeypatch.setattr(auth, "_jwks", lambda url: type("J", (), {"get_signing_key_from_jwt": lambda self, t: type("K", (), {"key": pub})()})())
    fake = FakeIdP()
    monkeypatch.setattr(webauth, "opener", fake)
    return fake


def test_device_sign_in_end_to_end(idp):
    assert client.get("/v1/auth/config").json()["mode"] == "oidc"
    a = client.post("/v1/auth/device/start").json()
    assert (a["user_code"], a["verification_uri"], a["interval"]) == ("ABCD-EFGH", "https://www.google.com/device", 5)
    assert idp.calls[0][1] == {"client_id": "tether-app", "scope": "openid+email+profile"}  # no secret sent to the device endpoint
    r = client.post("/v1/auth/device/token", json={"device_code": a["device_code"]})
    assert r.status_code == 428 and r.json()["detail"] == "authorization_pending"
    r = client.post("/v1/auth/device/token", json={"device_code": a["device_code"]})
    assert r.status_code == 200, r.text
    t = r.json()
    assert (t["user_id"], t["admin"]) == ("lee@company.com", True)
    assert idp.calls[-1][1]["client_secret"] == "GOCSPX-app"
    me = client.get("/v1/auth/whoami", headers={"Authorization": f"Bearer {t['token']}"}).json()
    assert me["user_id"] == "lee@company.com" and me["admin"] is True
    with m.Session() as db:
        ev = [e.payload for e in db.query(m.AuditEvent).filter_by(event_type="auth.token.issue")][-1]
    assert ev["unmapped"]["client"] == "web-console" and ev["actor"]["user"]["uid"] == "lee@company.com"


@pytest.mark.parametrize("claims", [{"hd": "other.com"}, {"email_verified": False}])
def test_device_sign_in_checks_the_token_like_every_call(idp, claims):
    idp.pending = 0
    idp.claims.update(claims)
    assert client.post("/v1/auth/device/token", json={"device_code": "DC-1"}).status_code == 401


def test_device_sign_in_refusals(idp):
    assert client.post("/v1/auth/device/token", json={"device_code": "stolen"}).status_code == 401
    assert client.post("/v1/auth/device/token", json={}).status_code == 422


def test_device_sign_in_only_with_oidc(monkeypatch):
    monkeypatch.setenv("AUTH_MODE", "mtls")
    assert client.post("/v1/auth/device/start").status_code == 404
    assert client.post("/v1/auth/device/token", json={"device_code": "x"}).status_code == 404


def test_idp_without_device_sign_in(idp, monkeypatch):
    monkeypatch.setattr(auth, "_discovery", lambda issuer: {"token_endpoint": "https://idp/token"})
    assert client.post("/v1/auth/device/start").status_code == 501


def test_non_admin_signs_in_but_is_told_so(idp, monkeypatch):
    monkeypatch.setenv("ADMIN_USERS", "")
    idp.pending = 0
    t = client.post("/v1/auth/device/token", json={"device_code": "DC-1"}).json()
    assert t["admin"] is False
    assert client.get("/v1/admin/overview", headers={"Authorization": f"Bearer {t['token']}"}).status_code == 403


# --- the read APIs the console uses ---------------------------------------------------

def test_admin_only():
    for path in ("/v1/admin/overview", "/v1/admin/sessions", "/v1/admin/audit/events"):
        assert client.get(path, headers=KIM).status_code == 403, path
        assert client.get(path, headers=GATEWAY).status_code == 403, path
        assert client.get(path).status_code == 401, path


def test_overview():
    session(); session(KIM, repo="git@github.com:co/other.git")
    r = client.post("/v1/agent/jobs", headers=KIM, json={"name": "nightly", "repo": "https://github.com/co/repo.git", "model": "company-coder-32b",
                                                         "task": "summarize", "max_runtime_seconds": 600})
    assert r.status_code == 200, r.text
    o = client.get("/v1/admin/overview", headers=ADMIN).json()
    assert (o["sessions_active"], o["jobs_pending"], o["bypasses"], o["holds_open"]) == (2, 1, [], 0)
    assert o["bundle"]["serial"] >= 1 and o["policies"] and o["policies"][0]["id"]
    assert set(o["audit_chain"]) == {"ok", "checked", "events"} and o["usage_today"]


def test_sessions_lists_only_unrevoked():
    a, b = session(), session({"Authorization": "Bearer dev:Lee.Dev"})
    client.post("/v1/admin/sessions/revoke", headers=ADMIN, json={"session_id": a["session_id"], "reason": "INC-1"})
    rows = client.get("/v1/admin/sessions", headers=ADMIN).json()["sessions"]
    assert [r["session_id"] for r in rows] == [b["session_id"]] and rows[0]["user_id"] == "Lee.Dev"
    assert client.get("/v1/admin/sessions", params={"user_id": "Kim.Dev"}, headers=ADMIN).json()["sessions"] == []


def test_audit_events_newest_first_with_filters_and_paging():
    for _ in range(3):
        session()
    session({"Authorization": "Bearer dev:Lee.Dev"})
    page = client.get("/v1/admin/audit/events", params={"limit": 2}, headers=ADMIN).json()
    ids = [e["id"] for e in page["events"]]
    assert ids == sorted(ids, reverse=True) and page["next_before_id"] == ids[-1]
    rest = client.get("/v1/admin/audit/events", params={"limit": 500, "before_id": page["next_before_id"]}, headers=ADMIN).json()
    assert all(e["id"] < ids[-1] for e in rest["events"]) and rest["next_before_id"] is None
    kim = client.get("/v1/admin/audit/events", params={"event_type": "session.create", "user_id": "Kim.Dev"}, headers=ADMIN).json()["events"]
    assert len(kim) == 3 and {e["user_id"] for e in kim} == {"Kim.Dev"} and all(e["hash"] for e in kim)
    assert kim[0]["data"]["repo"] == "git@github.com:co/repo.git"


def test_audit_paging_continues_past_a_page_without_matches():
    session({"Authorization": "Bearer dev:Lee.Dev"})
    for _ in range(3):
        session()
    r = client.get("/v1/admin/audit/events", params={"limit": 2, "user_id": "Lee.Dev"}, headers=ADMIN).json()
    assert r["events"] == [] and r["next_before_id"]


# --- the console's files ---------------------------------------------------------------

def test_console_files_with_a_strict_policy():
    r = client.get("/admin", follow_redirects=False)
    assert r.status_code == 308 and r.headers["location"] == "/admin/"
    page = client.get("/admin/")
    assert page.status_code == 200 and page.headers["content-type"].startswith("text/html")
    csp = page.headers["content-security-policy"]
    assert "script-src 'self'" in csp and "frame-ancestors 'none'" in csp and "unsafe-inline" not in csp
    assert page.headers["x-frame-options"] == "DENY"
    assert '<script src="console.js"' in page.text and "<script>" not in page.text
    js = client.get("/admin/console.js")
    assert js.headers["content-type"].startswith("text/javascript") and "innerHTML" not in js.text
    assert client.get("/admin/console.css").status_code == 200


def test_console_fonts_are_its_own():
    # The catalog's faces ship with the console: nothing is loaded from outside the server.
    css = client.get("/admin/fonts.css").text
    assert "https://" not in css and "fonts/" in css
    name = css.split("url(fonts/")[1].split(")")[0]
    r = client.get(f"/admin/fonts/{name}")
    assert r.status_code == 200 and r.headers["content-type"] == "font/woff2" and "immutable" in r.headers["cache-control"]
    assert "font-src 'self'" in client.get("/admin/").headers["content-security-policy"]
    assert client.get("/admin/fonts/OFL-jetbrainsmono.txt").status_code == 404


@pytest.mark.parametrize("path", ["/admin/fonts/../main.py", "/admin/fonts/x.woff2", "/admin/fonts/", "/admin/../main.py", "/admin/console/../../app/main.py", "/admin/secrets.env", "/admin/%2e%2e/main.py"])
def test_console_serves_nothing_else(path):
    assert client.get(path).status_code == 404
