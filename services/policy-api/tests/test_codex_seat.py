"""CODEX_AUTH=seat: each person registers their own ChatGPT login; only the Policy API refreshes it, only the gateway reads it."""
import io
import json
import time
import urllib.error

import jwt
import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy import select
from conftest import start_session

import app.main as m
from app.models import AuditEvent, CodexSeat

client = TestClient(m.app)
KIM = {"Authorization": "Bearer dev:Kim.Dev"}
LEE = {"Authorization": "Bearer dev:Lee.Dev"}
ADMIN = {"Authorization": "Bearer dev:secops:tether-admins"}
GATEWAY = {"Authorization": "Bearer gateway-secret"}
KEY = Fernet.generate_key().decode()
WORKSPACE = "ws-company-1"


def access_token(plan="business", account=WORKSPACE, user="user-kim", ttl=10 * 86400, n=0):
    return jwt.encode({"exp": int(time.time()) + ttl, "client_id": "app_test", "n": n,
                       m.CODEX_AUTH_CLAIM: {"chatgpt_account_id": account, "chatgpt_plan_type": plan, "chatgpt_account_user_id": user}},
                      "not-checked", algorithm="HS256")


class FakeOpenAI:
    """auth.openai.com: rotates the refresh token on every refresh, like OpenAI; refuses a used one."""

    def __init__(self):
        self.calls, self.valid, self.n, self.fail, self.plan, self.ttl = [], {"rt-0"}, 0, None, "business", 10 * 86400

    def __call__(self, url, body):
        self.calls.append((url, body))
        if url.endswith("/revoke"):
            return {}
        if self.fail:
            code, err = self.fail
            raise urllib.error.HTTPError(url, code, "x", {}, io.BytesIO(json.dumps({"error": err}).encode()))
        if body["refresh_token"] not in self.valid:
            raise urllib.error.HTTPError(url, 400, "x", {}, io.BytesIO(b'{"error":{"code":"refresh_token_reused"}}'))
        self.valid.discard(body["refresh_token"]); self.n += 1; self.valid.add(f"rt-{self.n}")
        return {"access_token": access_token(plan=self.plan, ttl=self.ttl, n=self.n), "refresh_token": f"rt-{self.n}", "id_token": "id"}


@pytest.fixture(autouse=True)
def seat_install(monkeypatch):
    monkeypatch.setenv("CODEX_AUTH", "seat")
    for n in ("CONTENT_ENCRYPTION_KEYS", "CONTENT_ENCRYPTION_KEYS_FILE", "CODEX_SEAT_PLANS", "CODEX_SEAT_WORKSPACES", "CLAUDE_AUTH"):
        monkeypatch.delenv(n, raising=False)
    monkeypatch.setenv("CONTENT_ENCRYPTION_KEY", KEY)
    fake = FakeOpenAI()
    monkeypatch.setattr(m, "codex_token_post", fake)
    return fake


def register(headers=KIM, refresh="rt-0", token=None):
    return client.put("/v1/codex/seat", json={"access_token": token or access_token(), "refresh_token": refresh}, headers=headers)


def access(user="Kim.Dev", headers=GATEWAY):
    return client.post("/v1/codex/seat/access", json={"user_id": user}, headers=headers)


def session(agent="codex", headers=KIM):
    return start_session(client, {"device_id": "mac-1", "agent": agent, "repo": "git@github.com:co/repo.git"}, headers)


def events(kind):
    with m.Session() as db:
        return [(e.payload["unmapped"], e.payload["status_id"]) for e in db.scalars(select(AuditEvent).where(AuditEvent.event_type == kind))]


def stored(user="Kim.Dev"):
    with m.Session() as db:
        row = db.get(CodexSeat, user)
        return row, json.loads(m.content_keyring().decrypt(row.key_id, row.ciphertext))


def test_registering_refreshes_at_once_and_keeps_only_the_new_login(seat_install):
    r = register()
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["workspace"] == WORKSPACE and body["plan"] == "business" and body["needs_login"] is None
    assert "rt-" not in r.text and "access_token" not in body
    url, sent = seat_install.calls[0]
    assert url == "https://auth.openai.com/oauth/token"
    assert sent == {"grant_type": "refresh_token", "client_id": "app_test", "refresh_token": "rt-0"}
    row, tokens = stored()
    assert tokens["refresh_token"] == "rt-1" and b"rt-1" not in row.ciphertext  # the rotated one, encrypted at rest
    assert events("codex.seat.set")[-1][0] == {"fingerprint": body["fingerprint"], "workspace": WORKSPACE, "plan": "business", "replaced": None}
    assert client.get("/v1/codex/seat", headers=KIM).json()["registered"]


def test_a_login_openai_refuses_is_not_stored(seat_install):
    seat_install.fail = (400, {"code": "refresh_token_reused"})
    r = register()
    assert r.status_code == 422 and "refresh_token_reused" in r.json()["detail"]
    assert not client.get("/v1/codex/seat", headers=KIM).json()["registered"]


@pytest.mark.parametrize("token", ["not-a-jwt" * 3, jwt.encode({"exp": 9999999999}, "k", algorithm="HS256")])
def test_only_chatgpt_logins_are_accepted(seat_install, token):
    assert register(token=token).status_code == 422 and not seat_install.calls


def test_key_mode_refuses_registration(monkeypatch):
    monkeypatch.setenv("CODEX_AUTH", "key")
    assert register().status_code == 409


def test_codex_sessions_need_a_seat_claude_sessions_do_not():
    r = session()
    assert r.status_code == 409 and "tether codex-login" in r.json()["detail"]
    assert session("claude").status_code == 200
    fp = register().json()["fingerprint"]
    s = session()
    assert s.status_code == 200 and s.json()["codex_auth"] == "seat"
    assert "rt-" not in s.text and "access_token" not in s.text  # the sandbox side never gets the login
    create = events("session.create")[-1][0]
    assert create["codex_seat_fingerprint"] == fp and create["codex_workspace"] == WORKSPACE
    assert session(headers=LEE).status_code == 409


def test_only_the_gateway_reads_the_access_token(seat_install):
    register()
    for h in (KIM, ADMIN, {"Authorization": "Bearer orchestrator-secret"}):
        assert access(headers=h).status_code in (401, 403)
    r = access()
    assert r.status_code == 200
    assert m.codex_claims(r.json()["access_token"])["n"] == 1 and r.json()["account_id"] == WORKSPACE
    assert len(seat_install.calls) == 1  # still fresh: no refresh
    assert access("Lee.Dev").status_code == 409


def test_refreshes_before_expiry_and_keeps_the_rotated_token(seat_install):
    seat_install.ttl = 60  # every token OpenAI issues is about to expire
    register()
    assert m.codex_claims(access().json()["access_token"])["n"] == 2
    assert m.codex_claims(access().json()["access_token"])["n"] == 3
    assert [c[1]["refresh_token"] for c in seat_install.calls] == ["rt-0", "rt-1", "rt-2"]
    assert stored()[1]["refresh_token"] == "rt-3"
    assert [e[1] for e in events("codex.seat.refresh")] == [1, 1]


def test_a_refused_refresh_asks_for_a_new_login(seat_install):
    seat_install.ttl = 60
    register()
    seat_install.fail = (401, "invalid_grant")
    r = access()
    assert r.status_code == 409 and "tether codex-login" in r.json()["detail"]
    assert events("codex.seat.refresh")[-1][1] == 2  # failure on record
    assert stored()[0].broken == "invalid_grant"
    assert session().status_code == 409
    n = len(seat_install.calls); assert access().status_code == 409 and len(seat_install.calls) == n  # no more tries
    seat_install.fail = None; seat_install.ttl = 86400; seat_install.valid.add("rt-new")
    assert register(refresh="rt-new").json()["needs_login"] is None and access().status_code == 200


def test_openai_unreachable_is_not_a_broken_login(seat_install):
    seat_install.ttl = 60
    register()
    seat_install.fail = (503, "server_error")
    assert access().status_code == 502 and stored()[0].broken is None


def test_plan_and_workspace_rules(monkeypatch, seat_install):
    monkeypatch.setenv("CODEX_SEAT_PLANS", "business,enterprise")
    seat_install.plan = "plus"
    r = register()
    assert r.status_code == 403 and "plus" in r.json()["detail"]
    monkeypatch.setenv("CODEX_SEAT_PLANS", "")
    monkeypatch.setenv("CODEX_SEAT_WORKSPACES", "ws-other")
    seat_install.valid.add("rt-x")
    assert register(refresh="rt-x").status_code == 403
    monkeypatch.setenv("CODEX_SEAT_WORKSPACES", f"ws-other,{WORKSPACE}")
    seat_install.valid.add("rt-y")
    assert register(refresh="rt-y").status_code == 200
    # Rules apply on every use too, e.g. after the install narrows them.
    monkeypatch.setenv("CODEX_SEAT_WORKSPACES", "ws-other")
    assert access().status_code == 403 and session().status_code == 403


def test_delete_revokes_at_openai_and_admins_see_and_remove_seats(seat_install):
    register(); register(LEE, refresh="rt-1")
    seats = client.get("/v1/admin/codex/seats", headers=ADMIN).json()["seats"]
    assert {s["user_id"] for s in seats} == {"Kim.Dev", "Lee.Dev"} and "rt-" not in str(seats)
    assert client.get("/v1/admin/codex/seats", headers=KIM).status_code == 403
    assert client.delete("/v1/admin/codex/seats/Lee.Dev", headers=ADMIN).status_code == 422  # reason required
    r = client.delete("/v1/admin/codex/seats/Lee.Dev", params={"reason": "left the company"}, headers=ADMIN)
    assert r.json() == {"deleted": True, "user_id": "Lee.Dev", "revoked_at_openai": True}
    url, body = seat_install.calls[-1]
    assert url.endswith("/oauth/revoke") and body["token"] == "rt-2" and body["token_type_hint"] == "refresh_token"
    assert events("codex.seat.delete")[-1][0]["reason"] == "left the company"
    assert client.delete("/v1/codex/seat", headers=KIM).json()["deleted"]
    assert access().status_code == 409


def test_codex_seats_count_as_key_usage_and_move_with_rekey(monkeypatch):
    register()
    with m.Session() as db:
        old = db.get(CodexSeat, "Kim.Dev").key_id
        assert m.content_key_usage(db).get(old) == 1
    new = Fernet.generate_key().decode()
    monkeypatch.delenv("CONTENT_ENCRYPTION_KEY")
    monkeypatch.setenv("CONTENT_ENCRYPTION_KEYS", f"k2:{new},{old}:{KEY}")
    m.rekey_contents(m.REKEY_ACTOR, trigger="test")
    row, tokens = stored()
    assert row.key_id == "k2" and tokens["refresh_token"] == "rt-1"
