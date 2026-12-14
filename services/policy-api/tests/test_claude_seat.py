"""CLAUDE_AUTH=seat: each person registers their own Claude seat token; claude sessions carry it to the orchestrator."""
import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from sqlalchemy import select
from conftest import ORCHESTRATOR, start_session

import app.main as m
from app.models import AuditEvent, ClaudeSeatToken

client = TestClient(m.app)
KIM = {"Authorization": "Bearer dev:Kim.Dev"}
LEE = {"Authorization": "Bearer dev:Lee.Dev"}
ADMIN = {"Authorization": "Bearer dev:secops:tether-admins"}
SEAT = "sk-ant-oat01-" + "k" * 40
KEY = Fernet.generate_key().decode()


@pytest.fixture(autouse=True)
def seat_install(monkeypatch):
    monkeypatch.setenv("CLAUDE_AUTH", "seat")
    for n in ("CONTENT_ENCRYPTION_KEYS", "CONTENT_ENCRYPTION_KEYS_FILE"):
        monkeypatch.delenv(n, raising=False)
    monkeypatch.setenv("CONTENT_ENCRYPTION_KEY", KEY)


def register(token=SEAT, headers=KIM):
    return client.put("/v1/claude/seat-token", json={"token": token}, headers=headers)


def session(agent="claude", headers=KIM):
    return start_session(client, {"device_id": "mac-1", "agent": agent, "repo": "git@github.com:co/repo.git"}, headers)


def events(kind):
    with m.Session() as db:
        return [e.payload["unmapped"] for e in db.scalars(select(AuditEvent).where(AuditEvent.event_type == kind))]


def test_registered_seat_goes_only_to_the_orchestrator():
    r = register()
    assert r.status_code == 200 and r.json()["user_id"] == "Kim.Dev" and SEAT not in r.text
    with m.Session() as db:
        row = db.get(ClaudeSeatToken, "Kim.Dev")
        assert SEAT.encode() not in row.ciphertext  # encrypted at rest
    s = session()
    assert s.status_code == 200, s.text
    assert s.json()["claude_seat_token"] == SEAT and s.json()["claude_auth"] == "seat"
    fp = r.json()["fingerprint"]
    assert events("session.create")[-1]["seat_token_fingerprint"] == fp
    assert events("claude.seat_token.set")[-1] == {"fingerprint": fp, "replaced": None}
    me = client.get("/v1/claude/seat-token", headers=KIM).json()
    assert me["registered"] and me["fingerprint"] == fp and SEAT not in str(me)


def test_claude_session_without_a_seat_is_refused_but_codex_is_not():
    r = session()
    assert r.status_code == 409 and "tether claude-token" in r.json()["detail"]
    r = session("codex")
    assert r.status_code == 200 and "claude_seat_token" not in r.json()


def test_seats_are_per_person():
    register()
    assert session(headers=LEE).status_code == 409


@pytest.mark.parametrize("token", ["sk-ant-api03-" + "a" * 40, "ast_" + "a" * 40, "sk-ant-oat01-short", "sk-ant-oat01-" + "a" * 30 + " x"])
def test_only_seat_tokens_are_accepted(token):
    assert register(token).status_code == 422


def test_replace_and_delete():
    register(); new = "sk-ant-oat01-" + "n" * 40
    assert register(new).json()["fingerprint"] != events("claude.seat_token.set")[0]["fingerprint"]
    assert events("claude.seat_token.set")[-1]["replaced"] == events("claude.seat_token.set")[0]["fingerprint"]
    assert session().json()["claude_seat_token"] == new
    assert client.delete("/v1/claude/seat-token", headers=KIM).status_code == 200
    assert session().status_code == 409


def test_admin_lists_and_removes_without_seeing_tokens():
    register()
    listed = client.get("/v1/admin/claude/seat-tokens", headers=ADMIN)
    assert listed.status_code == 200 and [t["user_id"] for t in listed.json()["tokens"]] == ["Kim.Dev"] and SEAT not in listed.text
    assert client.get("/v1/admin/claude/seat-tokens", headers=KIM).status_code == 403
    assert client.delete("/v1/admin/claude/seat-tokens/Kim.Dev", headers=ADMIN).status_code == 422  # reason required
    r = client.delete("/v1/admin/claude/seat-tokens/Kim.Dev", params={"reason": "left the company"}, headers=ADMIN)
    assert r.status_code == 200 and events("claude.seat_token.delete")[-1]["reason"] == "left the company"
    assert session().status_code == 409


def test_key_mode_refuses_registration_and_needs_no_seat(monkeypatch):
    monkeypatch.setenv("CLAUDE_AUTH", "key")
    assert register().status_code == 409
    r = session()
    assert r.status_code == 200 and r.json()["claude_auth"] == "key" and "claude_seat_token" not in r.json()


def test_rekey_moves_seat_tokens_and_counts_them(monkeypatch):
    register()
    new = Fernet.generate_key().decode()
    monkeypatch.delenv("CONTENT_ENCRYPTION_KEY")
    monkeypatch.setenv("CONTENT_ENCRYPTION_KEYS", f"next:{new},default:{KEY}")
    keys = client.get("/v1/admin/audit/content/keys", headers=ADMIN).json()
    assert keys["rows_by_key"] == {"default": 1} and keys["removable"] == []  # the seat still needs the old key
    r = client.post("/v1/admin/audit/content/rekey", headers=ADMIN).json()
    assert r["rekeyed"] == 1 and r["remaining"] == {"next": 1}
    monkeypatch.setenv("CONTENT_ENCRYPTION_KEYS", f"next:{new}")
    assert session().json()["claude_seat_token"] == SEAT
