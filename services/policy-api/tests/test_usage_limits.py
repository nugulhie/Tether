"""Daily model limits per person (ADR 0002, B2): reservations by the LLM gateway, tokens from llm.request."""
import copy
from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient
from conftest import BASE, start_session

import app.main as m
from app import usage

client = TestClient(m.app)
KIM = {"Authorization": "Bearer dev:Kim.Dev"}
LEE = {"Authorization": "Bearer dev:Lee.Dev"}
ADMIN = {"Authorization": "Bearer dev:secops:tether-admins"}
GATEWAY = {"Authorization": "Bearer gateway-secret"}


def session(headers=KIM):
    r = start_session(client, {"device_id": "mac-1", "agent": "claude", "repo": "git@github.com:co/repo.git"}, headers)
    assert r.status_code == 200, r.text
    return r.json()


def limited(publish, **limits):
    llm = {**copy.deepcopy(BASE["llm"]), "daily_limits": limits}
    publish(version=BASE["version"] + 1, llm=llm)


def reserve(s, provider="anthropic", headers=GATEWAY):
    return client.post("/v1/llm/usage/reserve", json={"session_id": s["session_id"], "user_id": s["user_id"], "provider": provider}, headers=headers)


def finished(s, tokens, provider="anthropic"):
    r = client.post("/v1/audit/events", headers=GATEWAY, json={
        "event_type": "llm.request", "session_id": s["session_id"], "user_id": s["user_id"],
        "data": {"provider": provider, "status": 200, "usage": tokens}})
    assert r.status_code == 200, r.text


def test_request_limit_counts_every_provider(publish):
    limited(publish, requests=3)
    s = session()
    for provider in ("anthropic", "openai", "local"):
        assert reserve(s, provider).status_code == 200
    r = reserve(s, "anthropic")
    assert r.status_code == 429
    assert r.json()["detail"]["limit"] == "requests" and int(r.headers["retry-after"]) >= 1


def test_limits_are_per_person(publish):
    limited(publish, requests=1)
    kim, lee = session(KIM), session(LEE)
    assert reserve(kim).status_code == 200 and reserve(kim).status_code == 429
    assert reserve(lee).status_code == 200


def test_limits_hold_across_sessions(publish):
    limited(publish, requests=2)
    assert reserve(session()).status_code == 200 and reserve(session()).status_code == 200
    assert reserve(session()).status_code == 429


def test_token_limit_from_finished_requests(publish):
    limited(publish, tokens=1000)
    s = session()
    assert reserve(s).status_code == 200
    # Anthropic reports cache tokens apart from input_tokens; all of them count. total_tokens repeats the others.
    finished(s, {"input_tokens": 400, "output_tokens": 300, "cache_read_input_tokens": 200, "total_tokens": 900})
    assert reserve(s).status_code == 200  # 900 used: one more request may still start
    finished(s, {"prompt_tokens": 50, "completion_tokens": 60})
    r = reserve(s)
    assert r.status_code == 429 and r.json()["detail"]["limit"] == "tokens"


def test_provider_limit_leaves_other_providers(publish):
    limited(publish, anthropic={"tokens": 100})
    s = session()
    assert reserve(s, "anthropic").status_code == 200
    finished(s, {"input_tokens": 80, "output_tokens": 40}, "anthropic")
    r = reserve(s, "anthropic")
    assert r.status_code == 429 and r.json()["detail"]["limit"] == "anthropic.tokens"
    assert reserve(s, "local").status_code == 200


def test_no_limits_still_counts():
    s = session()
    for _ in range(5):
        assert reserve(s).status_code == 200
    finished(s, {"input_tokens": 7, "output_tokens": 3})
    r = client.get("/v1/admin/llm/usage", headers=ADMIN).json()
    assert r["users"] == [{"user_id": "Kim.Dev", "day": r["day"], "requests": 5, "tokens": 10,
                           "providers": {"anthropic": {"requests": 5, "tokens": 10}}}]


def test_reserve_only_for_gateway_and_own_session():
    s = session()
    for h in (KIM, ADMIN, {"Authorization": "Bearer siem-secret"}, {"Authorization": f"Bearer {s['session_token']}"}):
        assert reserve(s, headers=h).status_code == 403
    other = client.post("/v1/llm/usage/reserve", json={"session_id": s["session_id"], "user_id": "Lee.Dev", "provider": "anthropic"}, headers=GATEWAY)
    assert other.status_code == 404
    assert reserve(s, "gemini").status_code == 422


def test_superseded_policy_refused(publish):
    s = session()
    limited(publish, requests=10)
    assert reserve(s).status_code == 401


def test_bad_usage_is_ignored():
    s = session()
    reserve(s)
    finished(s, {"input_tokens": -5, "output_tokens": True, "cache_read_input_tokens": "9"})
    finished(s, "lots")
    assert client.get("/v1/llm/usage", headers=KIM).json()["tokens"] == 0


def test_user_sees_own_usage_only():
    kim, lee = session(KIM), session(LEE)
    reserve(kim); reserve(kim); reserve(lee)
    mine = client.get("/v1/llm/usage", headers=KIM).json()
    assert (mine["user_id"], mine["requests"]) == ("Kim.Dev", 2)
    assert client.get("/v1/admin/llm/usage", headers=KIM).status_code == 403
    only = client.get("/v1/admin/llm/usage", params={"user_id": "Lee.Dev"}, headers=ADMIN).json()
    assert [u["user_id"] for u in only["users"]] == ["Lee.Dev"]


def test_day_follows_usage_timezone(monkeypatch):
    at = datetime(2026, 12, 10, 16, 30, tzinfo=timezone.utc)
    assert usage.today(at) == "2026-12-10"
    monkeypatch.setenv("USAGE_TIMEZONE", "Asia/Seoul")
    assert usage.today(at) == "2026-12-11"  # 01:30 in Seoul
    assert usage.seconds_to_midnight(at) == 22 * 3600 + 30 * 60 + 1


def test_days_are_kept_apart(publish, monkeypatch):
    limited(publish, requests=1)
    s = session()
    monkeypatch.setattr(usage, "today", lambda at=None: "2026-12-10")
    assert reserve(s).status_code == 200 and reserve(s).status_code == 429
    monkeypatch.setattr(usage, "today", lambda at=None: "2026-12-11")
    assert reserve(s).status_code == 200


@pytest.mark.parametrize("day", ["2026-1-1", "today", "2026-12-10x"])
def test_admin_day_must_be_a_date(day):
    assert client.get("/v1/admin/llm/usage", params={"day": day}, headers=ADMIN).status_code == 422


def test_admin_report_table():
    kim, lee = session(KIM), session(LEE)
    reserve(kim); reserve(kim, "local"); reserve(lee)
    finished(kim, {"input_tokens": 1500, "output_tokens": 500})
    with m.Session() as db:
        text = usage.report(db, usage.today())
    lines = text.splitlines()
    assert lines[2].split()[:3] == ["Kim.Dev", "2", "2,000"] and "anthropic 1/2,000, local 1/0" in lines[2]
    assert lines[3].split()[:3] == ["Lee.Dev", "1", "0"]
    with m.Session() as db:
        assert "(no model requests)" in usage.report(db, "2001-01-01")
