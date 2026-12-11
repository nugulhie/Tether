"""Prometheus metrics (GET /v1/metrics) and the chain-head anchors for the SIEM (ADR 0002, B5)."""
import json
import logging
import os
import re

import pytest
from fastapi.testclient import TestClient
from conftest import start_session

import app.main as m
from app import metrics

client = TestClient(m.app)
GATEWAY = {"Authorization": "Bearer gateway-secret"}
SIEM = {"Authorization": "Bearer siem-secret"}
METRICS = {"Authorization": "Bearer metrics-secret"}
USER = {"Authorization": "Bearer dev:kim"}
ADMIN = {"Authorization": "Bearer dev:secops:tether-admins"}


@pytest.fixture(autouse=True)
def fresh_counters(monkeypatch):
    monkeypatch.setenv("METRICS_TOKEN", "metrics-secret")
    metrics.reset()
    yield
    metrics.reset()


def scrape(headers=METRICS):
    r = client.get("/v1/metrics", headers=headers)
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/plain; version=0.0.4")
    return r.text


def value(text, name, **labels):
    want = ",".join(f'{k}="{v}"' for k, v in sorted(labels.items()))
    for line in text.splitlines():
        if line.startswith(f"{name}{{{want}}} " if want else f"{name} "):
            return float(line.rsplit(" ", 1)[1])
    return None


def gateway_event(event_type, success=True, **data):
    r = client.post("/v1/audit/events", headers=GATEWAY,
                    json={"event_type": event_type, "user_id": "kim", "success": success, "data": data})
    assert r.status_code == 200, r.text


def test_only_the_metrics_and_siem_tokens_may_scrape():
    for h in (USER, ADMIN, GATEWAY, {}):
        assert client.get("/v1/metrics", headers=h).status_code in (401, 403)
    scrape(METRICS)
    scrape(SIEM)


def test_every_line_is_prometheus_text_format():
    gateway_event("llm.request", provider="anthropic", status=200, usage={"input_tokens": 3}, duration_ms=1500)
    sample = re.compile(r'^[a-zA-Z_:][a-zA-Z0-9_:]*(\{([a-zA-Z_][a-zA-Z0-9_]*="[^"\\\n]*",?)*\})? -?[0-9.eE+]+$|^[a-z_]+ NaN$')
    for line in scrape().splitlines():
        assert line.startswith(("# HELP ", "# TYPE ")) or sample.match(line), line


def test_model_requests_tokens_and_durations_are_counted():
    gateway_event("llm.request", provider="anthropic", status=200, duration_ms=1500,
                  usage={"input_tokens": 100, "output_tokens": 20, "bogus": 5}, content_stored=True)
    gateway_event("llm.request", success=False, provider="anthropic", status=529, duration_ms=200, usage={}, content_stored=False)
    gateway_event("llm.request", provider="local", status=200, duration_ms=40000, usage={"prompt_tokens": 7})
    t = scrape()
    assert value(t, "tether_llm_requests_total", provider="anthropic", status="2xx") == 1
    assert value(t, "tether_llm_requests_total", provider="anthropic", status="5xx") == 1
    assert value(t, "tether_llm_tokens_total", kind="input_tokens", provider="anthropic") == 100
    assert value(t, "tether_llm_tokens_total", kind="prompt_tokens", provider="local") == 7
    assert "bogus" not in t
    assert value(t, "tether_llm_content_store_failures_total", provider="anthropic") == 1
    assert value(t, "tether_llm_request_duration_seconds_bucket", le="2", provider="anthropic") == 2
    assert value(t, "tether_llm_request_duration_seconds_bucket", le="30", provider="local") == 0
    assert value(t, "tether_llm_request_duration_seconds_count", provider="local") == 1
    assert value(t, "tether_audit_events_total", event_type="llm.request", outcome="failure") == 1


def test_guardrail_blocks_by_rule_and_odd_labels_are_not_passed_through():
    gateway_event("guardrail.block", success=False, direction="input", rules=["secrets.github_token", "pii.card_number"])
    gateway_event("guardrail.block", success=False, direction="output", rules=['evil"} 1\nx{'])
    t = scrape()
    assert value(t, "tether_guardrail_blocks_total", direction="input", rule="secrets.github_token") == 1
    assert value(t, "tether_guardrail_blocks_total", direction="output", rule="other") == 1
    assert "evil" not in t


def test_limit_refusals_by_limit():
    gateway_event("llm.denied", success=False, provider="anthropic", limit="tokens")
    gateway_event("llm.denied", success=False, provider="local", limit="gpu_queue")
    gateway_event("llm.denied", success=False, provider="anthropic", model="gpt-x")  # a model outside the policy
    t = scrape()
    assert value(t, "tether_llm_limit_refusals_total", limit="tokens") == 1
    assert value(t, "tether_llm_limit_refusals_total", limit="gpu_queue") == 1
    assert "limit=\"unknown\"" not in t


def test_malformed_gateway_fields_still_record_the_event():
    # A counter must never cost the audit record: the event is stored before the transaction commits.
    gateway_event("llm.request", provider="anthropic", status=200, usage="lots", duration_ms="slow")
    gateway_event("llm.request", provider="anthropic", status=200, usage={"output_tokens": True})
    gateway_event("guardrail.block", success=False, direction="input", rules=7)
    t = scrape()
    assert value(t, "tether_audit_events_total", event_type="llm.request", outcome="success") == 2
    assert value(t, "tether_llm_tokens_total", kind="output_tokens", provider="anthropic") is None
    assert value(t, "tether_guardrail_blocks_total", direction="input", rule="unknown") == 1


def test_gauges_from_the_database():
    start_session(client, {"device_id": "mac-1", "agent": "claude", "repo": "git@github.com:co/repo.git"}, USER)
    t = scrape()
    assert value(t, "tether_sessions_active") == 1
    assert value(t, "tether_guardrail_bypasses_open") == 0
    assert value(t, "tether_audit_last_event_id") >= 1
    assert value(t, "tether_build_info", version="unknown") == 1


def test_anchor_writes_the_committed_head_and_feeds_the_chain_gauge(caplog):
    gateway_event("llm.denied", success=False, provider="openai", path="/v1/x")
    with caplog.at_level(logging.INFO, logger="audit"):
        m.ocsf.log.addHandler(caplog.handler)
        try:
            a = m.anchor_once()
        finally:
            m.ocsf.log.removeHandler(caplog.handler)
    line = json.loads([r.getMessage() for r in caplog.records if "tether_audit_anchor" in r.getMessage()][-1])
    assert line["tether_audit_anchor"] == a and a["ok"]
    with m.Session() as db:
        head = db.scalar(m.select(m.AuditEvent).order_by(m.AuditEvent.id.desc()).limit(1))
    assert (a["head_id"], a["head_hash"]) == (head.id, head.hash)
    t = scrape()
    assert value(t, "tether_audit_chain_ok") == 1 and value(t, "tether_audit_anchor_emitted_timestamp_seconds") > 0


def test_anchor_reports_a_broken_chain():
    gateway_event("llm.denied", success=False, provider="openai", path="/v1/x")
    with m.Session() as db:
        e = db.scalar(m.select(m.AuditEvent).order_by(m.AuditEvent.id.desc()).limit(1))
        e.payload = {**e.payload, "message": "changed"}
        db.commit()
    a = m.anchor_once()
    assert not a["ok"] and a["broken_at"]
    assert value(scrape(), "tether_audit_chain_ok") == 0


def test_pulled_events_carry_their_chain_hashes():
    gateway_event("llm.denied", success=False, provider="openai", path="/v1/x")
    events = client.get("/v1/audit/events", headers=SIEM).json()["events"]
    with m.Session() as db:
        rows = {r.id: r for r in db.scalars(m.select(m.AuditEvent))}
    assert events and all(e["tether_chain"] == {"prev_hash": rows[e["id"]].prev_hash, "hash": rows[e["id"]].hash} for e in events)


def test_host_checks_file_is_appended_but_only_tether_host_samples(tmp_path, monkeypatch):
    f = tmp_path / "host.prom"
    f.write_text('# HELP tether_host_check Server self-check\n# TYPE tether_host_check gauge\n'
                 'tether_host_check{area="backup",check="recent backup",status="ok"} 1\n'
                 'node_cpu_seconds_total 5\nrogue line\n')
    monkeypatch.setenv("HOST_METRICS_FILE", str(f))
    t = scrape()
    assert 'tether_host_check{area="backup",check="recent backup",status="ok"} 1' in t
    assert "node_cpu" not in t and "rogue" not in t and value(t, "tether_host_checks_age_seconds") is not None
    monkeypatch.setenv("HOST_METRICS_FILE", os.fspath(tmp_path / "missing.prom"))
    assert "tether_host_" not in scrape()
