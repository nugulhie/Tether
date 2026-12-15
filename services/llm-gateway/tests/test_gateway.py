import json

import httpx
import pytest
from fastapi.testclient import TestClient

import gateway.main as g

def resp(status, content=b"", headers=None, json_body=None):
    """Upstream response with a real (unread) byte stream, like a network transport returns."""
    if json_body is not None:
        content, headers = json.dumps(json_body).encode(), {"content-type": "application/json", **(headers or {})}
    return httpx.Response(status, headers=headers or {}, stream=httpx.ByteStream(content))


SESSION = {"session_id": "sid-1", "user_id": "kim", "device_id": "mac-1", "repo": "github.com/co/r",
           "llm": {"anthropic": {"models": ["claude-opus-5-5", "claude-haiku-*"]}, "openai": {"models": ["gpt-5*"]}, "max_requests_per_minute": 5}}
TOKEN = {"Authorization": "Bearer ast_good"}
SSE = (b'event: message_start\ndata: {"type":"message_start","message":{"usage":{"input_tokens":12,"cache_read_input_tokens":3,"output_tokens":1}}}\n\n'
       b'event: ping\ndata: {"type":"ping"}\n\n'
       b'event: content_block_delta\ndata: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"hi"}}\n\n'
       b'event: message_delta\ndata: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":7}}\n\n'
       b'event: message_stop\ndata: {"type":"message_stop"}\n\n')


class World:
    def __init__(self, monkeypatch, session=SESSION, introspect_status=200):
        self.upstream, self.audits, self.contents, self.introspects = [], [], [], 0
        self.content_status = 200
        self.reserves, self.reserve_reply = [], lambda req: httpx.Response(200, json={"usage": {}, "limits": {}})
        self.session, self.introspect_status = session, introspect_status
        self.upstream_response = lambda req: resp(200, SSE, {"content-type": "text/event-stream", "request-id": "req_1",
                                                           "anthropic-ratelimit-unified-status": "allowed", "set-cookie": "x=1"})
        monkeypatch.setattr(g, "upstream_transport", httpx.MockTransport(self.handle_upstream))
        monkeypatch.setattr(g, "policy_transport", httpx.MockTransport(self.handle_policy))
        monkeypatch.setenv("SANDBOX_EGRESS_CIDRS", "10.20.0.0/16")
        monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-company")
        monkeypatch.setenv("OPENAI_API_KEY", "sk-openai-company")
        monkeypatch.setenv("LLM_GATEWAY_TOKEN", "gw-secret")
        g._sessions.clear(); g._rate.clear(); g._inflight.clear(); g._codex_seats.clear(); g.gpu_queue.__init__()
        self.codex_calls = []
        self.codex_reply = lambda req: httpx.Response(200, json={"access_token": "chatgpt-access-kim", "account_id": "ws-co",
                                                                 "fingerprint": "fp-kim", "plan": "business", "expires_at": "x"})

    def handle_upstream(self, req):
        self.upstream.append(req)
        return self.upstream_response(req)

    def handle_policy(self, req):
        assert req.headers["authorization"] == "Bearer gw-secret"
        if req.url.path == "/v1/sessions/introspect":
            self.introspects += 1
            if json.loads(req.content)["session_token"] != "ast_good" or self.introspect_status != 200:
                return httpx.Response(401, json={"detail": "invalid or expired session token"})
            return httpx.Response(200, json=self.session)
        if req.url.path == "/v1/codex/seat/access":
            self.codex_calls.append(json.loads(req.content))
            return self.codex_reply(req)
        if req.url.path == "/v1/llm/usage/reserve":
            self.reserves.append(json.loads(req.content))
            return self.reserve_reply(req)
        if req.url.path == "/v1/audit/content":
            if self.content_status != 200:
                return httpx.Response(self.content_status, json={"detail": "unavailable"})
            self.contents.append(json.loads(req.content))
            return httpx.Response(200, json={"content_id": f"c{len(self.contents)}", "sha256": "x"})
        self.audits.append(json.loads(req.content))
        return httpx.Response(200, json={"accepted": True})


def client(ip="10.20.3.4"):
    return TestClient(g.app, client=(ip, 5000))


BODY = json.dumps({"model": "claude-opus-5-5", "max_tokens": 10, "stream": True, "messages": [{"role": "user", "content": "PROMPT-MARKER-7f3a"}]}).encode()


def post(c, path="/anthropic/v1/messages", body=BODY, headers=None):
    return c.post(path, content=body, headers={"content-type": "application/json", "anthropic-version": "2023-06-01", **(TOKEN if headers is None else headers)})


def test_streams_byte_for_byte_with_company_key(monkeypatch):
    w = World(monkeypatch)
    r = post(client(), headers={**TOKEN, "anthropic-beta": "context-management-2025-06-27,oauth-2025-04-20, extended-cache-ttl-2025-04-11",
                                "x-claude-code-session-id": "cc-1", "cookie": "a=b"})
    assert r.status_code == 200 and r.content == SSE
    assert r.headers["content-type"].startswith("text/event-stream") and r.headers["request-id"] == "req_1"
    assert "set-cookie" not in r.headers
    up = w.upstream[0]
    assert up.url == "https://api.anthropic.com/v1/messages" and up.content == BODY
    assert up.headers["x-api-key"] == "sk-ant-company" and "authorization" not in up.headers
    assert up.headers["anthropic-beta"] == "context-management-2025-06-27,extended-cache-ttl-2025-04-11"  # oauth value dropped
    assert "cookie" not in up.headers and "x-claude-code-session-id" not in up.headers


def test_usage_metered_and_content_kept_out_of_the_event(monkeypatch):
    w = World(monkeypatch)
    post(client())
    e = w.audits[-1]
    assert e["event_type"] == "llm.request" and e["user_id"] == "kim" and e["session_id"] == "sid-1"
    assert e["data"]["usage"] == {"input_tokens": 12, "cache_read_input_tokens": 3, "output_tokens": 7}
    assert e["data"]["model"] == "claude-opus-5-5" and e["data"]["stream"] is True
    # Bodies go to the encrypted content store (ADR 0001, D5), never into the OCSF event itself.
    assert "PROMPT-MARKER-7f3a" not in json.dumps(e)
    req, res = w.contents
    assert (req["direction"], res["direction"]) == ("request", "response")
    assert req["content"] == BODY.decode() and res["content"] == SSE.decode() and res["truncated"] is False
    assert req["request_id"] == res["request_id"] == e["data"]["request_id"] and e["data"]["content_stored"] is True
    assert req["session_id"] == "sid-1" and req["user_id"] == "kim"


@pytest.mark.parametrize("status", [503, 500, 404])
def test_no_inference_without_stored_prompt(monkeypatch, status):
    w = World(monkeypatch)
    w.content_status = status
    r = post(client())
    assert r.status_code == 503 and w.upstream == []


def test_oversized_prompt_refused_and_response_truncated(monkeypatch):
    w = World(monkeypatch)
    monkeypatch.setenv("CONTENT_MAX_BYTES", str(len(BODY)))
    assert post(client()).status_code == 200
    res = w.contents[-1]
    assert res["truncated"] is True and len(res["content"]) == len(BODY)
    monkeypatch.setenv("CONTENT_MAX_BYTES", str(len(BODY) - 1))
    n = len(w.upstream)
    assert post(client()).status_code == 413 and len(w.upstream) == n


def test_response_store_failure_is_flagged(monkeypatch):
    w = World(monkeypatch)
    calls = []
    orig = w.handle_policy

    def flaky(req):
        if req.url.path == "/v1/audit/content":
            calls.append(1)
            if len(calls) == 2:
                return httpx.Response(503, json={"detail": "down"})
        return orig(req)
    monkeypatch.setattr(g, "policy_transport", httpx.MockTransport(flaky))
    assert post(client()).status_code == 200
    assert w.audits[-1]["data"]["content_stored"] is False


@pytest.mark.parametrize("headers", [
    {},
    {"Authorization": "Bearer sk-ant-oat01-personal-claude-ai-login"},  # personal OAuth login
    {"x-api-key": "sk-ant-api03-personal-key"},
    {"Authorization": "Bearer ast_revoked"},
])
def test_only_session_tokens_accepted(monkeypatch, headers):
    w = World(monkeypatch)
    r = post(client(), headers=headers)
    assert r.status_code == 401 and w.upstream == []


def test_session_token_via_x_api_key(monkeypatch):
    World(monkeypatch)
    assert post(client(), headers={"x-api-key": "ast_good"}).status_code == 200


@pytest.mark.parametrize("ip", ["192.168.1.10", "10.21.0.1", "127.0.0.1"])
def test_only_from_sandbox_egress(monkeypatch, ip):
    w = World(monkeypatch)
    r = post(client(ip))
    assert r.status_code == 403 and w.upstream == [] and w.introspects == 0


def test_forwarded_for_only_from_trusted_proxy(monkeypatch):
    w = World(monkeypatch)
    spoof = {**TOKEN, "x-forwarded-for": "10.20.3.4"}
    assert post(client("192.168.1.10"), headers=spoof).status_code == 403
    monkeypatch.setenv("TRUSTED_PROXY_CIDRS", "172.16.0.0/12")
    assert post(client("172.16.0.2"), headers={**TOKEN, "x-forwarded-for": "10.20.3.4"}).status_code == 200
    assert post(client("172.16.0.2"), headers={**TOKEN, "x-forwarded-for": "10.20.3.4, 192.168.1.10"}).status_code == 403


def test_unconfigured_source_fails_closed(monkeypatch):
    World(monkeypatch)
    monkeypatch.delenv("SANDBOX_EGRESS_CIDRS")
    assert post(client()).status_code == 500


@pytest.mark.parametrize("model,status", [("claude-opus-5-5", 200), ("claude-haiku-4-5", 200), ("claude-fable-5-1", 403), (None, 403)])
def test_model_allowlist(monkeypatch, model, status):
    World(monkeypatch)
    assert post(client(), body=json.dumps({"model": model, "max_tokens": 5, "messages": []}).encode()).status_code == status


def test_count_tokens_and_models_listing(monkeypatch):
    w = World(monkeypatch)
    w.upstream_response = lambda req: resp(200, json_body={"input_tokens": 42}) if req.method == "POST" else \
        resp(200, json_body={"data": [{"id": "claude-opus-5-5"}, {"id": "claude-fable-5-1"}, {"id": "claude-haiku-4-5"}]})
    assert post(client(), path="/anthropic/v1/messages/count_tokens", body=json.dumps({"model": "claude-opus-5-5", "messages": []}).encode()).json() == {"input_tokens": 42}
    ids = [m["id"] for m in client().get("/anthropic/v1/models?limit=1000", headers=TOKEN).json()["data"]]
    assert ids == ["claude-opus-5-5", "claude-haiku-4-5"]


def test_unknown_routes_rejected(monkeypatch):
    w = World(monkeypatch)
    for path in ("/anthropic/v1/organizations/users", "/anthropic/v1/files", "/openai/v1/chat/completions", "/gemini/v1/x"):
        assert post(client(), path=path).status_code == 404
    assert w.upstream == []


def test_openai_responses_with_bearer_key(monkeypatch):
    w = World(monkeypatch)
    stream = b'event: response.completed\ndata: {"type":"response.completed","response":{"usage":{"input_tokens":5,"output_tokens":9,"total_tokens":14}}}\n\n'
    w.upstream_response = lambda req: resp(200, stream, {"content-type": "text/event-stream"})
    r = post(client(), path="/openai/v1/responses", body=json.dumps({"model": "gpt-5-codex", "input": "x", "stream": True}).encode())
    assert r.status_code == 200 and r.content == stream
    assert w.upstream[0].headers["authorization"] == "Bearer sk-openai-company" and "x-api-key" not in w.upstream[0].headers
    assert w.audits[-1]["data"]["usage"] == {"input_tokens": 5, "output_tokens": 9, "total_tokens": 14}


def test_upstream_errors_forwarded_unmodified(monkeypatch):
    w = World(monkeypatch)
    err = b'{"type":"error","error":{"type":"invalid_request_error","message":"context_management: Extra inputs are not permitted"}}'
    w.upstream_response = lambda req: resp(400, err, {"content-type": "application/json", "x-should-retry": "false"})
    r = post(client())
    assert r.status_code == 400 and r.content == err and r.headers["x-should-retry"] == "false"
    assert w.audits[-1]["success"] is False


def test_rate_limit_per_session(monkeypatch):
    World(monkeypatch)
    c = client()
    codes = [post(c).status_code for _ in range(6)]
    assert codes == [200] * 5 + [429]


def test_revocation_reaches_gateway_after_cache(monkeypatch):
    w = World(monkeypatch)
    c = client()
    assert post(c).status_code == 200
    w.introspect_status = 401
    assert post(c).status_code == 200  # cached
    g._sessions.clear()  # cache expiry
    assert post(c).status_code == 401


def test_policy_without_llm_grant(monkeypatch):
    World(monkeypatch, session={**SESSION, "llm": {}})
    assert post(client()).status_code == 403


# --- local (self-hosted GPU) provider ---------------------------------------------------

LOCAL_SESSION = {**SESSION, "llm": {**SESSION["llm"], "local": {"models": ["company-coder-*"]}}}
LOCAL_BODY = json.dumps({"model": "company-coder-32b", "stream": True, "messages": [{"role": "user", "content": "hi"}]}).encode()
LOCAL_SSE = (b'data: {"id":"c1","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"content":"he"}}]}\n\n'
             b'data: {"id":"c1","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"content":"llo"}}]}\n\n'
             b'data: {"id":"c1","object":"chat.completion.chunk","choices":[],"usage":{"prompt_tokens":9,"completion_tokens":2,"total_tokens":11}}\n\n'
             b'data: [DONE]\n\n')


def local_world(monkeypatch, session=LOCAL_SESSION):
    w = World(monkeypatch, session=session)
    monkeypatch.setenv("LOCAL_UPSTREAM", "http://vllm.gpu.internal:8000")
    monkeypatch.setenv("LOCAL_ALLOW_PLAINTEXT", "1")
    w.upstream_response = lambda req: resp(200, LOCAL_SSE, {"content-type": "text/event-stream"})
    return w


def local_post(c, body=LOCAL_BODY, headers=None):
    return c.post("/local/v1/chat/completions", content=body,
                  headers={"content-type": "application/json", **(headers or TOKEN)})


def test_local_streams_without_any_credential_upstream(monkeypatch):
    w = local_world(monkeypatch)
    r = local_post(client())
    assert r.status_code == 200 and r.content == LOCAL_SSE
    up = w.upstream[0]
    assert up.url == "http://vllm.gpu.internal:8000/v1/chat/completions" and up.content == LOCAL_BODY
    assert "authorization" not in up.headers and "x-api-key" not in up.headers  # session token never forwarded
    e = w.audits[-1]
    assert e["data"]["provider"] == "local" and e["data"]["usage"] == {"prompt_tokens": 9, "completion_tokens": 2, "total_tokens": 11}


@pytest.mark.parametrize("model", ["claude-opus-5-5", "gpt-5", "other-local"])
def test_local_model_allowlist(monkeypatch, model):
    w = local_world(monkeypatch)
    r = local_post(client(), body=json.dumps({"model": model, "messages": []}).encode())
    assert r.status_code == 403 and w.upstream == []


def test_model_outside_policy_is_audited(monkeypatch):
    w = local_world(monkeypatch)
    assert local_post(client(), body=json.dumps({"model": "other-local", "messages": []}).encode()).status_code == 403
    e = events(w, "llm.denied")[-1]
    assert e["success"] is False and e["data"] == {"provider": "local", "path": "/v1/chat/completions", "model": "other-local"}
    assert w.upstream == [] and w.contents == []  # refused before anything is stored or sent


def test_local_needs_a_local_grant(monkeypatch):
    w = local_world(monkeypatch, session=SESSION)
    assert local_post(client()).status_code == 403 and w.upstream == []


def test_local_only_from_sandbox_egress(monkeypatch):
    w = local_world(monkeypatch)
    assert local_post(client("192.168.1.10")).status_code == 403 and w.upstream == []


@pytest.mark.parametrize("env", [
    {"LOCAL_UPSTREAM": ""},                                                   # not configured
    {"LOCAL_ALLOW_PLAINTEXT": ""},                                            # plaintext outside development
    {"LOCAL_UPSTREAM": "https://vllm.gpu.internal", "LOCAL_CLIENT_CERT": ""},  # https without a client certificate
])
def test_local_misconfiguration_fails_closed(monkeypatch, env):
    w = local_world(monkeypatch)
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    assert local_post(client()).status_code == 500 and w.upstream == []


def test_local_unknown_route(monkeypatch):
    w = local_world(monkeypatch)
    r = client().post("/local/v1/embeddings", content=LOCAL_BODY, headers={"content-type": "application/json", **TOKEN})
    assert r.status_code == 404 and w.upstream == []


# --- guardrails (ADR 0001, D3) and break-glass (D4) -----------------------------------

from datetime import datetime, timedelta, timezone

from gateway import guardrails as gr

AWS = "AKIAIOSFODNN7EXAMPLE"
GUARDS = {"input": {"secrets": True}, "output": {"secrets": True}}
GUARDED = {**SESSION, "guardrails": GUARDS}


def leak_body():
    return json.dumps({"model": "claude-opus-5-5", "max_tokens": 5, "stream": True, "messages": [{"role": "user", "content": f"deploy with {AWS}"}]}).encode()


def bypass(minutes=10, **kw):
    return {"id": "bp-1", "scope": "all", "target": None,
            "expires_at": (datetime.now(timezone.utc) + timedelta(minutes=minutes)).isoformat(), **kw}


def events(w, kind):
    return [e for e in w.audits if e["event_type"] == kind]


def test_clean_request_streams_unchanged_under_guardrails(monkeypatch):
    w = World(monkeypatch, session=GUARDED)
    r = post(client())
    assert r.status_code == 200 and r.content == SSE
    assert events(w, "llm.request")[-1]["data"]["guardrail"] == {"bypassed": False, "bypass_id": None, "blocked": None, "error": None}


def test_input_violation_blocked_before_upstream_with_evidence(monkeypatch):
    w = World(monkeypatch, session=GUARDED)
    r = post(client(), body=leak_body())
    assert r.status_code == 403 and w.upstream == []
    assert "secrets.aws_access_key" in r.json()["error"]["message"]
    assert AWS in w.contents[0]["content"]  # the blocked prompt is on record
    e = events(w, "guardrail.block")[-1]
    assert e["data"]["direction"] == "input" and e["data"]["request_id"] == w.contents[0]["request_id"]
    assert AWS not in json.dumps(e)


def test_output_violation_ends_the_stream(monkeypatch):
    w = World(monkeypatch, session=GUARDED)
    clean = b'event: message_start\ndata: {"type":"message_start","message":{"usage":{"input_tokens":3}}}\n\n'
    leak = b'event: content_block_delta\ndata: {"type":"content_block_delta","delta":{"type":"text_delta","text":"' + AWS.encode() + b'"}}\n\n'
    after = b'event: message_stop\ndata: {"type":"message_stop"}\n\n'
    w.upstream_response = lambda req: resp(200, clean + leak + after, {"content-type": "text/event-stream"})
    r = post(client())
    assert r.content.startswith(clean) and AWS.encode() not in r.content and after not in r.content
    assert b"event: error" in r.content and b"secrets.aws_access_key" in r.content
    assert events(w, "guardrail.block")[-1]["data"]["direction"] == "output"
    assert events(w, "llm.request")[-1]["data"]["guardrail"]["blocked"] == "output"
    assert AWS in w.contents[-1]["content"]  # what the model produced is still audited


def test_non_streaming_output_violation_is_never_sent(monkeypatch):
    w = World(monkeypatch, session=GUARDED)
    w.upstream_response = lambda req: resp(200, json_body={"content": [{"type": "text", "text": AWS}], "usage": {"output_tokens": 4}})
    r = post(client(), body=json.dumps({"model": "claude-opus-5-5", "max_tokens": 5, "messages": []}).encode())
    assert r.status_code == 403 and AWS not in r.text
    assert events(w, "llm.request")[-1]["data"]["usage"] == {"output_tokens": 4}


def test_guardrail_failure_is_fail_closed(monkeypatch):
    w = World(monkeypatch, session=GUARDED)

    def broken(*a, **k):
        raise RuntimeError("model server down")
    monkeypatch.setattr(gr, "check_input", broken)
    r = post(client())
    assert r.status_code == 503 and w.upstream == []
    assert events(w, "guardrail.error")[-1]["data"]["error"] == "RuntimeError"


def test_output_guardrail_failure_cuts_the_stream(monkeypatch):
    w = World(monkeypatch, session=GUARDED)
    monkeypatch.setattr(gr.OutputScanner, "_check", lambda self, text: (_ for _ in ()).throw(RuntimeError("boom")))
    r = post(client())
    assert b"event: error" in r.content and b"guardrail unavailable" in r.content
    assert events(w, "llm.request")[-1]["data"]["guardrail"]["error"] == "RuntimeError"


def test_bypass_skips_guardrails_only(monkeypatch):
    w = World(monkeypatch, session={**GUARDED, "guardrail_bypasses": [bypass()]})
    r = post(client(), body=leak_body())
    assert r.status_code == 200
    e = events(w, "llm.request")[-1]["data"]
    assert e["guardrail"]["bypassed"] is True and e["guardrail"]["bypass_id"] == "bp-1"
    assert AWS in w.contents[0]["content"] and e["content_stored"] is True  # audit is never bypassed
    assert post(client(), body=json.dumps({"model": "claude-fable-5-1", "messages": []}).encode()).status_code == 403  # nor the model allow-list


def test_bypass_does_not_skip_source_or_session_checks(monkeypatch):
    w = World(monkeypatch, session={**GUARDED, "guardrail_bypasses": [bypass()]})
    assert post(client("192.168.1.10"), body=leak_body()).status_code == 403
    assert post(client(), body=leak_body(), headers={"Authorization": "Bearer sk-ant-personal"}).status_code == 401
    assert w.upstream == []


@pytest.mark.parametrize("b", [
    bypass(minutes=-1),                                   # expired, even if the session cache still lists it
    bypass(scope="model", target="claude-haiku-*"),       # bypass for another model
    {"id": "x", "scope": "all", "expires_at": "garbage"},  # unreadable: not a bypass
])
def test_bypass_that_does_not_apply(monkeypatch, b):
    w = World(monkeypatch, session={**GUARDED, "guardrail_bypasses": [b]})
    assert post(client(), body=leak_body()).status_code == 403 and w.upstream == []


def test_model_scoped_bypass(monkeypatch):
    World(monkeypatch, session={**GUARDED, "guardrail_bypasses": [bypass(scope="model", target="claude-opus-*")]})
    assert post(client(), body=leak_body()).status_code == 200


def test_upstream_stream_error_is_not_reported_as_a_guardrail_failure(monkeypatch):
    w = World(monkeypatch, session=GUARDED)

    class Broken(httpx.AsyncByteStream):
        async def __aiter__(self):
            yield SSE[:40]
            raise httpx.ReadError("connection reset")
    w.upstream_response = lambda req: httpx.Response(200, headers={"content-type": "text/event-stream"}, stream=Broken())
    with pytest.raises(httpx.ReadError):
        post(client())
    assert events(w, "guardrail.error") == []


@pytest.mark.parametrize("provider, path, key", [("anthropic", "/anthropic/v1/messages", "ANTHROPIC_API_KEY"),
                                                 ("openai", "/openai/v1/responses", "OPENAI_API_KEY")])
def test_provider_without_a_company_key_is_refused_plainly(monkeypatch, provider, path, key):
    w = World(monkeypatch)
    monkeypatch.setenv(key, "")
    r = post(client(), path=path)
    assert r.status_code == 503 and "not configured on this gateway" in r.text
    assert w.upstream == [] and w.contents == []  # nothing sent, nothing stored
    assert w.audits[-1]["event_type"] == "llm.denied" and w.audits[-1]["data"]["provider"] == provider


# --- usage limits (ADR 0002, B2) ---------------------------------------------------------

def test_each_model_request_is_reserved_first(monkeypatch):
    w = World(monkeypatch)
    assert post(client()).status_code == 200
    assert w.reserves == [{"session_id": "sid-1", "user_id": "kim", "provider": "anthropic"}]
    assert g._inflight == {}  # released when the stream ended


def test_token_counting_and_model_lists_are_not_metered(monkeypatch):
    w = World(monkeypatch)
    w.upstream_response = lambda req: resp(200, json_body={"input_tokens": 3, "data": []})
    assert post(client(), path="/anthropic/v1/messages/count_tokens").status_code == 200
    assert client().get("/anthropic/v1/models", headers=TOKEN).status_code == 200
    assert w.reserves == []


def test_daily_limit_refuses_before_anything_is_stored_or_sent(monkeypatch):
    w = World(monkeypatch)
    w.reserve_reply = lambda req: httpx.Response(429, headers={"retry-after": "5400"}, json={"detail": {
        "message": "daily tokens limit reached (1000000)", "limit": "tokens", "value": 1000000, "retry_after": 5400}})
    r = post(client())
    assert r.status_code == 429 and r.headers["retry-after"] == "5400"
    assert r.json()["error"]["type"] == "rate_limit_error" and "daily tokens limit" in r.json()["error"]["message"]
    assert w.upstream == [] and w.contents == [] and g._inflight == {}
    e = w.audits[-1]
    assert e["event_type"] == "llm.denied" and e["data"]["limit"] == "tokens" and e["success"] is False


@pytest.mark.parametrize("reply", [lambda req: httpx.Response(500, json={}),
                                   lambda req: (_ for _ in ()).throw(httpx.ConnectError("down"))])
def test_no_count_no_request(monkeypatch, reply):
    w = World(monkeypatch)
    w.reserve_reply = reply
    assert post(client()).status_code == 503
    assert w.upstream == [] and g._inflight == {}


def test_concurrent_requests_per_person(monkeypatch):
    w = World(monkeypatch, session={**SESSION, "llm": {**SESSION["llm"], "max_concurrent_requests": 2}})
    g._inflight["kim"] = 2  # two requests of kim's still streaming
    r = post(client())
    assert r.status_code == 429 and w.upstream == [] and w.reserves == []
    assert w.audits[-1]["data"]["limit"] == "concurrent"
    assert g._inflight == {"kim": 2}  # the refused request took nothing
    g._inflight["kim"] = 1
    assert post(client()).status_code == 200 and g._inflight == {"kim": 1}


def test_held_counts_released_on_every_ending(monkeypatch):
    w = local_world(monkeypatch)
    monkeypatch.setenv("LOCAL_MAX_CONCURRENT", "1")
    w.upstream_response = lambda req: (_ for _ in ()).throw(httpx.ConnectError("gpu down"))
    assert local_post(client()).status_code == 502
    w.upstream_response = lambda req: resp(200, json_body={"choices": [], "usage": {"prompt_tokens": 1}})
    assert local_post(client()).status_code == 200
    w.content_status = 503
    assert local_post(client()).status_code == 503
    assert g._inflight == {} and g.gpu_queue.active == 0


def test_gpu_queue_full_is_refused(monkeypatch):
    w = local_world(monkeypatch)
    monkeypatch.setenv("LOCAL_MAX_CONCURRENT", "1")
    monkeypatch.setenv("LOCAL_QUEUE_MAX", "0")
    g.gpu_queue.active = 1  # one request on the GPU
    r = local_post(client())
    assert r.status_code == 429 and w.upstream == [] and "queue is full" in r.text
    e = w.audits[-1]
    assert e["event_type"] == "llm.denied" and e["data"]["limit"] == "gpu_queue"
    g.gpu_queue.active = 0
    assert local_post(client()).status_code == 200
    assert w.audits[-1]["data"]["queue_ms"] >= 0 and g.gpu_queue.active == 0


def test_gpu_queue_only_for_local_models(monkeypatch):
    World(monkeypatch)
    monkeypatch.setenv("LOCAL_MAX_CONCURRENT", "1")
    monkeypatch.setenv("LOCAL_QUEUE_MAX", "0")
    g.gpu_queue.active = 1
    assert post(client()).status_code == 200


def run(coro):
    import asyncio
    return asyncio.run(coro)


def test_gpu_queue_is_first_in_first_out(monkeypatch):
    import asyncio
    monkeypatch.setenv("LOCAL_MAX_CONCURRENT", "2")

    async def scenario():
        q, order = g.GpuQueue(), []
        assert await q.acquire() and await q.acquire()

        async def waiter(name):
            await q.acquire()
            order.append(name)
        tasks = [asyncio.create_task(waiter(n)) for n in ("a", "b", "c")]
        await asyncio.sleep(0)
        assert q.waiting == 3 and q.active == 2
        for _ in range(3):
            q.release()
            await asyncio.sleep(0)
        await asyncio.gather(*tasks)
        assert order == ["a", "b", "c"] and q.active == 2
        q.release(); q.release()
        assert q.active == 0 and q.waiting == 0
    run(scenario())


def test_gpu_queue_timeout_and_cancel_leave_no_slot_behind(monkeypatch):
    import asyncio
    monkeypatch.setenv("LOCAL_MAX_CONCURRENT", "1")
    monkeypatch.setenv("LOCAL_QUEUE_TIMEOUT_SECONDS", "0")

    async def scenario():
        q = g.GpuQueue()
        assert await q.acquire()
        with pytest.raises(g.LimitRefused) as e:
            await q.acquire()
        assert e.value.limit == "gpu_queue" and q.waiting == 0
        monkeypatch.setenv("LOCAL_QUEUE_TIMEOUT_SECONDS", "60")
        t = asyncio.create_task(q.acquire())
        await asyncio.sleep(0)
        t.cancel()  # the client went away while waiting
        with pytest.raises(asyncio.CancelledError):
            await t
        assert q.waiting == 0
        q.release()
        assert q.active == 0
    run(scenario())


def test_gpu_queue_off_by_default(monkeypatch):
    monkeypatch.delenv("LOCAL_MAX_CONCURRENT", raising=False)

    async def scenario():
        q = g.GpuQueue()
        assert await q.acquire() is False and q.active == 0
    run(scenario())


# --- CLAUDE_AUTH=seat: each person's own Claude seat authenticates Anthropic requests ---------------

SEAT = {"Authorization": "Bearer sk-ant-oat01-kim-seat", "X-Tether-Session": "ast_good"}


def test_seat_mode_forwards_the_persons_login_unchanged(monkeypatch):
    w = World(monkeypatch)
    monkeypatch.setenv("CLAUDE_AUTH", "seat")
    monkeypatch.delenv("ANTHROPIC_API_KEY")  # no company key needed for Anthropic in this mode
    r = post(client(), headers={**SEAT, "anthropic-beta": "oauth-2025-04-20,context-management-2025-06-27"})
    assert r.status_code == 200 and r.content == SSE
    up = w.upstream[0]
    assert up.headers["authorization"] == "Bearer sk-ant-oat01-kim-seat" and "x-api-key" not in up.headers
    assert up.headers["anthropic-beta"] == "oauth-2025-04-20,context-management-2025-06-27"
    assert "x-tether-session" not in up.headers and up.content == BODY
    assert w.contents[0]["user_id"] == "kim" and w.audits[-1]["event_type"] == "llm.request"
    import hashlib
    assert w.audits[-1]["data"]["seat_fingerprint"] == hashlib.sha256(b"sk-ant-oat01-kim-seat").hexdigest()[:12]


@pytest.mark.parametrize("headers", [
    {"Authorization": "Bearer ast_good"},                                   # no session header: the old way is refused
    {"X-Tether-Session": "ast_good"},                                       # no seat login
    {"X-Tether-Session": "ast_good", "Authorization": "Bearer ast_good"},   # a session token must never go upstream
    {"X-Tether-Session": "ast_good", "Authorization": "Bearer sk-ant-oat01-x", "x-api-key": "sk-ant-api03-other"},
    {"X-Tether-Session": "sk-not-a-session", "Authorization": "Bearer sk-ant-oat01-x"},
])
def test_seat_mode_refuses_without_both_credentials(monkeypatch, headers):
    w = World(monkeypatch)
    monkeypatch.setenv("CLAUDE_AUTH", "seat")
    r = post(client(), headers=headers)
    assert r.status_code == 401 and not w.upstream


def test_seat_mode_still_checks_session_and_guardrails(monkeypatch):
    w = World(monkeypatch, introspect_status=401)
    monkeypatch.setenv("CLAUDE_AUTH", "seat")
    assert post(client(), headers=SEAT).status_code == 401 and not w.upstream  # revoked session: no model access
    assert post(client("192.168.1.9"), headers=SEAT).status_code == 403          # not from a sandbox


def test_seat_mode_leaves_openai_on_the_company_key(monkeypatch):
    w = World(monkeypatch)
    monkeypatch.setenv("CLAUDE_AUTH", "seat")
    w.upstream_response = lambda req: resp(200, json_body={"usage": {"input_tokens": 1, "output_tokens": 1}})
    body = json.dumps({"model": "gpt-5", "input": "hi"}).encode()
    r = post(client(), path="/openai/v1/responses", body=body)
    assert r.status_code == 200 and w.upstream[0].headers["authorization"] == "Bearer sk-openai-company"


# --- CODEX_AUTH=seat: each person's own ChatGPT login authenticates OpenAI requests --------------------

CODEX_BODY = json.dumps({"model": "gpt-5-codex", "input": "PROMPT-MARKER-c0d3", "stream": True}).encode()
CODEX_SSE = b'event: response.completed\ndata: {"type":"response.completed","response":{"usage":{"input_tokens":5,"output_tokens":9,"total_tokens":14}}}\n\n'


def codex_world(monkeypatch, **kw):
    w = World(monkeypatch, **kw)
    monkeypatch.setenv("CODEX_AUTH", "seat")
    monkeypatch.delenv("OPENAI_API_KEY")  # no company key needed for OpenAI in this mode
    # ChatGPT's Codex backend streams without a content type.
    w.upstream_response = lambda req: resp(200, CODEX_SSE, {"x-request-id": "r1"})
    return w


def test_codex_seat_sends_the_persons_chatgpt_login_to_the_codex_backend(monkeypatch):
    w = codex_world(monkeypatch)
    r = post(client(), path="/openai/v1/responses", body=CODEX_BODY)
    assert r.status_code == 200 and r.content == CODEX_SSE and r.headers["content-type"].startswith("text/event-stream")
    up = w.upstream[0]
    assert str(up.url) == "https://chatgpt.com/backend-api/codex/responses" and up.content == CODEX_BODY
    assert up.headers["authorization"] == "Bearer chatgpt-access-kim" and up.headers["chatgpt-account-id"] == "ws-co"
    assert "ast_good" not in str(up.headers)
    assert w.codex_calls == [{"user_id": "kim"}]
    assert w.contents[0]["user_id"] == "kim"  # the prompt is on record as before
    data = w.audits[-1]["data"]
    assert data["seat_fingerprint"] == "fp-kim" and data["seat_workspace"] == "ws-co"
    assert data["usage"] == {"input_tokens": 5, "output_tokens": 9, "total_tokens": 14}


def test_codex_seat_is_cached_briefly_and_the_upstream_can_be_moved(monkeypatch):
    w = codex_world(monkeypatch)
    monkeypatch.setenv("CODEX_UPSTREAM", "https://codex.example/api/")
    c = client()
    post(c, path="/openai/v1/responses", body=CODEX_BODY); post(c, path="/openai/v1/responses", body=CODEX_BODY)
    assert len(w.codex_calls) == 1 and str(w.upstream[1].url) == "https://codex.example/api/responses"


@pytest.mark.parametrize("status,expect", [(409, 403), (403, 403), (502, 502)])
def test_codex_seat_missing_or_broken_is_refused_before_anything_is_sent(monkeypatch, status, expect):
    w = codex_world(monkeypatch)
    w.codex_reply = lambda req: httpx.Response(status, json={"detail": "your Codex login was refused by OpenAI: run `tether codex-login` again"})
    r = post(client(), path="/openai/v1/responses", body=CODEX_BODY)
    assert r.status_code == expect and not w.upstream and not w.contents
    if expect == 403:
        assert "tether codex-login" in r.json()["error"]["message"]
    assert w.audits[-1]["event_type"] == "llm.denied"


def test_codex_seat_keeps_session_policy_and_guardrails(monkeypatch):
    w = codex_world(monkeypatch, introspect_status=401)
    assert post(client(), path="/openai/v1/responses", body=CODEX_BODY).status_code == 401 and not w.codex_calls
    w = codex_world(monkeypatch)
    body = json.dumps({"model": "o9-secret", "input": "x", "stream": True}).encode()
    assert post(client(), path="/openai/v1/responses", body=body).status_code == 403 and not w.upstream
    r = post(client(), path="/openai/v1/responses", body=CODEX_BODY, headers={"Authorization": "Bearer sk-personal-openai"})
    assert r.status_code == 401 and not w.upstream  # still only a session token from the sandbox


def test_codex_seat_lists_no_models_and_leaves_anthropic_alone(monkeypatch):
    w = codex_world(monkeypatch)
    r = client().get("/openai/v1/models", headers=TOKEN)
    assert r.status_code == 200 and r.json() == {"object": "list", "data": []} and not w.upstream
    w.upstream_response = lambda req: resp(200, SSE, {"content-type": "text/event-stream"})
    assert post(client()).status_code == 200
    assert w.upstream[0].headers["x-api-key"] == "sk-ant-company" and len(w.codex_calls) == 1
