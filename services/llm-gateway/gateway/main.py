"""LLM gateway: the only route from agents to a model.

- Holds the company's provider keys; clients never see them.
- Accepts only an agent session token, and only from sandbox egress addresses. The
  session token is injected into the sandbox as an OpenShell provider credential and is
  never given to developer machines, so an agent running anywhere else has no model access.
- Never forwards client credentials upstream, with one exception: CLAUDE_AUTH=seat. Then Anthropic
  requests are authenticated with each person's own Claude Team/Enterprise seat: Claude Code sends the
  seat's OAuth token (an OpenShell placeholder in the sandbox, substituted for this host only) in
  Authorization, the session token travels in X-Tether-Session, and the gateway forwards Authorization
  and the OAuth anthropic-beta value unchanged, as Claude Code's gateway protocol requires. Everything
  else (session check, policy, guardrails, content store, limits) is the same.
- CODEX_AUTH=seat: OpenAI requests are authenticated with each person's own ChatGPT login (Codex signed in
  with ChatGPT). Nothing changes in the sandbox: Codex sends the session token as with the company key. The
  gateway asks the Policy API for the person's current access token (the Policy API alone holds and refreshes
  the login; it never enters a sandbox) and sends the request to ChatGPT's Codex backend (CODEX_UPSTREAM)
  with it and the ChatGPT workspace id. The local models always keep the gateway's own credentials.
- Relays request bodies byte-for-byte and streams responses unbuffered, as Claude Code
  requires. It reads `model` for the policy check and usage for metering, without
  changing either.
- Records one OCSF `llm.request` event per request (usage and metadata) and keeps every
  prompt and response body in the Policy API's encrypted content store (ADR 0001, D5). The
  prompt is stored before it is sent upstream; if it cannot be stored, the request is refused.
- The `local` provider is the company's self-hosted inference (GPU) servers. They accept only
  this gateway: it connects with a client certificate (mTLS), and no sandbox policy may name
  them. No API key is sent; the client's credentials are never forwarded.
- Applies the session policy's guardrails to every provider (ADR 0001, D3): prompts are checked
  before they are sent, responses as they stream (a violation ends the stream). A guardrail
  error refuses the request. Only an administrator's time-limited bypass, returned with the
  session by the Policy API, skips the guardrails; nothing else is ever skipped.
- Usage limits (ADR 0002, B2): each model request is first counted against the person's daily
  limits by the Policy API (llm.daily_limits; refused when one is reached, and when the count
  cannot be made), a person has at most llm.max_concurrent_requests in progress, and requests to
  the self-hosted models wait in one FIFO queue for LOCAL_MAX_CONCURRENT slots (LOCAL_QUEUE_MAX
  waiting, LOCAL_QUEUE_TIMEOUT_SECONDS each). In-progress counts live in this process: run one
  gateway process (one uvicorn worker), as the installer does.
"""
import asyncio
import fnmatch
import hashlib
import ipaddress
import json
import os
import ssl
import time
import uuid
import weakref
from collections import deque
from datetime import datetime, timezone

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, Response, StreamingResponse
from starlette.background import BackgroundTask

from . import guardrails as gr

app = FastAPI(title="Company LLM Gateway")

PROVIDERS = {
    "anthropic": {"upstream": ("ANTHROPIC_UPSTREAM", "https://api.anthropic.com"), "key": "ANTHROPIC_API_KEY",
                  "routes": {("POST", "/v1/messages"), ("POST", "/v1/messages/count_tokens"), ("GET", "/v1/models")}},
    "openai": {"upstream": ("OPENAI_UPSTREAM", "https://api.openai.com"), "key": "OPENAI_API_KEY",
               "routes": {("POST", "/v1/responses"), ("GET", "/v1/models")}},
    # Self-hosted OpenAI-compatible servers (vLLM, TGI, Triton). No key: mTLS identifies the gateway.
    "local": {"upstream": ("LOCAL_UPSTREAM", ""), "key": None,
              "routes": {("POST", "/v1/chat/completions"), ("POST", "/v1/completions"), ("GET", "/v1/models")}},
}
# Response headers Claude Code / Codex rely on (retries, stall detection, usage display).
FORWARD_RESPONSE = ("content-type", "retry-after", "x-should-retry", "request-id", "x-request-id")
FORWARD_RESPONSE_PREFIXES = ("anthropic-ratelimit-", "x-ratelimit-", "openai-")
SESSION_CACHE_SECONDS = 15
CODEX_UPSTREAM = "https://chatgpt.com/backend-api/codex"  # where Codex itself sends requests when signed in with ChatGPT

# Overridable in tests.
upstream_transport = None
policy_transport = None
_sessions: dict[str, tuple[float, dict]] = {}
_codex_seats: dict[str, tuple[float, dict]] = {}
_rate: dict[str, list[float]] = {}
_inflight: dict[str, int] = {}  # user_id -> model requests in progress


def env(name, default=""):
    return os.environ.get(name, default)


def client_ip(request: Request) -> ipaddress._BaseAddress:
    """Caller address; X-Forwarded-For is honored only when the hop is a trusted proxy."""
    ip = ipaddress.ip_address(request.client.host if request.client else "0.0.0.0")
    trusted = [ipaddress.ip_network(c) for c in env("TRUSTED_PROXY_CIDRS").split(",") if c]
    if any(ip in n for n in trusted):
        for hop in reversed([h.strip() for h in request.headers.get("x-forwarded-for", "").split(",") if h.strip()]):
            ip = ipaddress.ip_address(hop)
            if not any(ip in n for n in trusted):
                break
    return ip


def check_source(request: Request):
    cidrs = [c for c in env("SANDBOX_EGRESS_CIDRS").split(",") if c]
    if not cidrs:
        if env("LLM_GATEWAY_ALLOW_ANY_SOURCE") == "1":  # local development only
            return
        raise HTTPException(500, "SANDBOX_EGRESS_CIDRS is not configured")
    if not any(client_ip(request) in ipaddress.ip_network(c) for c in cidrs):
        raise HTTPException(403, "model access is only available from managed sandboxes")


SESSION_HEADER = "x-tether-session"


def seat_mode(provider: str) -> bool:
    """CLAUDE_AUTH=seat: Anthropic requests use the person's own Claude seat, not the company key."""
    return provider == "anthropic" and env("CLAUDE_AUTH", "key") == "seat"


def codex_seat_mode(provider: str) -> bool:
    """CODEX_AUTH=seat: OpenAI requests use the person's own ChatGPT login, not the company key."""
    return provider == "openai" and env("CODEX_AUTH", "key") == "seat"


def any_seat_mode(provider: str) -> bool:
    return seat_mode(provider) or codex_seat_mode(provider)


async def codex_seat(s: dict) -> dict:
    """The person's ChatGPT access token and workspace, from the Policy API (which refreshes it). Cached
    briefly, like sessions: a deleted seat stops working within SESSION_CACHE_SECONDS."""
    hit = _codex_seats.get(s["user_id"])
    if hit and hit[0] > time.monotonic():
        return hit[1]
    try:
        async with httpx.AsyncClient(timeout=60, transport=policy_transport) as c:
            r = await c.post(f"{env('POLICY_API', 'http://localhost:8080')}/v1/codex/seat/access", json={"user_id": s["user_id"]},
                             headers={"Authorization": f"Bearer {env('LLM_GATEWAY_TOKEN')}"})
    except httpx.HTTPError:
        raise HTTPException(503, "the Codex login could not be read now")
    if r.status_code in (403, 409):
        _codex_seats.pop(s["user_id"], None)
        raise HTTPException(403, r.json().get("detail", "no usable Codex login: run `tether codex-login`"))
    if r.status_code != 200:
        raise HTTPException(502, "the Codex login could not be refreshed now")
    seat = r.json()
    _codex_seats[s["user_id"]] = (time.monotonic() + SESSION_CACHE_SECONDS, seat)
    return seat


def bearer(request: Request) -> str:
    auth = request.headers.get("authorization", "")
    return auth[7:].strip() if auth.lower().startswith("bearer ") else ""


def session_token(request: Request, provider: str = "") -> str:
    if seat_mode(provider):
        token = request.headers.get(SESSION_HEADER, "").strip()
        if not token.startswith("ast_"):
            raise HTTPException(401, f"a company agent session token is required in {SESSION_HEADER}")
        seat = bearer(request)
        # The seat login is forwarded to Anthropic: never a session token (it would leave the company), never empty.
        if not seat or seat.startswith("ast_") or request.headers.get("x-api-key"):
            raise HTTPException(401, "a Claude seat login is required (tether claude-token)")
        return token
    token = bearer(request) or request.headers.get("x-api-key", "").strip()
    if not token.startswith("ast_"):
        # Includes personal OAuth tokens and provider API keys: never accepted, never forwarded.
        raise HTTPException(401, "a company agent session token is required")
    return token


async def resolve_session(token: str) -> dict:
    key = hashlib.sha256(token.encode()).hexdigest()
    hit = _sessions.get(key)
    if hit and hit[0] > time.monotonic():
        return hit[1]
    async with httpx.AsyncClient(timeout=5, transport=policy_transport) as c:
        r = await c.post(f"{env('POLICY_API', 'http://localhost:8080')}/v1/sessions/introspect", json={"session_token": token},
                         headers={"Authorization": f"Bearer {env('LLM_GATEWAY_TOKEN')}"})
    if r.status_code in (401, 403):
        _sessions.pop(key, None)
        raise HTTPException(r.status_code, r.json().get("detail", "session rejected"))
    r.raise_for_status()
    s = r.json()
    # Short cache: revocation reaches model access within SESSION_CACHE_SECONDS.
    _sessions[key] = (time.monotonic() + SESSION_CACHE_SECONDS, s)
    return s


def rate_limit(s: dict):
    limit = (s.get("llm") or {}).get("max_requests_per_minute")
    if not limit:
        return
    now = time.monotonic()
    window = [t for t in _rate.get(s["session_id"], []) if t > now - 60]
    if len(window) >= limit:
        raise HTTPException(429, "session request rate limit reached", headers={"retry-after": "10"})
    window.append(now)
    _rate[s["session_id"]] = window


class LimitRefused(Exception):
    """A usage limit refused the request: 429 to the client and an llm.denied event naming the limit."""

    def __init__(self, limit: str, message: str, retry_after: int):
        super().__init__(message)
        self.limit, self.retry_after = limit, retry_after


def int_env(name: str, default: int) -> int:
    try:
        return int(env(name, str(default)))
    except ValueError:
        return default


class GpuQueue:
    """FIFO admission to the self-hosted inference servers: LOCAL_MAX_CONCURRENT requests at once (0: no
    limit), up to LOCAL_QUEUE_MAX waiting, each for at most LOCAL_QUEUE_TIMEOUT_SECONDS."""

    def __init__(self):
        self.active, self.waiters = 0, deque()

    async def acquire(self) -> bool:
        """True when a slot was taken (release it later); False when there is no limit."""
        slots = int_env("LOCAL_MAX_CONCURRENT", 0)
        if slots <= 0:
            return False
        if self.active < slots and not self.waiters:
            self.active += 1
            return True
        if len(self.waiters) >= int_env("LOCAL_QUEUE_MAX", 64):
            raise LimitRefused("gpu_queue", "the self-hosted model queue is full; try again shortly", 10)
        fut = asyncio.get_running_loop().create_future()
        self.waiters.append(fut)
        try:
            await asyncio.wait_for(fut, int_env("LOCAL_QUEUE_TIMEOUT_SECONDS", 120))
            return True
        except asyncio.TimeoutError:
            if fut.done() and not fut.cancelled():
                return True  # the slot arrived as the wait ended: keep it
            self._forget(fut)
            raise LimitRefused("gpu_queue", "waited too long for the self-hosted model; try again shortly", 10)
        except asyncio.CancelledError:  # the client went away while waiting
            if fut.done() and not fut.cancelled():
                self.release()
            else:
                self._forget(fut)
            raise

    def _forget(self, fut):
        try:
            self.waiters.remove(fut)
        except ValueError:
            pass

    def release(self):
        # Hand the slot straight to the next waiter (active stays the same), or free it.
        while self.waiters:
            fut = self.waiters.popleft()
            if not fut.done():
                fut.set_result(True)
                return
        self.active = max(0, self.active - 1)

    @property
    def waiting(self) -> int:
        return sum(1 for f in self.waiters if not f.done())


gpu_queue = GpuQueue()


class Held:
    """What one request holds (a person's in-progress count, a GPU slot); released exactly once."""

    def __init__(self):
        self.user, self.gpu = None, False

    def hold_user(self, s: dict):
        limit = (s.get("llm") or {}).get("max_concurrent_requests")
        user = s["user_id"]
        if isinstance(limit, int) and _inflight.get(user, 0) >= limit:
            raise LimitRefused("concurrent", f"{limit} model requests already in progress for this person", 5)
        _inflight[user] = _inflight.get(user, 0) + 1
        self.user = user

    def release(self):
        if self.gpu:
            self.gpu = False
            gpu_queue.release()
        if self.user is not None:
            n = _inflight.get(self.user, 1) - 1
            if n > 0:
                _inflight[self.user] = n
            else:
                _inflight.pop(self.user, None)
            self.user = None


async def reserve_usage(s: dict, provider: str):
    """Count the request against the person's daily limits (Policy API). Fail-closed: no count, no request."""
    try:
        async with httpx.AsyncClient(timeout=5, transport=policy_transport) as c:
            r = await c.post(f"{env('POLICY_API', 'http://localhost:8080')}/v1/llm/usage/reserve",
                             json={"session_id": s["session_id"], "user_id": s["user_id"], "provider": provider},
                             headers={"Authorization": f"Bearer {env('LLM_GATEWAY_TOKEN')}"})
    except httpx.HTTPError:
        raise HTTPException(503, "usage limits cannot be checked; request refused")
    if r.status_code == 429:
        try:
            detail = r.json().get("detail") or {}
        except ValueError:
            detail = {}
        raise LimitRefused(str(detail.get("limit") or "daily"), str(detail.get("message") or "daily limit reached"),
                           int(r.headers.get("retry-after") or 3600))
    if r.status_code in (401, 403, 404):
        raise HTTPException(r.status_code, "session rejected")
    if r.status_code != 200:
        raise HTTPException(503, "usage limits cannot be checked; request refused")


def requested_model(body: bytes):
    """The model a request names, for the audit record only (bounded; None if unreadable)."""
    try:
        model = json.loads(body).get("model")
    except (ValueError, AttributeError):
        return None
    return model[:200] if isinstance(model, str) else None


def stream_requested(body: bytes) -> bool:
    try:
        return json.loads(body).get("stream") is True
    except (ValueError, AttributeError):
        return False


def check_model(s: dict, provider: str, body: bytes):
    allowed = ((s.get("llm") or {}).get(provider) or {}).get("models") or []
    if not allowed:
        raise HTTPException(403, f"policy grants no {provider} model access")
    try:
        model = json.loads(body).get("model")
    except (ValueError, AttributeError):
        raise HTTPException(400, "request body must be a JSON object")
    if not isinstance(model, str) or not any(fnmatch.fnmatchcase(model, pat) for pat in allowed):
        raise HTTPException(403, f"model {model!r} is not allowed by policy")
    return model


def upstream_client(provider: str) -> httpx.AsyncClient:
    timeout = httpx.Timeout(600, connect=10)
    if provider != "local":
        return httpx.AsyncClient(timeout=timeout, transport=upstream_transport)
    upstream = env("LOCAL_UPSTREAM")
    if not upstream:
        raise HTTPException(500, "LOCAL_UPSTREAM is not configured")
    if not upstream.startswith("https://"):
        if env("LOCAL_ALLOW_PLAINTEXT") != "1":  # local development only
            raise HTTPException(500, "LOCAL_UPSTREAM must be https (mTLS)")
        return httpx.AsyncClient(timeout=timeout, transport=upstream_transport)
    if not (env("LOCAL_CLIENT_CERT") and env("LOCAL_CLIENT_KEY")):
        raise HTTPException(500, "LOCAL_CLIENT_CERT and LOCAL_CLIENT_KEY are required for the local inference backend")
    ctx = ssl.create_default_context(cafile=env("LOCAL_CA_BUNDLE") or None)
    ctx.load_cert_chain(env("LOCAL_CLIENT_CERT"), env("LOCAL_CLIENT_KEY"))
    return httpx.AsyncClient(timeout=timeout, transport=upstream_transport, verify=ctx)


def upstream_headers(provider: str, request: Request, codex: dict | None = None) -> dict:
    h = {"content-type": request.headers.get("content-type", "application/json"), "accept": request.headers.get("accept", "*/*"),
         # Identity encoding keeps relayed bytes readable for metering.
         "accept-encoding": "identity"}
    if provider == "anthropic":
        for k, v in request.headers.items():
            if k.lower().startswith("anthropic-") and k.lower() != "anthropic-beta":
                h[k.lower()] = v
        h.setdefault("anthropic-version", "2023-06-01")
        if seat_mode(provider):
            # The person's seat authenticates: Authorization and anthropic-beta (with its OAuth value) go
            # upstream unchanged, or Anthropic answers 401 (Claude Code gateway protocol).
            if request.headers.get("anthropic-beta"):
                h["anthropic-beta"] = request.headers["anthropic-beta"]
            h["authorization"] = request.headers["authorization"]
            return h
        # Forward capability values verbatim, except OAuth: only the company key authenticates.
        beta = [b.strip() for b in request.headers.get("anthropic-beta", "").split(",") if b.strip() and not b.strip().startswith("oauth-")]
        if beta:
            h["anthropic-beta"] = ",".join(beta)
        h["x-api-key"] = env("ANTHROPIC_API_KEY")
    elif provider == "local":
        pass  # authenticated by the gateway's client certificate
    else:
        if request.headers.get("openai-beta"):
            h["openai-beta"] = request.headers["openai-beta"]
        if codex:
            # The person's ChatGPT login, as Codex itself sends it; never the session token.
            h["authorization"] = f"Bearer {codex['access_token']}"
            h["chatgpt-account-id"] = codex["account_id"]
            return h
        h["authorization"] = f"Bearer {env('OPENAI_API_KEY')}"
    return h


class Meter:
    """Extracts token usage from JSON or SSE bodies as they stream past, without altering them."""

    def __init__(self, streaming: bool):
        self.streaming, self.buf, self.usage = streaming, b"", {}

    def feed(self, chunk: bytes):
        self.buf += chunk
        if not self.streaming:
            return
        *lines, self.buf = self.buf.split(b"\n")
        for line in lines:
            if line.startswith(b"data:"):
                self._event(line[5:].strip())

    def _event(self, data: bytes):
        try:
            e = json.loads(data)
        except ValueError:
            return
        t = e.get("type")
        if t == "message_start":
            self.usage.update(e.get("message", {}).get("usage") or {})
        elif t == "message_delta":
            self.usage.update(e.get("usage") or {})  # output_tokens is cumulative
        elif t == "response.completed":
            self.usage.update((e.get("response") or {}).get("usage") or {})
        elif t is None and isinstance(e.get("usage"), dict):
            # OpenAI-compatible chat/completions chunks (local servers): usage is on the last chunk.
            self.usage.update(e["usage"])

    def finish(self):
        if not self.streaming:
            try:
                self.usage = json.loads(self.buf).get("usage") or {}
            except (ValueError, AttributeError):
                pass
        return {k: v for k, v in self.usage.items() if isinstance(v, int)}


def content_limit() -> int:
    return int(env("CONTENT_MAX_BYTES", str(16 * 1024 * 1024)))


async def store_content(s: dict, request_id: str, direction: str, data: bytes, truncated: bool = False) -> bool:
    """Keep a prompt or response body in the Policy API's encrypted content store."""
    body = {"session_id": s["session_id"], "user_id": s["user_id"], "request_id": request_id, "direction": direction,
            "content": data.decode("utf-8", "replace"), "truncated": truncated}
    try:
        async with httpx.AsyncClient(timeout=10, transport=policy_transport) as c:
            r = await c.post(f"{env('POLICY_API', 'http://localhost:8080')}/v1/audit/content", json=body,
                             headers={"Authorization": f"Bearer {env('LLM_GATEWAY_TOKEN')}"})
        return r.status_code == 200
    except httpx.HTTPError:
        return False


async def report(s: dict, event_type: str, message: str, data: dict, success: bool = True):
    await post_event({"event_type": event_type, "session_id": s["session_id"], "user_id": s["user_id"], "device_id": s.get("device_id"),
                      "success": success, "message": message, "data": data})


async def audit(s: dict, provider: str, path: str, model, status: int, usage: dict, started: float, streaming: bool,
                request_id: str | None = None, content_stored: bool | None = None, guardrail: dict | None = None,
                queue_ms: int | None = None):
    await report(s, "llm.request", f"{provider} {path} {status}", success=status < 400,
                 data={"provider": provider, "path": path, "model": model, "status": status, "stream": streaming,
                       "usage": usage, "duration_ms": int((time.monotonic() - started) * 1000), "repo": s.get("repo"),
                       "request_id": request_id, "content_stored": content_stored, "guardrail": guardrail, "queue_ms": queue_ms,
                       **({"seat_fingerprint": s["seat_fingerprint"]} if s.get("seat_fingerprint") else {}),
                       **({"seat_workspace": s["seat_workspace"]} if s.get("seat_workspace") else {})})


async def post_event(body: dict):
    try:
        async with httpx.AsyncClient(timeout=5, transport=policy_transport) as c:
            await c.post(f"{env('POLICY_API', 'http://localhost:8080')}/v1/audit/events", json=body,
                         headers={"Authorization": f"Bearer {env('LLM_GATEWAY_TOKEN')}"})
    except httpx.HTTPError:
        pass  # the gateway's own access log still has the request


def limit_response(provider: str, e: LimitRefused) -> JSONResponse:
    return JSONResponse(error_body(provider, "rate_limit_error", str(e)), status_code=429, headers={"retry-after": str(e.retry_after)})


def error_body(provider: str, kind: str, message: str) -> dict:
    if provider == "anthropic":
        return {"type": "error", "error": {"type": kind, "message": message}}
    return {"error": {"type": kind, "message": message}}


def active_bypass(s: dict, model) -> dict | None:
    """An administrator's guardrail bypass covering this request. The Policy API returns the ones
    that apply to the session; model-scoped ones are matched here. Expiry is checked against the
    clock, so a cached session never extends a bypass past its end."""
    now = datetime.now(timezone.utc)
    for b in s.get("guardrail_bypasses") or []:
        try:
            if datetime.fromisoformat(b["expires_at"]) <= now:
                continue
        except (KeyError, TypeError, ValueError):
            continue  # unreadable expiry: not a bypass
        if b.get("scope") != "model" or (isinstance(model, str) and fnmatch.fnmatchcase(model, b.get("target") or "")):
            return b
    return None


@app.get("/health")
def health():
    return {"status": "ok"}


@app.head("/anthropic/api/hello")
def hello():
    # Claude Code connection-warming probe.
    return Response(status_code=200)


@app.api_route("/{provider}/{path:path}", methods=["GET", "POST"])
async def proxy(provider: str, path: str, request: Request):
    p = PROVIDERS.get(provider)
    path = "/" + path
    if not p or (request.method, path) not in p["routes"]:
        raise HTTPException(404, "not a gateway route")
    held = Held()
    try:
        response = await relay_request(provider, p, path, request, held)
    except BaseException:
        held.release()
        raise
    if isinstance(response, StreamingResponse):
        # Released when the stream ends (relay, done); this is the backstop if neither runs.
        weakref.finalize(response, held.release)
    else:
        held.release()
    return response


async def relay_request(provider: str, p: dict, path: str, request: Request, held: Held):
    check_source(request)
    s = await resolve_session(session_token(request, provider))
    if seat_mode(provider):
        # Which seat paid for the request: the same fingerprint the Policy API shows for the registered token.
        s = {**s, "seat_fingerprint": hashlib.sha256(bearer(request).encode()).hexdigest()[:12]}
    codex = None
    if codex_seat_mode(provider):
        try:
            codex = await codex_seat(s)
        except HTTPException as e:
            await report(s, "llm.denied", e.detail, {"provider": provider, "path": path, "seat": "codex"}, success=False)
            return JSONResponse(error_body(provider, "permission_error" if e.status_code == 403 else "api_error", e.detail), status_code=e.status_code)
        s = {**s, "seat_fingerprint": codex["fingerprint"], "seat_workspace": codex["account_id"]}
    rate_limit(s)
    if codex and request.method == "GET":
        # ChatGPT's Codex backend lists models in its own format; Codex with a provider base URL does not ask.
        return JSONResponse({"object": "list", "data": []})
    if p["key"] and not any_seat_mode(provider) and not env(p["key"]).strip():
        # No company key for this provider on this install: say so plainly, before anything is stored or sent
        # (an empty key would otherwise surface as an upstream 401 or an unreadable transport error).
        await report(s, "llm.denied", f"provider {provider} is not configured", {"provider": provider, "path": path}, success=False)
        return JSONResponse(error_body(provider, "api_error", f"{provider} is not configured on this gateway (no company API key)"), status_code=503)
    body = await request.body()
    try:
        model = check_model(s, provider, body) if request.method == "POST" else None
    except HTTPException as e:
        if e.status_code == 403:
            # A model outside the policy is a signal worth keeping (probing, misconfigured agent).
            await report(s, "llm.denied", e.detail, {"provider": provider, "path": path, "model": requested_model(body)}, success=False)
        raise
    # Model calls count toward usage limits; token counting and model lists do not.
    metered = request.method == "POST" and not path.endswith("/count_tokens")
    if metered:
        try:
            held.hold_user(s)
            await reserve_usage(s, provider)
        except LimitRefused as e:
            await report(s, "llm.denied", str(e), {"provider": provider, "path": path, "model": model, "limit": e.limit}, success=False)
            return limit_response(provider, e)
    request_id = uuid.uuid4().hex
    bypass = active_bypass(s, model)
    guards = None if bypass else s.get("guardrails")
    guard_info = {"bypassed": bool(bypass), "bypass_id": (bypass or {}).get("id"), "blocked": None, "error": None}
    if request.method == "POST":
        if len(body) > content_limit():
            raise HTTPException(413, "request body exceeds the auditable size limit")
        # No audit, no inference: the prompt must be on record before it leaves the gateway.
        if not await store_content(s, request_id, "request", body):
            return JSONResponse({"type": "error", "error": {"type": "api_error", "message": "audit store unavailable; request refused"}}, status_code=503)
        try:
            gr.check_input(body, guards)
        except gr.Violation as v:
            await report(s, "guardrail.block", str(v), {"direction": "input", "rules": v.rules, "provider": provider, "model": model,
                                                        "request_id": request_id}, success=False)
            return JSONResponse(error_body(provider, "permission_error", f"request blocked by guardrail: {', '.join(v.rules)}"), status_code=403)
        except Exception as e:  # fail-closed: a broken guardrail never lets a prompt through
            await report(s, "guardrail.error", f"input guardrail failed: {type(e).__name__}",
                         {"direction": "input", "error": type(e).__name__, "provider": provider, "request_id": request_id}, success=False)
            return JSONResponse(error_body(provider, "api_error", "guardrail unavailable; request refused"), status_code=503)
    queued = time.monotonic()
    if metered and provider == "local":
        try:
            held.gpu = await gpu_queue.acquire()
        except LimitRefused as e:
            await report(s, "llm.denied", str(e), {"provider": provider, "path": path, "model": model, "limit": e.limit,
                                                   "request_id": request_id, "queue_ms": int((time.monotonic() - queued) * 1000)}, success=False)
            return limit_response(provider, e)
    queue_ms = int((time.monotonic() - queued) * 1000)
    started = time.monotonic()
    client = upstream_client(provider)
    upstream = env(*p["upstream"]).rstrip("/")
    upstream_path = path
    if codex:
        upstream, upstream_path = env("CODEX_UPSTREAM", CODEX_UPSTREAM).rstrip("/"), path.removeprefix("/v1")
    req = client.build_request(request.method, upstream + upstream_path, params=request.query_params, headers=upstream_headers(provider, request, codex),
                               content=body if request.method == "POST" else None)
    try:
        r = await client.send(req, stream=True)
    except httpx.HTTPError as e:
        await client.aclose()
        return JSONResponse({"type": "error", "error": {"type": "api_error", "message": f"upstream unreachable: {e}"}}, status_code=502)
    headers = {k: v for k, v in r.headers.items() if k.lower() in FORWARD_RESPONSE or k.lower().startswith(FORWARD_RESPONSE_PREFIXES)}
    streaming = r.headers.get("content-type", "").startswith("text/event-stream")
    if codex and r.status_code == 200 and not r.headers.get("content-type") and stream_requested(body):
        # ChatGPT's Codex backend sends its event stream without a content type: name it, for the client and the meter.
        headers["content-type"], streaming = "text/event-stream", True
    meter = Meter(streaming)
    captured, limit = bytearray(), content_limit()
    scanner = gr.OutputScanner(guards if request.method == "POST" else None, streaming)

    def capture(chunk: bytes):
        meter.feed(chunk)
        if len(captured) <= limit:
            captured.extend(chunk)

    async def output_failed(e: Exception):
        if isinstance(e, gr.Violation):
            guard_info["blocked"] = "output"
            await report(s, "guardrail.block", str(e), {"direction": "output", "rules": e.rules, "provider": provider, "model": model,
                                                        "request_id": request_id}, success=False)
            return f"response blocked by guardrail: {', '.join(e.rules)}"
        guard_info["error"] = type(e).__name__
        await report(s, "guardrail.error", f"output guardrail failed: {type(e).__name__}",
                     {"direction": "output", "error": type(e).__name__, "provider": provider, "request_id": request_id}, success=False)
        return "guardrail unavailable; response stopped"

    async def relay():
        try:
            async for out in scan():
                yield out
        finally:
            held.release()

    async def scan():
        # Only guardrail calls are guarded here: an upstream stream error is not a guardrail failure.
        chunks = r.aiter_raw()
        while True:
            chunk = await anext(chunks, None)
            try:
                if chunk is None:
                    out = scanner.finish()
                else:
                    capture(chunk)
                    out = scanner.feed(chunk)
            except Exception as e:  # violation or guardrail failure: end the stream (fail-closed)
                if isinstance(e, gr.Violation) and e.safe:
                    yield e.safe
                yield gr.stream_error(provider, await output_failed(e))
                return
            if out:
                yield out
            if chunk is None:
                return

    async def done():
        held.release()
        await r.aclose()
        await client.aclose()
        if request.method == "POST":
            # The response is already with the client; a failed store is flagged for the SIEM.
            stored = await store_content(s, request_id, "response", bytes(captured[:limit]), truncated=len(captured) > limit)
            await audit(s, provider, path, model, r.status_code, meter.finish(), started, streaming, request_id, stored, guard_info, queue_ms)

    if request.method == "GET" and path == "/v1/models" and r.status_code == 200:
        # Only list what the session may use.
        data = json.loads(await r.aread())
        await done()
        allowed = ((s.get("llm") or {}).get(provider) or {}).get("models") or []
        data["data"] = [m for m in data.get("data", []) if any(fnmatch.fnmatchcase(m.get("id", ""), pat) for pat in allowed)]
        return JSONResponse(data, headers={k: v for k, v in headers.items() if k.lower() != "content-type"})
    if scanner.active and not streaming:
        # A whole JSON response is checked before any of it is sent.
        data = await r.aread()
        capture(data)
        status = r.status_code
        try:
            scanner.feed(data)
            data = scanner.finish()
        except Exception as e:
            message = await output_failed(e)
            blocked = isinstance(e, gr.Violation)
            data, status = json.dumps(error_body(provider, "permission_error" if blocked else "api_error", message)).encode(), 403 if blocked else 503
        await done()
        return Response(data, status_code=status, headers=headers)
    return StreamingResponse(relay(), status_code=r.status_code, headers=headers, background=BackgroundTask(done))
