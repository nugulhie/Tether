"""Prometheus metrics (ADR 0002, B5), served at GET /v1/metrics (METRICS_TOKEN or SIEM_TOKEN).

Counters are kept in this process and fed by every audit event as it is recorded (app.main.record), so they
start again from zero when the Policy API restarts; Prometheus' rate() and increase() handle that. Gauges are
read from the database at scrape time. The server's own checks (tether-doctor --prometheus, run by a timer on
the host) are appended from HOST_METRICS_FILE when it is there. Rules and the scrape setup: infra/monitoring/.
"""
import math
import os
import re
import threading
import time
from collections import defaultdict

TOKEN_KINDS = {"input_tokens", "output_tokens", "cache_creation_input_tokens", "cache_read_input_tokens",
               "prompt_tokens", "completion_tokens"}
BUCKETS = (0.5, 1, 2, 5, 10, 30, 60, 120, 300, 600)  # seconds; model calls are slow and streamed
_SAFE = re.compile(r"^[A-Za-z0-9_.:\[\]/-]{1,64}$")
_HOST_LINE = re.compile(r"^(# (HELP|TYPE) tether_host_\w+ .*|tether_host_\w+(\{[^\n]*\})? [-+0-9.eEinfNa]+)$")

_lock = threading.Lock()
_counters = defaultdict(float)   # (name, labels) -> value
_hist = {}                       # provider -> [per-bucket counts..., +Inf count, sum]
chain = {"ok": None, "checked": None, "events": None, "anchor_emitted": None}

HELP = {
    "tether_audit_events_total": ("counter", "Audit events recorded, by event type and outcome"),
    "tether_llm_requests_total": ("counter", "Model requests through the LLM gateway, by provider and HTTP status class"),
    "tether_llm_tokens_total": ("counter", "Model tokens reported by the provider, by kind"),
    "tether_llm_content_store_failures_total": ("counter", "Responses whose content could not be stored for audit"),
    "tether_llm_limit_refusals_total": ("counter", "Model requests refused by a usage limit: daily limits, concurrent requests per person, the GPU queue"),
    "tether_guardrail_blocks_total": ("counter", "Requests or responses blocked by a guardrail rule"),
}


def _label(v) -> str:
    v = str(v) if v is not None else "unknown"
    return v if _SAFE.match(v) else "other"


def _inc(name, value=1, **labels):
    with _lock:
        _counters[(name, tuple(sorted((k, _label(v)) for k, v in labels.items())))] += value


def observe(event_type: str, event: dict):
    """Count one recorded audit event (an OCSF event as built by app.ocsf)."""
    data = event.get("unmapped") or {}
    _inc("tether_audit_events_total", event_type=event_type, outcome="success" if event.get("status_id") == 1 else "failure")
    if event_type == "llm.request":
        provider, status = data.get("provider"), data.get("status")
        _inc("tether_llm_requests_total", provider=provider, status=f"{status // 100}xx" if isinstance(status, int) else None)
        usage = data.get("usage")
        for kind, n in (usage.items() if isinstance(usage, dict) else ()):
            if kind in TOKEN_KINDS and isinstance(n, int) and not isinstance(n, bool) and n > 0:
                _inc("tether_llm_tokens_total", n, provider=provider, kind=kind)
        if data.get("content_stored") is False:
            _inc("tether_llm_content_store_failures_total", provider=provider)
        ms = data.get("duration_ms")
        if isinstance(ms, (int, float)) and ms >= 0:
            with _lock:
                h = _hist.setdefault(_label(provider), [0] * (len(BUCKETS) + 2))
                for i, b in enumerate(BUCKETS):
                    if ms / 1000 <= b:
                        h[i] += 1
                h[-2] += 1
                h[-1] += ms / 1000
    elif event_type == "llm.denied" and data.get("limit"):
        _inc("tether_llm_limit_refusals_total", limit=data.get("limit"))
    elif event_type == "guardrail.block":
        rules = data.get("rules")
        for rule in rules if isinstance(rules, list) and rules else ["unknown"]:
            _inc("tether_guardrail_blocks_total", direction=data.get("direction"), rule=rule)


def reset():
    with _lock:
        _counters.clear()
        _hist.clear()
    chain.update(ok=None, checked=None, events=None, anchor_emitted=None)


def _fmt(v) -> str:
    if v is None or (isinstance(v, float) and math.isnan(v)):
        return "NaN"
    return repr(float(v)) if isinstance(v, float) and not v.is_integer() else str(int(v))


def _line(name, labels, value) -> str:
    inner = ",".join(f'{k}="{v}"' for k, v in labels)
    return f"{name}{{{inner}}} {_fmt(value)}" if inner else f"{name} {_fmt(value)}"


def render(gauges: list, host_file: str | None = None) -> str:
    """gauges: [(name, help, [(labels dict, value)])] read from the database by the caller."""
    out = []
    with _lock:
        counters, hist = dict(_counters), {k: list(v) for k, v in _hist.items()}
    for name, (kind, text) in HELP.items():
        out += [f"# HELP {name} {text}", f"# TYPE {name} {kind}"]
        out += [_line(name, labels, v) for (n, labels), v in sorted(counters.items()) if n == name]
    name = "tether_llm_request_duration_seconds"
    out += [f"# HELP {name} Model request time at the gateway, first byte to last", f"# TYPE {name} histogram"]
    for provider, h in sorted(hist.items()):
        for b, n in zip(BUCKETS, h):
            out.append(_line(name + "_bucket", (("le", str(b)), ("provider", provider)), n))
        out.append(_line(name + "_bucket", (("le", "+Inf"), ("provider", provider)), h[-2]))
        out += [_line(name + "_count", (("provider", provider),), h[-2]), _line(name + "_sum", (("provider", provider),), round(h[-1], 3))]
    for name, text, samples in gauges + _chain_gauges():
        out += [f"# HELP {name} {text}", f"# TYPE {name} gauge"]
        out += [_line(name, tuple(sorted((k, _label(v)) for k, v in labels.items())), v) for labels, v in samples]
    out += _host(host_file)
    return "\n".join(out) + "\n"


def _chain_gauges():
    g = []
    if chain["checked"] is not None:
        g += [("tether_audit_chain_ok", "1 if the audit hash chain verified at the last check", [({}, 1 if chain["ok"] else 0)]),
              ("tether_audit_chain_checked_timestamp_seconds", "When the audit hash chain was last verified", [({}, chain["checked"])])]
    if chain["anchor_emitted"] is not None:
        g.append(("tether_audit_anchor_emitted_timestamp_seconds", "When the chain head was last written to the log for the SIEM",
                  [({}, chain["anchor_emitted"])]))
    return g


def _host(path):
    """The host checks file, if present: only tether_host_* samples and their HELP/TYPE lines are passed on."""
    if not path:
        return []
    try:
        with open(path, encoding="utf-8") as f:
            lines = [ln.rstrip("\n") for ln in f if _HOST_LINE.match(ln.rstrip("\n"))]
        age = time.time() - os.path.getmtime(path)
    except OSError:
        return []
    return lines + ["# HELP tether_host_checks_age_seconds Age of the host checks file (tether-doctor --prometheus)",
                    "# TYPE tether_host_checks_age_seconds gauge", f"tether_host_checks_age_seconds {round(age)}"]
