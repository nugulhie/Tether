"""Daily model limits per person (ADR 0002, B2): the policy's llm.daily_limits, counted in llm_usage_daily.

    llm:
      daily_limits:
        requests: 2000          # all providers together, per person per day
        tokens: 5000000
        anthropic: {tokens: 1000000}   # one provider (requests and/or tokens)

The LLM gateway reserves a request (reserve) before it sends anything upstream; a reservation over a limit
is refused. Tokens are known only when the response has ended: they are added from the gateway's llm.request
audit event (add_tokens). A person can therefore pass a token limit by what their requests already in flight
use; the next request is refused. The day is the calendar date in USAGE_TIMEZONE (default UTC).
"""
import os
from datetime import datetime, time, timedelta
from zoneinfo import ZoneInfo

from sqlalchemy import select, text
from sqlalchemy.exc import IntegrityError

from .models import LlmUsageDaily, now

# Usage keys that count as tokens. total_tokens is left out: it repeats the others.
TOKEN_KINDS = ("input_tokens", "output_tokens", "cache_creation_input_tokens", "cache_read_input_tokens",
               "prompt_tokens", "completion_tokens")


class LimitReached(Exception):
    def __init__(self, limit: str, value: int, retry_after: int):
        super().__init__(f"daily {limit.replace('.', ' ')} limit reached ({value})")
        self.limit, self.value, self.retry_after = limit, value, retry_after


def zone() -> ZoneInfo:
    return ZoneInfo(os.environ.get("USAGE_TIMEZONE") or "UTC")


def today(at: datetime | None = None) -> str:
    return (at or now()).astimezone(zone()).date().isoformat()


def seconds_to_midnight(at: datetime | None = None) -> int:
    local = (at or now()).astimezone(zone())
    midnight = datetime.combine(local.date() + timedelta(days=1), time(0), tzinfo=local.tzinfo)
    return max(1, int((midnight - local).total_seconds()) + 1)


def token_count(usage) -> int:
    if not isinstance(usage, dict):
        return 0
    return sum(v for k in TOKEN_KINDS if isinstance(v := usage.get(k), int) and not isinstance(v, bool) and v > 0)


def _rows(db, user_id: str, day: str):
    """The person's rows for the day, with the person's day locked until the transaction ends (Postgres), so
    concurrent requests cannot both take the last one. Row locks alone are not enough: the day's first request
    for a provider has no row to lock yet."""
    if db.get_bind().dialect.name == "postgresql":
        db.execute(text("SELECT pg_advisory_xact_lock(hashtext(:k))"), {"k": f"tether-usage/{user_id}/{day}"})
    q = select(LlmUsageDaily).where(LlmUsageDaily.user_id == user_id, LlmUsageDaily.day == day).with_for_update()
    return {r.provider: r for r in db.scalars(q)}


def _row(db, rows: dict, user_id: str, day: str, provider: str) -> LlmUsageDaily:
    row = rows.get(provider)
    if row is None:
        row = LlmUsageDaily(user_id=user_id, day=day, provider=provider, requests=0, tokens=0, updated_at=now())
        db.add(row)
        db.flush()  # a concurrent first request of the day for this provider fails here (IntegrityError)
        rows[provider] = row
    return row


def check(limits: dict, rows: dict, provider: str, at: datetime | None = None):
    """Raise LimitReached when one more request of this person would pass a limit."""
    def over(scope, used_req, used_tok):
        for key, used in (("requests", used_req), ("tokens", used_tok)):
            cap = (scope or {}).get(key)
            if isinstance(cap, int) and used >= cap:
                return key, cap
        return None
    total = over(limits, sum(r.requests for r in rows.values()), sum(r.tokens for r in rows.values()))
    if total:
        raise LimitReached(total[0], total[1], seconds_to_midnight(at))
    r = rows.get(provider)
    one = over(limits.get(provider), r.requests if r else 0, r.tokens if r else 0)
    if one:
        raise LimitReached(f"{provider}.{one[0]}", one[1], seconds_to_midnight(at))


def reserve(Session, user_id: str, provider: str, limits: dict) -> dict:
    """Count one request for user_id today, or raise LimitReached."""
    for attempt in (1, 2):
        day = today()
        with Session() as db:
            try:
                rows = _rows(db, user_id, day)
                check(limits, rows, provider)
                row = _row(db, rows, user_id, day, provider)
                row.requests += 1
                row.updated_at = now()
                db.commit()
                return usage_view(rows.values(), day)
            except IntegrityError:
                db.rollback()
                if attempt == 2:
                    raise
    raise AssertionError("unreachable")


def add_tokens(db, user_id: str, provider: str, usage, at: datetime | None = None):
    """Add a finished request's tokens (from its llm.request event) to the person's day."""
    n = token_count(usage)
    if n <= 0 or not user_id or not provider:
        return
    day = today(at)
    rows = _rows(db, user_id, day)
    try:
        with db.begin_nested():
            row = _row(db, rows, user_id, day, provider)
    except IntegrityError:
        row = _rows(db, user_id, day)[provider]
    row.tokens += n
    row.updated_at = now()


def usage_view(rows, day: str) -> dict:
    rows = sorted(rows, key=lambda r: r.provider)
    return {"day": day, "requests": sum(r.requests for r in rows), "tokens": sum(r.tokens for r in rows),
            "providers": {r.provider: {"requests": r.requests, "tokens": r.tokens} for r in rows}}


def report(db, day: str) -> str:
    """A plain table of one day's use, most tokens first (tether-admin usage)."""
    by_user = {}
    for r in db.scalars(select(LlmUsageDaily).where(LlmUsageDaily.day == day)):
        by_user.setdefault(r.user_id, []).append(r)
    people = sorted((usage_view(rows, day) | {"user_id": u} for u, rows in by_user.items()),
                    key=lambda x: (-x["tokens"], -x["requests"], x["user_id"]))
    lines = [f"{day} ({zone()})", f"{'person':<32} {'requests':>9} {'tokens':>14}  by provider"]
    for p in people:
        detail = ", ".join(f"{k} {v['requests']}/{v['tokens']:,}" for k, v in p["providers"].items())
        lines.append(f"{p['user_id'][:32]:<32} {p['requests']:>9} {p['tokens']:>14,}  {detail}")
    if not people:
        lines.append("(no model requests)")
    return "\n".join(lines)


def main(argv) -> int:
    import re
    import sys
    from .db import Session
    if argv and not re.fullmatch(r"\d{4}-\d{2}-\d{2}", argv[0]):
        print("usage: python -m app.usage [YYYY-MM-DD]", file=sys.stderr)
        return 2
    with Session() as db:
        print(report(db, argv[0] if argv else today()))
    return 0


if __name__ == "__main__":
    import sys
    sys.exit(main(sys.argv[1:]))
