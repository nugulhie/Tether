from datetime import datetime, timezone

from sqlalchemy import JSON, BigInteger, Boolean, DateTime, Index, Integer, LargeBinary, String, Text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


def now():
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    pass


class Policy(Base):
    # Every published (id, version) is kept; `active` marks the versions in the
    # latest bundle. Sessions pin the exact version they started with.
    __tablename__ = "policies"
    id: Mapped[str] = mapped_column(String(128), primary_key=True)
    version: Mapped[int] = mapped_column(Integer, primary_key=True)
    document: Mapped[dict] = mapped_column(JSON, nullable=False)
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    priority: Mapped[int] = mapped_column(Integer, default=0)
    match: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    bundle_serial: Mapped[int | None] = mapped_column(Integer, nullable=True)


class PolicyBundle(Base):
    __tablename__ = "policy_bundles"
    serial: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=False)
    git_commit: Mapped[str] = mapped_column(String(64))
    sha256: Mapped[str] = mapped_column(String(64))
    signed: Mapped[bool] = mapped_column(Boolean)
    key_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    loaded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class AgentSession(Base):
    __tablename__ = "agent_sessions"
    id: Mapped[str] = mapped_column(String(128), primary_key=True)
    user_id: Mapped[str] = mapped_column(String(128))
    device_id: Mapped[str] = mapped_column(String(128))
    agent: Mapped[str] = mapped_column(String(64))
    repo: Mapped[str] = mapped_column(String(1024))
    environment: Mapped[str] = mapped_column(String(64))
    policy_id: Mapped[str] = mapped_column(String(128))
    policy_version: Mapped[int] = mapped_column(Integer)
    policy_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    sandbox_name: Mapped[str] = mapped_column(String(128))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    # Local-agent job sessions (ADR 0001, D1): which approved job, started by a person or the schedule.
    job_id: Mapped[str | None] = mapped_column(String(36), nullable=True, index=True)
    trigger: Mapped[str | None] = mapped_column(String(16), nullable=True)
    triggered_by: Mapped[str | None] = mapped_column(String(128), nullable=True)


class SessionToken(Base):
    __tablename__ = "session_tokens"
    session_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    device_verified: Mapped[bool] = mapped_column(Boolean, default=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class AuditEvent(Base):
    __tablename__ = "audit_events"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    event_type: Mapped[str] = mapped_column(String(128))
    payload: Mapped[dict] = mapped_column(JSON)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    # Hash chain (app/audit_chain.py); NULL for events written before migration 0010.
    prev_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    hash: Mapped[str | None] = mapped_column(String(64), nullable=True)



class LlmContent(Base):
    # Prompt and response bodies relayed by the LLM gateway, encrypted at rest (Fernet,
    # CONTENT_ENCRYPTION_KEY). Audit events carry only the id and hash; reading the body is
    # an administrator action that is itself audited.
    __tablename__ = "llm_contents"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    session_id: Mapped[str] = mapped_column(String(128), index=True)
    request_id: Mapped[str] = mapped_column(String(64), index=True)
    direction: Mapped[str] = mapped_column(String(16))
    sha256: Mapped[str] = mapped_column(String(64))
    size: Mapped[int] = mapped_column(Integer)
    truncated: Mapped[bool] = mapped_column(Boolean, default=False)
    ciphertext: Mapped[bytes] = mapped_column(LargeBinary)
    # Id of the key (app.content_keys) that encrypted ciphertext; "default" for rows from before keyrings.
    key_id: Mapped[str] = mapped_column(String(32), default="default", server_default="default", index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class ContentHold(Base):
    # Legal hold on prompt/response content: while open (released_at is NULL), content in its
    # scope is never purged, whatever its age. scope is user | session | job; value is the
    # user id, session id or job id. Holds are released, never deleted.
    __tablename__ = "content_holds"
    __table_args__ = (Index("ix_content_holds_open", "released_at"),)  # migration 0009
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    scope: Mapped[str] = mapped_column(String(16))
    value: Mapped[str] = mapped_column(String(256))
    reason: Mapped[str] = mapped_column(String(500))
    created_by: Mapped[str] = mapped_column(String(128))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    released_by: Mapped[str | None] = mapped_column(String(128), nullable=True)
    released_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class GuardrailBypass(Base):
    # Break-glass (ADR 0001, D4): an administrator lifts guardrails for a scope until expires_at.
    # Session checks, model allow-lists, network policy and content audit stay in force.
    __tablename__ = "guardrail_bypasses"
    __table_args__ = (Index("ix_guardrail_bypasses_open", "ended_at"),)  # migration 0007
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    scope: Mapped[str] = mapped_column(String(16))
    target: Mapped[str | None] = mapped_column(String(256), nullable=True)
    reason: Mapped[str] = mapped_column(String(500))
    created_by: Mapped[str] = mapped_column(String(128))
    approved_by: Mapped[str | None] = mapped_column(String(128), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    ended_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    ended_by: Mapped[str | None] = mapped_column(String(128), nullable=True)


class AgentJob(Base):
    # A local-LLM agent task an administrator approved (ADR 0001, D1). Jobs are immutable once
    # requested: a change is a new job and a new approval. Runs are started by the owner (or an
    # administrator) or by the schedule, never more often than interval_minutes.
    __tablename__ = "agent_jobs"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    name: Mapped[str] = mapped_column(String(128))
    owner: Mapped[str] = mapped_column(String(128), index=True)
    repo: Mapped[str] = mapped_column(String(1024))
    environment: Mapped[str] = mapped_column(String(64))
    model: Mapped[str] = mapped_column(String(256))
    task: Mapped[str] = mapped_column(Text)
    interval_minutes: Mapped[int | None] = mapped_column(Integer, nullable=True)
    max_runtime_seconds: Mapped[int] = mapped_column(Integer)
    status: Mapped[str] = mapped_column(String(16), default="pending")  # pending | approved | rejected | disabled
    requested_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    decided_by: Mapped[str | None] = mapped_column(String(128), nullable=True)
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    decision_reason: Mapped[str | None] = mapped_column(String(500), nullable=True)
    last_scheduled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class AgentJobRun(Base):
    # What one job run left behind (reported by the orchestrator before it deletes the sandbox).
    # The bodies (answer, log tail, patch) are llm_contents rows: encrypted, purged after
    # CONTENT_RETENTION_DAYS like prompts and responses, and kept under the same legal holds.
    __tablename__ = "agent_job_runs"
    session_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    job_id: Mapped[str] = mapped_column(String(36), index=True)
    returncode: Mapped[int | None] = mapped_column(Integer, nullable=True)
    timed_out: Mapped[bool] = mapped_column(Boolean, default=False)
    error: Mapped[str | None] = mapped_column(String(1000), nullable=True)
    output_content_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    output_truncated: Mapped[bool] = mapped_column(Boolean, default=False)
    log_content_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    diff_content_id: Mapped[str | None] = mapped_column(String(36), nullable=True)
    diff_truncated: Mapped[bool] = mapped_column(Boolean, default=False)
    finished_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class LlmUsageDaily(Base):
    # Model use per person, day and provider, for the policy's daily limits (llm.daily_limits, ADR 0002 B2).
    # requests is reserved by the LLM gateway before a request goes upstream; tokens are added from the
    # gateway's llm.request audit event when the response has ended. day is the date in USAGE_TIMEZONE.
    __tablename__ = "llm_usage_daily"
    user_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    day: Mapped[str] = mapped_column(String(10), primary_key=True)
    provider: Mapped[str] = mapped_column(String(32), primary_key=True)
    requests: Mapped[int] = mapped_column(Integer, default=0)
    tokens: Mapped[int] = mapped_column(BigInteger, default=0)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class ClaudeSeatToken(Base):
    # CLAUDE_AUTH=seat: each person's own Claude Team/Enterprise seat token (`claude setup-token`), registered
    # with `tether claude-token`. Encrypted with the content keyring (key_id, rotated by rekey). Given only to
    # the orchestrator, which hands it to OpenShell as a provider credential: in the sandbox it is a placeholder
    # resolved only in Authorization towards the LLM gateway. fingerprint: first 12 hex of its sha256, for logs.
    __tablename__ = "claude_seat_tokens"
    user_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    key_id: Mapped[str] = mapped_column(String(32))
    ciphertext: Mapped[bytes] = mapped_column(LargeBinary)
    fingerprint: Mapped[str] = mapped_column(String(12))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class CodexSeat(Base):
    # CODEX_AUTH=seat: each person's own ChatGPT login for Codex, registered with `tether codex-login`.
    # ciphertext: JSON {access_token, refresh_token, id_token}, encrypted with the content keyring (key_id,
    # rotated by rekey). Never enters a sandbox: the LLM gateway fetches the access token and puts it on the
    # upstream request itself. The Policy API is the only party that refreshes it (OpenAI rotates the refresh
    # token on every refresh), under a row lock. account_id: the ChatGPT workspace; plan: chatgpt_plan_type;
    # fingerprint: first 12 hex of the sha256 of the ChatGPT user in that workspace, stable across refreshes.
    # broken: why the last refresh was refused (the person has to log in again), else None.
    __tablename__ = "codex_seats"
    user_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    key_id: Mapped[str] = mapped_column(String(32))
    ciphertext: Mapped[bytes] = mapped_column(LargeBinary)
    fingerprint: Mapped[str] = mapped_column(String(12))
    account_id: Mapped[str] = mapped_column(String(64))
    plan: Mapped[str] = mapped_column(String(32))
    access_expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    refreshed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    broken: Mapped[str | None] = mapped_column(String(200), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
