import asyncio
import hashlib
import json
import logging
import os
import posixpath
import re
import time
import urllib.error
import urllib.request
import uuid
from contextlib import asynccontextmanager, suppress
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit
from fastapi import Body, Depends, FastAPI, HTTPException, Query, Request, Response
from cryptography.fernet import InvalidToken
from pydantic import BaseModel, Field
from sqlalchemy import and_, delete, exists, func, or_, select, update
from policy_compiler import PolicyError, compile_policy, policy_hash, static_part
from policy_compiler import bundle as bundles
from . import audit_chain, content_keys, metrics, ocsf, usage, webauth
from .auth import Principal, SESSION_TOKEN_PREFIX, bearer, client_identity, env, hash_token, is_admin, issue_user_token, new_session_token, service_principal, verified_device, verify_user_token
import jwt
from .db import Session, migrate
from .models import AgentJob, AgentJobRun, AgentSession, AuditEvent, ClaudeSeatToken, CodexSeat, ContentHold, GuardrailBypass, LlmContent, LlmUsageDaily, Policy, PolicyBundle, SessionToken, now

WORKSPACE="/workspace"
Id=Field(min_length=1,max_length=128)
class SessionReq(BaseModel):
    # Sent by the sandbox orchestrator on the user's behalf. The user's own OIDC token proves
    # who the user is (the orchestrator cannot mint sessions for anyone without one); the device
    # identity comes from the mTLS proxy in front of the orchestrator.
    user_token:str=Field(default="",max_length=8192); device_id:str=Id; device_verified:bool=False
    agent:str=Field(min_length=1,max_length=64); repo:str=Field(min_length=1,max_length=1024); environment:str="development"
    # Local-agent jobs: an approved job, run by a person (their user_token) or by the schedule (no user).
    job_id:str|None=Field(default=None,max_length=36); trigger:str|None=Field(default=None,pattern="^(manual|schedule)$")
class PermissionReq(BaseModel):
    # Identity (user, device, repo, environment) comes from the session token, not the body.
    action:str; resource:str; context:dict=Field(default_factory=dict)
class AuditReq(BaseModel):
    event_type:str; session_id:str|None=None; success:bool=True; message:str=""; data:dict=Field(default_factory=dict)
    # Only honored for service callers, which report on behalf of a user.
    user_id:str|None=None; device_id:str|None=None

def utc(dt): return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)

def authenticate(request:Request)->Principal:
    token=bearer(request)
    if token.startswith(SESSION_TOKEN_PREFIX):
        with Session() as db:
            t=db.scalar(select(SessionToken).where(SessionToken.token_hash==hash_token(token)))
            if not t or utc(t.expires_at)<=now(): raise HTTPException(401,"invalid or expired session token")
            s=db.get(AgentSession,t.session_id)
            return Principal(kind="session",user_id=s.user_id,device_id=s.device_id,device_verified=t.device_verified,session_id=s.id)
    svc=service_principal(token)
    if svc: return svc
    device=verified_device(request); user,groups=verify_user_token(token)
    return Principal(kind="user",user_id=user,groups=groups,device_id=device,device_verified=device is not None)

def require(*kinds,service=()):
    """kinds: principal kinds allowed; "admin" admits users in ADMIN_GROUPS; service limits which services."""
    services=(service,) if isinstance(service,str) else service
    def dep(p:Principal=Depends(authenticate)):
        ok=p.kind in kinds and not (p.kind=="service" and services and p.user_id not in services)
        if not ok and "admin" in kinds and is_admin(p): ok=True
        if not ok: raise HTTPException(403,f"{p.user_id if p.kind=='service' else p.kind} credentials cannot call this endpoint")
        return p
    return dep

def record(db,event_type,principal,*,source,session_id=None,**kw):
    evt=ocsf.build(event_type,user_id=principal.user_id,device_id=principal.device_id,device_verified=principal.device_verified,session_id=session_id or principal.session_id,source=source,**kw)
    audit_chain.append(db,event_type,evt); ocsf.emit(evt); metrics.observe(event_type,evt)

# --- policies ---------------------------------------------------------------

def select_policy(db,repo,environment,groups):
    # Highest priority wins; priorities are unique within a bundle. No match -> no session.
    for p in db.scalars(select(Policy).where(Policy.active.is_(True)).order_by(Policy.priority.desc())):
        if bundles.matches({"match":p.match},repo,environment,groups): return p
    return None

def pinned_policy(db,s):
    """The exact policy version a session started with, if it is still active."""
    p=db.get(Policy,(s.policy_id,s.policy_version))
    return p if p and p.active else None

def apply_bundle(db,bundle,*,signed,key_id,publisher):
    try:
        bundles.validate_bundle(bundle)
        # CI cannot know deployment hosts (e.g. GPU inference servers); check them here too.
        for p in bundle["policies"]: compile_policy(bundles.document(p),WORKSPACE,platform())
    except PolicyError as e: raise HTTPException(422,str(e))
    last=db.scalar(select(func.max(PolicyBundle.serial))) or 0
    # Refuse replays of older (still validly signed) bundles.
    if bundle["serial"]<=last: raise HTTPException(409,f"bundle serial {bundle['serial']} is not newer than {last}")
    changed,rollbacks=[],[]
    for p in bundle["policies"]:
        doc=bundles.document(p); row=db.get(Policy,(p["policy_id"],p["version"]))
        if row and row.bundle_serial is None:
            # A row seeded by pre-bundle code was never published: replace it with the published content.
            row.document,row.match,row.priority,row.bundle_serial=doc,p["match"],p["priority"],bundle["serial"]; changed.append(f"{p['policy_id']}@{p['version']}")
        elif row:
            if (row.document,row.match,row.priority)!=(doc,p["match"],p["priority"]): raise HTTPException(409,f"{p['policy_id']} v{p['version']} changed without a version bump")
            # Re-activating an identical, previously published older version is a reviewed
            # rollback (a git revert); it is allowed and recorded explicitly.
            latest=db.scalar(select(func.max(Policy.version)).where(Policy.id==p["policy_id"],Policy.bundle_serial.is_not(None)))
            if p["version"]<latest and not row.active: rollbacks.append(f"{p['policy_id']}@{latest}->{p['version']}")
        else:
            # Rows seeded by pre-bundle code (bundle_serial NULL) were never published; ignore them.
            latest=db.scalar(select(func.max(Policy.version)).where(Policy.id==p["policy_id"],Policy.bundle_serial.is_not(None))) or 0
            if p["version"]<latest: raise HTTPException(409,f"{p['policy_id']} v{p['version']} is older than published v{latest}")
            row=Policy(id=p["policy_id"],version=p["version"],document=doc,match=p["match"],priority=p["priority"],bundle_serial=bundle["serial"]); db.add(row); changed.append(f"{p['policy_id']}@{p['version']}")
        row.active=True
    keep={(p["policy_id"],p["version"]) for p in bundle["policies"]}
    for row in db.scalars(select(Policy).where(Policy.active.is_(True))):
        if (row.id,row.version) not in keep: row.active=False
    digest=bundles.sha256(bundle)
    db.add(PolicyBundle(serial=bundle["serial"],git_commit=bundle.get("git_commit",""),sha256=digest,signed=signed,key_id=key_id))
    record(db,"policy.publish",publisher,source="policy-api",data={"serial":bundle["serial"],"git_commit":bundle.get("git_commit"),"sha256":digest,"signed":signed,"key_id":key_id,"new_versions":changed,"rollbacks":rollbacks,"active":sorted(f"{i}@{v}" for i,v in keep)})
    return {"serial":bundle["serial"],"sha256":digest,"new_versions":changed,"rollbacks":rollbacks}

def bundle_public_key():
    if env("POLICY_BUNDLE_PUBLIC_KEY"): return env("POLICY_BUNDLE_PUBLIC_KEY").encode()
    if env("POLICY_BUNDLE_PUBLIC_KEY_FILE"): return Path(env("POLICY_BUNDLE_PUBLIC_KEY_FILE")).read_bytes()
    return None

def load_dev_policies():
    """AUTH_MODE=dev only: publish POLICY_DIR as an unsigned bundle when its content changed."""
    if env("AUTH_MODE","oidc")!="dev" or not env("POLICY_DIR"): return
    with Session() as db:
        policies=bundles.load_dir(env("POLICY_DIR"))
        last=db.scalar(select(PolicyBundle).order_by(PolicyBundle.serial.desc()).limit(1))
        b={"format":bundles.BUNDLE_FORMAT,"serial":(last.serial if last else 0)+1,"git_commit":"local","policies":policies}
        if last and last.git_commit=="local" and last.sha256==bundles.sha256({**b,"serial":last.serial}): return
        apply_bundle(db,b,signed=False,key_id=None,publisher=Principal(kind="service",user_id="local-policy-dir")); db.commit()


@asynccontextmanager
async def lifespan(app):
    # A bad retention setting stops startup rather than being guessed at (see content_retention_days),
    # and so do malformed content keys: better no service than bodies written under a key nobody has.
    content_retention_days(); interval=content_purge_interval(); content_keys.load()
    # Production can set MIGRATE_ON_STARTUP=0 and run `alembic upgrade head` as a release step.
    if env("MIGRATE_ON_STARTUP","1")=="1": migrate()
    load_dev_policies()
    anchor_every=int(env("AUDIT_ANCHOR_INTERVAL","3600") or 0)
    tasks=[t for t in (asyncio.create_task(purge_loop(interval)) if interval else None,
                       asyncio.create_task(anchor_loop(anchor_every)) if anchor_every>0 else None) if t]
    try: yield
    finally:
        for task in tasks:
            task.cancel()
            with suppress(asyncio.CancelledError): await task

app=FastAPI(title="Company Agent Policy API",lifespan=lifespan)

def platform():
    """Deployment endpoints every sandbox can reach (with its agent binaries only)."""
    return {"llm_gateway_host":env("PLATFORM_LLM_GATEWAY_HOST"),"policy_api_host":env("PLATFORM_POLICY_API_HOST"),
            # Self-hosted inference servers: only the LLM gateway may reach them, never a sandbox.
            "local_inference_hosts":env("PLATFORM_LOCAL_INFERENCE_HOSTS")}

def sandbox_providers(sandbox,doc):
    """OpenShell provider instances a sandbox may have, as {name: profile id}. The orchestrator
    creates exactly these and the gateway interceptor allows nothing else."""
    out={f"{sandbox}-llm":"tether-llm",f"{sandbox}-policy":"tether-policy"}
    if (doc.get("aws") or {}).get("role"): out[f"{sandbox}-aws"]="tether-aws"
    if (doc.get("github") or {}).get("permissions"): out[f"{sandbox}-github"]="github-org"
    return out

def grants(doc):
    return {"aws":doc.get("aws") or {},"github":doc.get("github") or {}}

def slug(s,n):
    return re.sub(r"[^a-z0-9]+","-",s.lower()).strip("-")[:n].strip("-")

# OpenShell (v0.1.9) accepts sandbox names of at most 19 characters (MAX_ROUTABLE_NAME_LEN: three names and
# two "--" must fit one 63-character DNS label), lowercase alphanumerics and single hyphens only.
SANDBOX_NAME_LEN=19
SANDBOX_NAME=re.compile(r"[aj]-[0-9a-f]{17}")

def sandbox_name(user_id,repo,static_hash,job=False):
    # Same user + repo + static policy -> same sandbox, so the launcher can reuse it.
    # Only sections OpenShell locks at creation (filesystem, landlock, process) and the
    # credential providers count: network changes are applied live with `openshell policy set`.
    # "a-" interactive, "j-" job, then 68 bits of the digest; who and what are in the sandbox's labels.
    if not slug(user_id,32): raise HTTPException(422,"user_id must contain at least one alphanumeric character")
    digest=hashlib.sha256("\0".join((user_id,repo,static_hash)).encode()).hexdigest()
    return f"{'j' if job else 'a'}-{digest[:SANDBOX_NAME_LEN-2]}"

def norm(path):
    # posixpath.normpath keeps a leading "//", so collapse it explicitly.
    return posixpath.normpath("/"+path.lstrip("/"))

def under(path,roots):
    path=norm(path)
    return any(path==r or path.startswith(r.rstrip("/")+"/") for r in map(norm,roots))

def host_of(resource):
    r=resource if "://" in resource else "//"+resource
    return (urlsplit(r).hostname or "").rstrip(".")

@app.get("/health")
def health(): return {"status":"ok"}

@app.post("/v1/auth/token")
def user_token(request:Request):
    """AUTH_MODE=mtls: exchange a verified client certificate (via the mTLS front) for a short-lived bearer token."""
    if env("AUTH_MODE","oidc")!="mtls": raise HTTPException(404,"not available in this authentication mode")
    user,serial=client_identity(request)
    # svc-*: certificates for machines (the monitoring server's, tether-admin metrics), never a person.
    if user.startswith("svc-"): raise HTTPException(403,"service certificates cannot sign in")
    token,expires=issue_user_token(user)
    p=Principal(kind="user",user_id=user,device_id=serial,device_verified=True)
    with Session() as db:
        record(db,"auth.token.issue",p,source="policy-api",data={"certificate_serial":serial,"expires_at":expires})
        db.commit()
    return {"token":token,"expires_at":expires,"user_id":user}
@app.post("/v1/agent/sessions")
def create_session(req:SessionReq,orch:Principal=Depends(require("service",service="sandbox-orchestrator"))):
    # Only the orchestrator receives session tokens: it injects them into the sandbox as an
    # OpenShell credential, so no developer machine ever holds one.
    with Session() as db:
        job=None; ttl=int(env("SESSION_TTL_SECONDS","43200"))
        if req.job_id or req.agent==LOCAL_AGENT:
            job,p=job_session_principal(db,req)
            req=req.model_copy(update={"agent":LOCAL_AGENT,"repo":job.repo,"environment":job.environment})
            # A job session lives only as long as one run may take.
            ttl=min(ttl,job.max_runtime_seconds+JOB_SESSION_GRACE_SECONDS)
        else:
            user,groups=verify_user_token(req.user_token)
            p=Principal(kind="user",user_id=user,groups=groups,device_id=req.device_id,device_verified=req.device_verified)
        pol=select_policy(db,req.repo,req.environment,p.groups)
        if not pol: raise HTTPException(403,f"no policy allows {req.agent} on {bundles.normalize_repo(req.repo)} in {req.environment}")
        seat=seat_token_for(db,p.user_id) if claude_auth()=="seat" and req.agent=="claude" else None
        codex=codex_seat_for(db,p.user_id) if codex_auth()=="seat" and req.agent=="codex" else None
        try: compiled=compile_policy(pol.document,WORKSPACE,platform())
        except PolicyError as e: raise HTTPException(422,f"policy {pol.id} v{pol.version} is not valid here: {e}")
        g=grants(pol.document)
        phash=policy_hash({"openshell":compiled,"grants":g}); shash=policy_hash({"static":static_part(compiled),"grants":g})
        sid=str(uuid.uuid4())
        # A job always gets its own sandbox, whoever starts it: never a developer's interactive one.
        sandbox=sandbox_name(f"job-{job.id}" if job else p.user_id,req.repo,shash,job=bool(job))
        device=p.device_id or req.device_id
        token,token_hash=new_session_token(); expires=now()+timedelta(seconds=ttl)
        job_fields={"job_id":job.id,"trigger":req.trigger,"triggered_by":p.user_id if req.trigger=="manual" else "schedule"} if job else {}
        if job and req.trigger=="schedule": job.last_scheduled_at=now()
        db.add(AgentSession(id=sid,user_id=p.user_id,device_id=device,agent=req.agent,repo=req.repo,environment=req.environment,policy_id=pol.id,policy_version=pol.version,policy_hash=phash,sandbox_name=sandbox,**job_fields))
        db.add(SessionToken(session_id=sid,token_hash=token_hash,device_verified=p.device_verified,expires_at=expires))
        seat_fields={"claude_auth":"seat","seat_token_fingerprint":seat[1]} if seat else {}
        if codex: seat_fields={"codex_auth":"seat","codex_seat_fingerprint":codex.fingerprint,"codex_workspace":codex.account_id,"codex_plan":codex.plan}
        record(db,"session.create",p,source="policy-api",session_id=sid,data={"agent":req.agent,"repo":req.repo,"environment":req.environment,"groups":list(p.groups),"policy_id":pol.id,"policy_version":pol.version,"policy_hash":phash,"sandbox_name":sandbox,**job_fields,**seat_fields})
        db.commit()
        out={"session_id":sid,"session_token":token,"expires_at":expires.isoformat(),"user_id":p.user_id,"sandbox_name":sandbox,"policy_id":pol.id,"policy_version":pol.version,"policy":pol.document,"openshell_policy":compiled,"policy_hash":phash,"static_policy_hash":shash,"providers":sandbox_providers(sandbox,pol.document)}
        if job: out["job"]={**job_view(job),**job_fields}
        # Only the orchestrator reads this response; it passes the seat token to OpenShell as a provider credential.
        if seat: out["claude_seat_token"]=seat[0]
        out["claude_auth"]=claude_auth(); out["codex_auth"]=codex_auth()
        return out
@app.get("/v1/agent/sessions/{session_id}")
def get_session(session_id:str,p:Principal=Depends(require("user","service",service="sandbox-orchestrator"))):
    # Used by the credential broker with the caller's own token: only the owner can read a session.
    # Job sessions have no person behind a scheduled run, so the orchestrator reads those (and only
    # those) with its own credentials. Session tokens never can: a sandbox must not obtain credentials.
    with Session() as db:
        s=db.get(AgentSession,session_id); t=db.get(SessionToken,session_id)
        mine=s is not None and (bool(s.job_id) if p.kind=="service" else s.user_id==p.user_id)
        if not mine: raise HTTPException(404,"session not found")
        if not t or utc(t.expires_at)<=now(): raise HTTPException(410,"session expired")
        pol=pinned_policy(db,s)
        if not pol: raise HTTPException(409,"policy changed since session start; start a new session")
        return {"session_id":s.id,"user_id":s.user_id,"device_id":s.device_id,"device_verified":t.device_verified,"agent":s.agent,"repo":s.repo,"environment":s.environment,"expires_at":utc(t.expires_at).isoformat(),"policy_id":pol.id,"policy_version":pol.version,"policy_hash":s.policy_hash,"policy":pol.document}

def decide_permission(req,s,doc):
    # Default deny: only the actions listed here can ever be allowed.
    def decide(ok,allow_code,deny_code): return {"decision":"ALLOW" if ok else "DENY","reason_code":allow_code if ok else deny_code}
    if s.environment=="production": return {"decision":"DENY","reason_code":"PRODUCTION_ACCESS_DENIED"}
    if req.resource.startswith("s3://"):
        if "prod" in req.resource: return {"decision":"DENY","reason_code":"PRODUCTION_DATA"}
        return decide(bool(doc.get("aws",{}).get("role")),"AWS_ROLE_GRANTED","AWS_NOT_GRANTED")
    if req.action=="network_connect":
        # Exact host match only, mirroring what OpenShell enforces.
        host=host_of(req.resource).lower()
        return decide(host in {h.lower() for h in doc["network"]["allow"]},"NETWORK_ALLOWED","NETWORK_ENDPOINT_NOT_ALLOWED")
    if req.action=="process_exec":
        name=posixpath.basename(req.resource)
        if name in doc["process"].get("deny",[]): return {"decision":"DENY","reason_code":"PROCESS_DENIED"}
        return decide(name in doc["process"].get("allow",[]),"PROCESS_ALLOWED","PROCESS_NOT_ALLOWED")
    if req.action in ("file_read","file_write"):
        rw=[WORKSPACE,*doc["filesystem"].get("read_write",[])]
        roots=rw if req.action=="file_write" else [*rw,*doc["filesystem"]["read_only"]]
        return decide(req.resource.startswith("/") and under(req.resource,roots),"PATH_ALLOWED","PATH_NOT_ALLOWED")
    return {"decision":"DENY","reason_code":"UNKNOWN_ACTION"}
@app.post("/v1/permissions/check")
def check(req:PermissionReq,p:Principal=Depends(require("session"))):
    with Session() as db:
        s=db.get(AgentSession,p.session_id); pol=pinned_policy(db,s)
        # A superseded policy no longer authorizes anything; the agent must be relaunched.
        r=decide_permission(req,s,pol.document) if pol else {"decision":"DENY","reason_code":"POLICY_SUPERSEDED"}
        r={**r,"policy_id":s.policy_id,"policy_version":s.policy_version}
        record(db,"permission.check",p,source="policy-api",allowed=r["decision"]=="ALLOW",message=r["reason_code"],data={"action":req.action,"resource":req.resource,"repo":s.repo,"environment":s.environment,**r})
        db.commit()
        return r
@app.get("/v1/policies/effective")
def effective(repo:str|None=None,environment:str="development",p:Principal=Depends(require("user","session"))):
    with Session() as db:
        if p.kind=="session":
            pol=pinned_policy(db,db.get(AgentSession,p.session_id))
        else:
            if not repo: raise HTTPException(422,"repo is required")
            pol=select_policy(db,repo,environment,p.groups)
        if not pol: raise HTTPException(404,"no active policy")
        return {"id":pol.id,"version":pol.version,"policy":pol.document}
@app.post("/v1/policies/bundle")
def publish_bundle(envelope:dict=Body(...),p:Principal=Depends(require("service",service="policy-publisher"))):
    key=bundle_public_key()
    if "signature" in envelope:
        if not key: raise HTTPException(500,"POLICY_BUNDLE_PUBLIC_KEY is not configured")
        try: bundle=bundles.verify(envelope,key)
        except PolicyError as e: raise HTTPException(422,str(e))
        signed,key_id=True,envelope.get("key_id")
    elif env("AUTH_MODE","oidc")=="dev" and not key:
        bundle,signed,key_id=envelope.get("bundle",envelope),False,None
    else:
        raise HTTPException(422,"bundle must be signed")
    with Session() as db:
        r=apply_bundle(db,bundle,signed=signed,key_id=key_id,publisher=p); db.commit()
        return r
@app.get("/v1/policies/bundle/current")
def current_bundle(p:Principal=Depends(require("user","service"))):
    with Session() as db:
        b=db.scalar(select(PolicyBundle).order_by(PolicyBundle.serial.desc()).limit(1))
        if not b: raise HTTPException(404,"no bundle published")
        return {"serial":b.serial,"git_commit":b.git_commit,"sha256":b.sha256,"signed":b.signed,"key_id":b.key_id,"loaded_at":utc(b.loaded_at).isoformat(),
                "active":[f"{x.id}@{x.version}" for x in db.scalars(select(Policy).where(Policy.active.is_(True)).order_by(Policy.priority.desc()))]}
@app.post("/v1/audit/events")
def audit(req:AuditReq,p:Principal=Depends(require("user","session","service"))):
    allowed=ocsf.SERVICE_EVENT_TYPES.get(p.user_id,set()) if p.kind=="service" else ocsf.CLIENT_EVENT_TYPES
    if req.event_type not in allowed: raise HTTPException(422,f"{p.kind} callers cannot report {req.event_type!r}")
    with Session() as db:
        session_id=p.session_id or req.session_id
        if p.kind=="service":
            if not req.user_id: raise HTTPException(422,"service events must name user_id")
            actor=Principal(kind="user",user_id=req.user_id,device_id=req.device_id)
        else:
            # A user may only report on their own sessions; actor comes from the token.
            if session_id and p.kind=="user":
                s=db.get(AgentSession,session_id)
                if not s or s.user_id!=p.user_id: raise HTTPException(404,"session not found")
            actor=p
        record(db,req.event_type,actor,source=p.user_id if p.kind=="service" else f"{p.kind}-client",session_id=session_id,success=req.success,message=req.message,data=req.data)
        if req.event_type=="llm.request" and p.kind=="service" and req.data.get("provider") in LLM_PROVIDERS:
            # Tokens count toward the person's daily limits once the response has ended (app/usage.py).
            usage.add_tokens(db,req.user_id,req.data["provider"],req.data.get("usage"))
        db.commit()
    return {"accepted":True}

# --- incident response and SIEM ---------------------------------------------

class RevokeReq(BaseModel):
    session_id:str|None=None; user_id:str|None=None; device_id:str|None=None; job_id:str|None=None; all:bool=False; reason:str=Field(min_length=1,max_length=500)

@app.post("/v1/admin/sessions/revoke")
def revoke(req:RevokeReq,p:Principal=Depends(require("admin"))):
    """Kill switch: expire session tokens so permission checks fail and no new credentials are issued.

    Already-issued STS/GitHub credentials stay valid until they expire (<= 1h by default);
    see docs/incident-response.md for stopping sandboxes and revoking those.
    """
    selectors={k:v for k,v in {"session_id":req.session_id,"user_id":req.user_id,"device_id":req.device_id,"job_id":req.job_id}.items() if v}
    if not selectors and not req.all: raise HTTPException(422,"give session_id, user_id, device_id, job_id, or all=true")
    if selectors and req.all: raise HTTPException(422,"all=true cannot be combined with selectors")
    with Session() as db:
        q=select(SessionToken,AgentSession).join(AgentSession,AgentSession.id==SessionToken.session_id)
        for k,v in selectors.items(): q=q.where(getattr(AgentSession,"id" if k=="session_id" else k)==v)
        t0=now(); revoked=[]
        for t,s in db.execute(q):
            if utc(t.expires_at)>t0: t.expires_at=t0; revoked.append({"session_id":s.id,"user_id":s.user_id,"device_id":s.device_id,"sandbox_name":s.sandbox_name})
        record(db,"session.revoke",p,source="policy-api",message=req.reason,data={"selectors":selectors,"all":req.all,"reason":req.reason,"count":len(revoked),"sessions":revoked[:100]})
        db.commit()
        # Full list: the orchestrator tears down every sandbox and credential it names.
        return {"revoked":len(revoked),"sessions":revoked}

@app.get("/v1/audit/events")
def audit_events(after_id:int=0,limit:int=500,p:Principal=Depends(require("admin","service",service="siem"))):
    """Pull API for SIEM collectors: OCSF events with id > after_id, oldest first."""
    limit=max(1,min(int(limit),5000))
    with Session() as db:
        rows=db.scalars(select(AuditEvent).where(AuditEvent.id>after_id).order_by(AuditEvent.id).limit(limit)).all()
        # tether_chain: each event's place in the hash chain, so whatever the SIEM keeps is also a set of anchors
        # for tether-audit-verify (docs/operations.md, 7).
        return {"events":[{"id":r.id,**r.payload,"tether_chain":{"prev_hash":r.prev_hash,"hash":r.hash}} for r in rows],
                "next_after_id":rows[-1].id if rows else after_id}

# --- LLM gateway --------------------------------------------------------------

class IntrospectReq(BaseModel):
    session_token:str=Field(min_length=1,max_length=256)

@app.post("/v1/sessions/introspect")
def introspect(req:IntrospectReq,p:Principal=Depends(require("service",service="llm-gateway"))):
    """Resolve a session token for the LLM gateway: who, which session, and the model grants.

    Only active sessions on a still-active policy version resolve; revoked, expired and
    superseded sessions are refused, which is how the kill switch reaches model access.
    """
    if not req.session_token.startswith(SESSION_TOKEN_PREFIX): raise HTTPException(401,"not a session token")
    with Session() as db:
        t=db.scalar(select(SessionToken).where(SessionToken.token_hash==hash_token(req.session_token)))
        if not t or utc(t.expires_at)<=now(): raise HTTPException(401,"invalid or expired session token")
        s=db.get(AgentSession,t.session_id); pol=pinned_policy(db,s)
        if not pol: raise HTTPException(401,"session policy superseded")
        if s.environment=="production": raise HTTPException(403,"production sessions have no model access")
        bypasses=[b for b in open_bypasses(db) if bypass_applies(b,s,pol)]
        db.commit()  # records expiries noticed by open_bypasses
        return {"session_id":s.id,"user_id":s.user_id,"device_id":s.device_id,"agent":s.agent,"repo":s.repo,"environment":s.environment,
                "policy_id":pol.id,"policy_version":pol.version,"llm":pol.document.get("llm") or {},"expires_at":utc(t.expires_at).isoformat(),
                "guardrails":pol.document.get("guardrails"),"guardrail_bypasses":[bypass_view(b) for b in bypasses]}

# --- daily model limits per person (ADR 0002, B2) -----------------------------------

LLM_PROVIDERS=("anthropic","openai","local")

class ReserveReq(BaseModel):
    session_id:str=Id; user_id:str=Id; provider:str=Field(pattern="^(anthropic|openai|local)$")

@app.post("/v1/llm/usage/reserve")
def reserve_usage(req:ReserveReq,p:Principal=Depends(require("service",service="llm-gateway"))):
    """Count one model request against the person's daily limits (the session's policy, llm.daily_limits).

    429 when a limit is reached, with retry_after until the day ends in USAGE_TIMEZONE. The gateway calls
    this before anything is sent upstream; tokens are added later from its llm.request event.
    """
    with Session() as db:
        s=db.get(AgentSession,req.session_id)
        if not s or s.user_id!=req.user_id: raise HTTPException(404,"session not found")
        pol=pinned_policy(db,s)
        if not pol: raise HTTPException(401,"session policy superseded")
        limits=(pol.document.get("llm") or {}).get("daily_limits") or {}
    try: used=usage.reserve(Session,req.user_id,req.provider,limits)
    except usage.LimitReached as e:
        raise HTTPException(429,{"message":str(e),"limit":e.limit,"value":e.value,"retry_after":e.retry_after},headers={"retry-after":str(e.retry_after)})
    return {"usage":used,"limits":limits}

@app.get("/v1/admin/llm/usage")
def llm_usage(day:str|None=Query(default=None,pattern=r"^\d{4}-\d{2}-\d{2}$"),user_id:str|None=Query(default=None,max_length=128),
              p:Principal=Depends(require("admin"))):
    """Model use per person for one day (default: today in USAGE_TIMEZONE), most tokens first."""
    day=day or usage.today()
    with Session() as db:
        q=select(LlmUsageDaily).where(LlmUsageDaily.day==day)
        if user_id: q=q.where(LlmUsageDaily.user_id==user_id)
        by_user={}
        for r in db.scalars(q): by_user.setdefault(r.user_id,[]).append(r)
    people=[{"user_id":u,**usage.usage_view(rows,day)} for u,rows in by_user.items()]
    people.sort(key=lambda x:(-x["tokens"],-x["requests"],x["user_id"]))
    return {"day":day,"timezone":str(usage.zone()),"users":people}

@app.get("/v1/llm/usage")
def my_llm_usage(p:Principal=Depends(require("user","session"))):
    """The caller's own model use today."""
    day=usage.today()
    with Session() as db:
        rows=db.scalars(select(LlmUsageDaily).where(LlmUsageDaily.user_id==p.user_id,LlmUsageDaily.day==day)).all()
    return {"user_id":p.user_id,"timezone":str(usage.zone()),**usage.usage_view(rows,day)}

# --- prompt and response content (ADR 0001, D5) -----------------------------------

CONTENT_MAX_CHARS=int(os.environ.get("CONTENT_MAX_CHARS",str(16*1024*1024)))

class ContentReq(BaseModel):
    session_id:str=Id; user_id:str=Id; request_id:str=Field(min_length=1,max_length=64)
    direction:str=Field(pattern="^(request|response)$"); content:str=Field(max_length=CONTENT_MAX_CHARS); truncated:bool=False

def content_keyring(optional=False):
    """The content keyring (app.content_keys). No key: 503, or None when optional. Malformed keys: always 503."""
    try: ring=content_keys.load()
    except content_keys.KeyringError as e: raise HTTPException(503,f"content keys are misconfigured: {e}")
    # No key, no storage: the gateway then refuses the model request instead of running it unaudited.
    if ring is None and not optional: raise HTTPException(503,"CONTENT_ENCRYPTION_KEY is not configured")
    return ring

def decrypt_body(ring,row):
    try: return ring.decrypt(row.key_id,row.ciphertext).decode()
    except content_keys.MissingKey as e: raise HTTPException(500,f"content was encrypted with key {e.key_id!r}, which is not configured")
    except InvalidToken: raise HTTPException(500,"content cannot be decrypted with the configured key")

def encrypted_row(ring,raw,**fields):
    key_id,token=ring.encrypt(raw)
    return LlmContent(id=str(uuid.uuid4()),sha256=hashlib.sha256(raw).hexdigest(),size=len(raw),ciphertext=token,key_id=key_id,**fields)

@app.post("/v1/audit/content")
def store_content(req:ContentReq,p:Principal=Depends(require("service",service="llm-gateway"))):
    """Store one prompt or response body for the LLM gateway. The audit event gets only its id and hash."""
    ring=content_keyring(); raw=req.content.encode()
    with Session() as db:
        s=db.get(AgentSession,req.session_id)
        if not s or s.user_id!=req.user_id: raise HTTPException(404,"session not found")
        row=encrypted_row(ring,raw,session_id=s.id,request_id=req.request_id,direction=req.direction,truncated=req.truncated)
        db.add(row)
        record(db,"llm.content",Principal(kind="user",user_id=s.user_id,device_id=s.device_id),source=p.user_id,session_id=s.id,
               data={"content_id":row.id,"request_id":row.request_id,"direction":row.direction,"sha256":row.sha256,"size":row.size,"truncated":row.truncated})
        db.commit()
        return {"content_id":row.id,"sha256":row.sha256}

@app.get("/v1/audit/content")
def list_content(session_id:str|None=None,request_id:str|None=None,p:Principal=Depends(require("admin"))):
    """Content metadata (no bodies) for one session or request."""
    if not session_id and not request_id: raise HTTPException(422,"give session_id or request_id")
    with Session() as db:
        q=select(LlmContent).order_by(LlmContent.created_at)
        if session_id: q=q.where(LlmContent.session_id==session_id)
        if request_id: q=q.where(LlmContent.request_id==request_id)
        return {"contents":[{"content_id":r.id,"session_id":r.session_id,"request_id":r.request_id,"direction":r.direction,"sha256":r.sha256,
                             "size":r.size,"truncated":r.truncated,"created_at":utc(r.created_at).isoformat()} for r in db.scalars(q.limit(1000))]}

@app.get("/v1/audit/content/{content_id}")
def read_content(content_id:str,reason:str=Query(min_length=1,max_length=500),p:Principal=Depends(require("admin"))):
    """Decrypt one body for an investigation. Every read is audited with the reader and the reason."""
    ring=content_keyring()
    with Session() as db:
        row=db.get(LlmContent,content_id)
        # Purged content is gone, like content that never existed: 404 either way. The llm.content
        # event (id, hash, size) and the audit.content.purge event remain.
        if not row: raise HTTPException(404,"content not found (it may have been purged after the retention period)")
        text=decrypt_body(ring,row)
        record(db,"audit.content.read",p,source="policy-api",session_id=row.session_id,message=reason,
               data={"content_id":row.id,"request_id":row.request_id,"direction":row.direction,"reason":reason})
        db.commit()
        return {"content_id":row.id,"session_id":row.session_id,"request_id":row.request_id,"direction":row.direction,
                "sha256":row.sha256,"truncated":row.truncated,"content":text}

# --- content retention and legal hold (ADR 0001, D5) -------------------------------

HOLD_SCOPES=("user","session","job")
# Who purges when no administrator does: the CronJob CLI and the in-process loop.
RETENTION_ACTOR=Principal(kind="service",user_id="content-retention")
log=logging.getLogger("policy-api")

def int_env(name,default,minimum):
    raw=env(name,default).strip() or default
    try: v=int(raw)
    except ValueError: raise ValueError(f"{name} must be an integer, got {raw!r}") from None
    if v<minimum: raise ValueError(f"{name} must be at least {minimum}, got {v}")
    return v

def content_retention_days():
    """Days prompt/response bodies are kept (default 90). Values below 1 are a misconfiguration and
    raise instead of being clamped or defaulted: 0 would destroy every body at the next purge, and
    silently falling back to 90 would hide a setting that legal/privacy asked for."""
    return int_env("CONTENT_RETENTION_DAYS","90",1)

def content_purge_interval():
    """Seconds between in-process purges; 0 (the default) leaves purging to the CronJob."""
    return int_env("CONTENT_PURGE_INTERVAL_SECONDS","0",0)

class HoldReq(BaseModel):
    scope:str=Field(pattern="^(user|session|job)$"); value:str=Field(min_length=1,max_length=256); reason:str=Field(min_length=1,max_length=500)

def hold_view(h):
    return {"id":h.id,"scope":h.scope,"value":h.value,"reason":h.reason,"created_by":h.created_by,"created_at":utc(h.created_at).isoformat(),
            "released_by":h.released_by,"released_at":utc(h.released_at).isoformat() if h.released_at else None}

def held():
    """SQL condition: this llm_contents row is under an open hold. It is part of the DELETE itself,
    so a hold committed before the statement runs wins even over a purge that already picked the row."""
    is_open=ContentHold.released_at.is_(None)
    by_session=exists().where(is_open,ContentHold.scope=="session",ContentHold.value==LlmContent.session_id).correlate(LlmContent)
    by_owner=exists().where(is_open,AgentSession.id==LlmContent.session_id,or_(
        and_(ContentHold.scope=="user",ContentHold.value==AgentSession.user_id),
        and_(ContentHold.scope=="job",ContentHold.value==AgentSession.job_id))).correlate(LlmContent)
    return or_(by_session,by_owner)

def purge_contents(actor,*,trigger,dry_run=False,at=None,batch_size=None):
    """Delete bodies older than CONTENT_RETENTION_DAYS that no open hold covers, in batches.

    Age is compared in Python with utc(), not in SQL: SQLite stores timestamps as naive strings and
    such comparisons were unreliable here before. Rows are scanned by primary key (keyset), metadata
    columns only. Idempotent and safe to run concurrently: each batch deletes by id with the hold
    check in the same statement, so a row is deleted once and counted by the run that deleted it.
    Emits exactly one audit.content.purge event with counts only, also when the run fails."""
    days=content_retention_days(); batch=batch_size or int_env("CONTENT_PURGE_BATCH_SIZE","500",1)
    cutoff=(at or now())-timedelta(days=days)
    # expired: past the cutoff; held: of those, under an open hold at scan time; deleted: by this run.
    stats={"expired":0,"held":0,"deleted":0,"open_holds":0}; error=None
    try:
        with Session() as db:
            holds={(h.scope,h.value) for h in db.scalars(select(ContentHold).where(ContentHold.released_at.is_(None)))}
            stats["open_holds"]=len(holds); last=""
            while True:
                rows=db.execute(select(LlmContent.id,LlmContent.session_id,LlmContent.created_at,AgentSession.user_id,AgentSession.job_id)
                                .outerjoin(AgentSession,AgentSession.id==LlmContent.session_id)
                                .where(LlmContent.id>last).order_by(LlmContent.id).limit(batch)).all()
                if not rows: break
                last=rows[-1].id; doomed=[]
                for r in rows:
                    if utc(r.created_at)>=cutoff: continue
                    stats["expired"]+=1
                    if {("session",r.session_id),("user",r.user_id),("job",r.job_id)}&holds: stats["held"]+=1
                    else: doomed.append(r.id)
                if doomed and not dry_run:
                    res=db.execute(delete(LlmContent).where(LlmContent.id.in_(doomed),~held()).execution_options(synchronize_session=False))
                    stats["deleted"]+=res.rowcount; db.commit()
    except Exception as e:
        error=e; raise
    finally:
        # Expired, not held at scan time, and not deleted here: removed by a concurrent purge or held meanwhile.
        stats["skipped_other"]=0 if dry_run else stats["expired"]-stats["held"]-stats["deleted"]
        out={"trigger":trigger,"dry_run":dry_run,"retention_days":days,"cutoff":cutoff.isoformat(),**stats}
        if dry_run: out["would_delete"]=stats["expired"]-stats["held"]
        if error is not None: out["error"]=type(error).__name__
        with Session() as db:
            record(db,"audit.content.purge",actor,source="policy-api",success=error is None,
                   message=f"{'dry run: ' if dry_run else ''}{out.get('would_delete',stats['deleted'])} content bodies past {days} days",data=out)
            db.commit()
    return out

async def purge_loop(interval):
    while True:
        try: await asyncio.to_thread(purge_contents,RETENTION_ACTOR,trigger="schedule")
        except Exception: log.exception("content purge failed")
        await asyncio.sleep(interval)

def anchor_once():
    """Verify the chain and write its committed head to the log as a JSON line (the SIEM keeps it off the
    server: an anchor for tether-audit-verify --siem). Not an audit event: it would move the head it reports."""
    with Session() as db: r=audit_chain.verify(db)
    t=time.time()
    metrics.chain.update(ok=r["ok"],checked=t,events=r["events"])
    anchor={"head_id":r.get("head_id"),"head_hash":r.get("head_hash"),"events":r["events"],"ok":r["ok"]}
    if not r["ok"]: anchor.update(broken_at=r.get("broken_at"),reason=r.get("reason"))
    ocsf.log.info(json.dumps({"time":int(t*1000),"tether_audit_anchor":anchor},separators=(",",":")))
    metrics.chain["anchor_emitted"]=t
    return anchor

async def anchor_loop(interval):
    while True:
        try: await asyncio.to_thread(anchor_once)
        except Exception: log.exception("audit chain anchor failed")
        await asyncio.sleep(interval)

@app.get("/v1/metrics")
def prometheus_metrics(p:Principal=Depends(require("service",service=("metrics","siem")))):
    """Prometheus text format (app/metrics.py; alert rules in infra/monitoring/)."""
    t=now()
    with Session() as db:
        head=db.scalar(select(AuditEvent).order_by(AuditEvent.id.desc()).limit(1))
        jobs=db.execute(select(AgentJob.status,func.count()).group_by(AgentJob.status)).all()
        gauges=[
            ("tether_build_info","Installed Tether version",[({"version":env("TETHER_VERSION","unknown")},1)]),
            ("tether_sessions_active","Agent sessions whose token has not expired",
             [({},db.scalar(select(func.count()).select_from(SessionToken).where(SessionToken.expires_at>t)))]),
            ("tether_jobs","Local-agent jobs by status",[({"status":s},n) for s,n in jobs]),
            ("tether_guardrail_bypasses_open","Break-glass guardrail bypasses in force",
             [({},db.scalar(select(func.count()).select_from(GuardrailBypass).where(GuardrailBypass.ended_at.is_(None),GuardrailBypass.expires_at>t)))]),
            ("tether_content_holds_open","Legal holds on stored content",
             [({},db.scalar(select(func.count()).select_from(ContentHold).where(ContentHold.released_at.is_(None))))]),
            ("tether_audit_last_event_id","Id of the newest audit event",[({},head.id if head else 0)]),
            ("tether_audit_last_event_timestamp_seconds","When the newest audit event was written",
             [({},utc(head.created_at).timestamp() if head else 0)]),
        ]
    return Response(metrics.render(gauges,env("HOST_METRICS_FILE") or None),media_type="text/plain; version=0.0.4; charset=utf-8")

@app.get("/v1/admin/audit/chain")
def audit_chain_status(p:Principal=Depends(require("admin","service",service="siem"))):
    """Verify the audit hash chain; compare head_hash with a copy kept off the server."""
    with Session() as db: return audit_chain.verify(db)

@app.post("/v1/admin/audit/content/purge")
def purge_content(dry_run:bool=False,p:Principal=Depends(require("admin"))):
    """Run the retention purge now. dry_run=true only counts. Normally run by `python -m app.purge`."""
    return purge_contents(p,trigger="api",dry_run=dry_run)

# --- content key rotation (ADR 0002, P3) --------------------------------------------

REKEY_ACTOR=Principal(kind="service",user_id="content-rekey")

def content_key_usage(db):
    usage=dict(db.execute(select(LlmContent.key_id,func.count()).group_by(LlmContent.key_id)).all())
    # Seat tokens use the same keyring: a key they still use is not removable either.
    for model in (ClaudeSeatToken,CodexSeat):
        for key_id,n in db.execute(select(model.key_id,func.count()).group_by(model.key_id)).all():
            usage[key_id]=usage.get(key_id,0)+n
    return usage

def rekey_seat_tokens(db,ring,stats,dry_run):
    """Claude seat tokens and Codex seats on an old key, moved to the active one (few rows: one pass)."""
    rows=[*db.scalars(select(ClaudeSeatToken).where(ClaudeSeatToken.key_id!=ring.active)),
          *db.scalars(select(CodexSeat).where(CodexSeat.key_id!=ring.active).with_for_update())]
    for r in rows:
        stats["candidates"]+=1
        try: raw=ring.decrypt(r.key_id,r.ciphertext)
        except content_keys.MissingKey:
            stats["missing_keys"][r.key_id]=stats["missing_keys"].get(r.key_id,0)+1; continue
        except InvalidToken:
            stats["failed"]+=1; continue
        if dry_run: continue
        r.key_id,r.ciphertext=ring.encrypt(raw); stats["rekeyed"]+=1
    if not dry_run: db.commit()

def rekey_contents(actor,*,trigger,dry_run=False,batch_size=None):
    """Re-encrypt bodies that are not on the active key with the active key, in batches.

    Each row is rewritten only if it is still on the key it was read with (compare-and-set on
    key_id), so a concurrent rekey or purge never loses or double-counts a row. Rows whose key is
    not in the ring are left alone and counted under missing_keys: removing a key before its rows
    were moved makes them unreadable, and this is how that shows. Plaintext hashes (sha256) do not
    change. Emits one audit.content.rekey event with counts only, also when the run fails."""
    ring=content_keyring(); batch=batch_size or int_env("CONTENT_REKEY_BATCH_SIZE","50",1)
    stats={"active":ring.active,"candidates":0,"rekeyed":0,"failed":0,"missing_keys":{}}; error=None
    try:
        with Session() as db:
            last=""
            while True:
                rows=db.execute(select(LlmContent.id,LlmContent.key_id,LlmContent.ciphertext)
                                .where(LlmContent.key_id!=ring.active,LlmContent.id>last).order_by(LlmContent.id).limit(batch)).all()
                if not rows: break
                last=rows[-1].id
                for r in rows:
                    stats["candidates"]+=1
                    try: raw=ring.decrypt(r.key_id,r.ciphertext)
                    except content_keys.MissingKey:
                        stats["missing_keys"][r.key_id]=stats["missing_keys"].get(r.key_id,0)+1; continue
                    except InvalidToken:
                        stats["failed"]+=1; continue
                    if dry_run: continue
                    key_id,token=ring.encrypt(raw)
                    res=db.execute(update(LlmContent).where(LlmContent.id==r.id,LlmContent.key_id==r.key_id)
                                   .values(ciphertext=token,key_id=key_id).execution_options(synchronize_session=False))
                    stats["rekeyed"]+=res.rowcount
                if not dry_run: db.commit()
            rekey_seat_tokens(db,ring,stats,dry_run)
    except Exception as e:
        error=e; raise
    finally:
        out={"trigger":trigger,"dry_run":dry_run,**stats}
        if dry_run: out["would_rekey"]=stats["candidates"]-stats["failed"]-sum(stats["missing_keys"].values())
        if error is not None: out["error"]=type(error).__name__
        with Session() as db:
            out["remaining"]=content_key_usage(db)
            record(db,"audit.content.rekey",actor,source="policy-api",success=error is None and not stats["failed"] and not stats["missing_keys"],
                   message=f"{'dry run: ' if dry_run else ''}{out.get('would_rekey',stats['rekeyed'])} content bodies moved to key {ring.active}",data=out)
            db.commit()
    return out

@app.get("/v1/admin/audit/content/keys")
def content_key_status(p:Principal=Depends(require("admin"))):
    """Key ids in the ring and how many bodies each one encrypts. Never returns key material.
    removable: configured ids no body uses (safe to drop); missing: ids bodies use that are not configured."""
    ring=content_keyring()
    with Session() as db: usage=content_key_usage(db)
    return {"active":ring.active,"configured":ring.ids,"rows_by_key":usage,
            "removable":[k for k in ring.ids[1:] if not usage.get(k)],"missing":sorted(k for k in usage if k not in ring.ids)}

@app.post("/v1/admin/audit/content/rekey")
def rekey_content(dry_run:bool=False,p:Principal=Depends(require("admin"))):
    """Move bodies to the active key now. For large stores prefer `python -m app.rekey`."""
    return rekey_contents(p,trigger="api",dry_run=dry_run)

@app.post("/v1/admin/audit/content/holds")
def start_hold(req:HoldReq,p:Principal=Depends(require("admin"))):
    """Legal hold: content of this user, session or job is kept past retention until the hold is released."""
    with Session() as db:
        h=ContentHold(id=str(uuid.uuid4()),scope=req.scope,value=req.value,reason=req.reason,created_by=p.user_id,created_at=now())
        db.add(h)
        record(db,"audit.content.hold.start",p,source="policy-api",message=req.reason,data=hold_view(h))
        db.commit()
        return hold_view(h)

@app.get("/v1/admin/audit/content/holds")
def list_holds(include_released:bool=False,p:Principal=Depends(require("admin"))):
    with Session() as db:
        q=select(ContentHold).order_by(ContentHold.created_at)
        if not include_released: q=q.where(ContentHold.released_at.is_(None))
        return {"holds":[hold_view(h) for h in db.scalars(q.limit(1000))]}

@app.delete("/v1/admin/audit/content/holds/{hold_id}")
def release_hold(hold_id:str,reason:str=Query(min_length=1,max_length=500),p:Principal=Depends(require("admin"))):
    """Release a hold. Its content becomes subject to the normal retention purge again."""
    with Session() as db:
        h=db.get(ContentHold,hold_id)
        if not h or h.released_at: raise HTTPException(404,"no open hold with this id")
        h.released_at,h.released_by=now(),p.user_id
        record(db,"audit.content.hold.end",p,source="policy-api",message=reason,data={**hold_view(h),"release_reason":reason})
        db.commit()
        return hold_view(h)

# --- local-agent jobs (ADR 0001, D1) -----------------------------------------------

LOCAL_AGENT="local"
JOB_SESSION_GRACE_SECONDS=300
JOB_STATUSES=("pending","approved","rejected","disabled")

class JobReq(BaseModel):
    name:str=Field(min_length=1,max_length=128); repo:str=Field(min_length=1,max_length=1024); environment:str="development"
    model:str=Field(min_length=1,max_length=256); task:str=Field(min_length=1,max_length=20000)
    interval_minutes:int|None=None; max_runtime_seconds:int=Field(default=3600,gt=0)

class DecisionReq(BaseModel):
    reason:str=Field(min_length=1,max_length=500)

def job_view(j):
    iso=lambda d: utc(d).isoformat() if d else None
    return {"id":j.id,"name":j.name,"owner":j.owner,"repo":j.repo,"environment":j.environment,"model":j.model,"task":j.task,
            "interval_minutes":j.interval_minutes,"max_runtime_seconds":j.max_runtime_seconds,"status":j.status,
            "requested_at":iso(j.requested_at),"decided_by":j.decided_by,"decided_at":iso(j.decided_at),"decision_reason":j.decision_reason,
            "last_scheduled_at":iso(j.last_scheduled_at)}

def job_is_due(j,at):
    return bool(j.interval_minutes) and (j.last_scheduled_at is None or utc(j.last_scheduled_at)+timedelta(minutes=j.interval_minutes)<=at)

def job_session_principal(db,req):
    """Who a job session belongs to, and whether this run may start at all."""
    if not req.job_id: raise HTTPException(403,"local agents run only as administrator-approved jobs")
    job=db.get(AgentJob,req.job_id)
    if not job: raise HTTPException(404,"job not found")
    if job.status!="approved": raise HTTPException(403,f"job is {job.status}, not approved")
    tokens=db.scalars(select(SessionToken).join(AgentSession,AgentSession.id==SessionToken.session_id).where(AgentSession.job_id==job.id))
    if any(utc(t.expires_at)>now() for t in tokens): raise HTTPException(409,"this job is already running")
    if req.trigger=="manual":
        user,groups=verify_user_token(req.user_token)
        p=Principal(kind="user",user_id=user,groups=groups,device_id=req.device_id,device_verified=req.device_verified)
        if user!=job.owner and not is_admin(p): raise HTTPException(403,"only the job owner or an administrator can run this job")
        return job,p
    if req.trigger=="schedule":
        # The schedule is enforced here, not by the orchestrator: stolen orchestrator credentials
        # cannot run a job more often than it was approved for.
        if not job.interval_minutes: raise HTTPException(403,"job has no schedule")
        if not job_is_due(job,now()): raise HTTPException(409,"job is not due yet")
        return job,Principal(kind="user",user_id=f"job:{job.id}",device_id="scheduler")
    raise HTTPException(422,"job sessions need trigger manual or schedule")

@app.post("/v1/agent/jobs")
def request_job(req:JobReq,p:Principal=Depends(require("user"))):
    """Ask for a local-agent job. It stays pending until an administrator other than the requester approves it."""
    if req.environment not in bundles.ENVIRONMENTS: raise HTTPException(422,f"unknown environment {req.environment!r}")
    if req.environment=="production": raise HTTPException(422,"agents do not run against production")
    min_interval=int(env("AGENT_JOB_MIN_INTERVAL_MINUTES","15")); max_runtime=int(env("AGENT_JOB_MAX_RUNTIME_SECONDS","14400"))
    if req.interval_minutes is not None and req.interval_minutes<min_interval: raise HTTPException(422,f"interval_minutes must be at least {min_interval}")
    if req.max_runtime_seconds>max_runtime: raise HTTPException(422,f"max_runtime_seconds must be at most {max_runtime}")
    # Jobs run against a remote repository the orchestrator clones, never a local path.
    if bundles.normalize_repo(req.repo).startswith("local:"): raise HTTPException(422,"repo must be a remote repository URL")
    with Session() as db:
        j=AgentJob(id=str(uuid.uuid4()),owner=p.user_id,status="pending",requested_at=now(),**req.model_dump())
        db.add(j)
        record(db,"agent.job.request",p,source="policy-api",message=req.name,data={k:v for k,v in job_view(j).items() if k!="task"}|{"task_sha256":hashlib.sha256(req.task.encode()).hexdigest()})
        db.commit()
        return job_view(j)

@app.get("/v1/agent/jobs")
def list_jobs(status:str|None=None,p:Principal=Depends(require("user"))):
    """Your own jobs; administrators see every job."""
    with Session() as db:
        q=select(AgentJob).order_by(AgentJob.requested_at.desc())
        if not is_admin(p): q=q.where(AgentJob.owner==p.user_id)
        if status: q=q.where(AgentJob.status==status)
        return {"jobs":[job_view(j) for j in db.scalars(q.limit(500))]}

@app.get("/v1/agent/jobs/due")
def due_jobs(p:Principal=Depends(require("service",service="sandbox-orchestrator"))):
    """Approved, scheduled jobs whose interval has passed. The Policy API re-checks at session creation."""
    with Session() as db:
        at=now()
        return {"jobs":[{"id":j.id,"name":j.name} for j in db.scalars(select(AgentJob).where(AgentJob.status=="approved",AgentJob.interval_minutes.is_not(None))) if job_is_due(j,at)]}

def decide(job_id,to,allowed_from,event,reason,p):
    with Session() as db:
        j=db.get(AgentJob,job_id)
        if not j: raise HTTPException(404,"job not found")
        if j.status not in allowed_from: raise HTTPException(409,f"job is {j.status}")
        # Separation of duties: nobody approves their own job.
        # SINGLE_ADMIN_APPROVAL=1 (an organization with one administrator) allows it, and the record says so.
        self_approved=to=="approved" and j.owner==p.user_id
        if self_approved and env("SINGLE_ADMIN_APPROVAL")!="1": raise HTTPException(403,"a job must be approved by an administrator other than its owner")
        j.status,j.decided_by,j.decided_at,j.decision_reason=to,p.user_id,now(),reason
        record(db,event,p,source="policy-api",message=reason,data={"job_id":j.id,"name":j.name,"owner":j.owner,"status":to,"reason":reason,"self_approved":self_approved,
                                                                   "task_sha256":hashlib.sha256(j.task.encode()).hexdigest()})
        db.commit()
        return job_view(j)

@app.post("/v1/admin/agent/jobs/{job_id}/approve")
def approve_job(job_id:str,req:DecisionReq,p:Principal=Depends(require("admin"))):
    return decide(job_id,"approved",("pending",),"agent.job.approve",req.reason,p)

@app.post("/v1/admin/agent/jobs/{job_id}/reject")
def reject_job(job_id:str,req:DecisionReq,p:Principal=Depends(require("admin"))):
    return decide(job_id,"rejected",("pending",),"agent.job.reject",req.reason,p)

@app.post("/v1/admin/agent/jobs/{job_id}/disable")
def disable_job(job_id:str,req:DecisionReq,p:Principal=Depends(require("admin"))):
    """Stop future runs. A run in progress is stopped with the kill switch (revoke by job_id)."""
    return decide(job_id,"disabled",("pending","approved"),"agent.job.disable",req.reason,p)

@app.post("/v1/agent/sessions/{session_id}/end")
def end_session(session_id:str,p:Principal=Depends(require("service",service="sandbox-orchestrator"))):
    """The orchestrator ends a job session when its run is over, so the token dies with the sandbox."""
    with Session() as db:
        s=db.get(AgentSession,session_id); t=db.get(SessionToken,session_id)
        if not s or not t or not s.job_id: raise HTTPException(404,"no job session with this id")
        if utc(t.expires_at)>now():
            t.expires_at=now()
            record(db,"session.end",Principal(kind="user",user_id=s.user_id,device_id=s.device_id),source="sandbox-orchestrator",session_id=s.id,
                   data={"job_id":s.job_id,"trigger":s.trigger})
        db.commit()
        return {"ended":session_id}

# --- job run results ------------------------------------------------------------------
# The sandbox (and its workspace) is deleted when a run ends, so what the run produced is kept here
# for the job's owner: the agent's final answer, the end of its log, and its changes as a patch.

RESULT_PARTS=("output","log","diff")

class RunResultReq(BaseModel):
    session_id:str=Id; returncode:int|None=None; timed_out:bool=False; error:str|None=Field(default=None,max_length=1000)
    output:str=Field(default="",max_length=300_000); output_truncated:bool=False
    log:str=Field(default="",max_length=20_000)
    diff:str=Field(default="",max_length=2_200_000); diff_truncated:bool=False

def job_for_reader(db,job_id,p):
    j=db.get(AgentJob,job_id)
    # Someone else's job looks like no job at all.
    if not j or (j.owner!=p.user_id and not is_admin(p)): raise HTTPException(404,"job not found")
    return j

@app.post("/v1/agent/jobs/{job_id}/runs")
def store_run_result(job_id:str,req:RunResultReq,p:Principal=Depends(require("service",service="sandbox-orchestrator"))):
    with Session() as db:
        s=db.get(AgentSession,req.session_id)
        if not s or s.job_id!=job_id: raise HTTPException(404,"no session of this job with this id")
        if db.get(AgentJobRun,s.id): raise HTTPException(409,"the result of this run is already stored")
        f=content_keyring(optional=True)  # no key: keep the outcome, not the bodies (never store them in the clear)
        run=AgentJobRun(session_id=s.id,job_id=job_id,returncode=req.returncode,timed_out=req.timed_out,error=req.error,
                        output_truncated=req.output_truncated,diff_truncated=req.diff_truncated,finished_at=now())
        parts={}
        for part in RESULT_PARTS:
            text=getattr(req,part)
            if not text or f is None: continue
            raw=text.encode()
            row=encrypted_row(f,raw,session_id=s.id,request_id="job-run",direction=f"job.{part}",truncated=getattr(req,f"{part}_truncated",False))
            db.add(row); setattr(run,f"{part}_content_id",row.id); parts[part]={"content_id":row.id,"sha256":row.sha256,"size":row.size}
        db.add(run)
        record(db,"agent.job.result",Principal(kind="user",user_id=s.user_id,device_id=s.device_id),source=p.user_id,session_id=s.id,
               success=req.returncode==0 and not req.timed_out,
               data={"job_id":job_id,"returncode":req.returncode,"timed_out":req.timed_out,"error":req.error,"parts":parts,"bodies_stored":f is not None})
        db.commit()
        return {"stored":s.id,"parts":sorted(parts)}

def run_view(s,run,token):
    if run: status="finished"
    elif token and utc(token.expires_at)>now(): status="running"
    else: status="ended"  # ended without a result: revoked, or the orchestrator stopped mid-run
    v={"session_id":s.id,"trigger":s.trigger,"triggered_by":s.triggered_by,"started_at":utc(s.created_at).isoformat(),"status":status}
    if run:
        v.update(returncode=run.returncode,timed_out=run.timed_out,error=run.error,finished_at=utc(run.finished_at).isoformat(),
                 output_truncated=run.output_truncated,diff_truncated=run.diff_truncated,
                 has_output=run.output_content_id is not None,has_diff=run.diff_content_id is not None)
    return v

@app.get("/v1/agent/jobs/{job_id}/runs")
def list_runs(job_id:str,p:Principal=Depends(require("user"))):
    """Runs of your job, newest first (administrators: any job)."""
    with Session() as db:
        job_for_reader(db,job_id,p)
        sessions=db.scalars(select(AgentSession).where(AgentSession.job_id==job_id).order_by(AgentSession.created_at.desc()).limit(100))
        return {"runs":[run_view(s,db.get(AgentJobRun,s.id),db.get(SessionToken,s.id)) for s in sessions]}

@app.get("/v1/agent/jobs/{job_id}/runs/{session_id}")
def read_run(job_id:str,session_id:str,p:Principal=Depends(require("user"))):
    """One run with its answer, log tail and patch. A body past the retention period is gone (null)."""
    with Session() as db:
        job_for_reader(db,job_id,p)
        s=db.get(AgentSession,session_id)
        if not s or s.job_id!=job_id: raise HTTPException(404,"run not found")
        run=db.get(AgentJobRun,s.id); v=run_view(s,run,db.get(SessionToken,s.id))
        if run:
            f=None
            for part in RESULT_PARTS:
                cid=getattr(run,f"{part}_content_id"); row=db.get(LlmContent,cid) if cid else None
                if row is None: v[part]=None; continue
                f=f or content_keyring()
                v[part]=decrypt_body(f,row)
            v["purged"]=any(getattr(run,f"{part}_content_id") and v[part] is None for part in RESULT_PARTS)
            record(db,"agent.job.result.read",p,source="policy-api",session_id=s.id,data={"job_id":job_id,"owner_read":p.user_id==db.get(AgentJob,job_id).owner})
            db.commit()
        return v

# --- guardrail break-glass (ADR 0001, D4) -------------------------------------------

BYPASS_SCOPES=("all","policy","user","session","model")

class BypassReq(BaseModel):
    scope:str=Field(pattern="^(all|policy|user|session|model)$"); target:str|None=Field(default=None,max_length=256)
    reason:str=Field(min_length=1,max_length=500); ttl_seconds:int=Field(gt=0)

def bypass_view(b):
    return {"id":b.id,"scope":b.scope,"target":b.target,"reason":b.reason,"created_by":b.created_by,
            "created_at":utc(b.created_at).isoformat(),"expires_at":utc(b.expires_at).isoformat()}

def open_bypasses(db):
    """Bypasses still in force. Ones past their expiry are closed here, with an audit event."""
    out=[]
    for b in db.scalars(select(GuardrailBypass).where(GuardrailBypass.ended_at.is_(None))):
        if utc(b.expires_at)<=now():
            b.ended_at,b.ended_by=b.expires_at,"expired"
            record(db,"guardrail.bypass.end",Principal(kind="service",user_id="policy-api"),source="policy-api",message="expired",
                   data={**bypass_view(b),"ended_by":"expired"})
        else: out.append(b)
    return out

def bypass_applies(b,s,pol):
    # Model-scoped bypasses are returned for every session; the gateway applies them per request model.
    return b.scope in ("all","model") or (b.scope,b.target) in {("policy",pol.id),("user",s.user_id),("session",s.id)}

@app.post("/v1/admin/guardrails/bypass")
def start_bypass(req:BypassReq,p:Principal=Depends(require("admin"))):
    """Lift guardrails for a scope until the TTL ends. Everything else (session checks, model
    allow-lists, network policy, content audit) stays in force. Takes effect at the LLM gateway
    within its session cache time (15 s); expiry is enforced there exactly."""
    limit=int(env("GUARDRAIL_BYPASS_MAX_SECONDS","14400"))
    if req.ttl_seconds>limit: raise HTTPException(422,f"ttl_seconds must be at most {limit}")
    if (req.scope=="all")!=(req.target is None): raise HTTPException(422,"target is required for every scope except all, and not allowed for all")
    with Session() as db:
        b=GuardrailBypass(id=str(uuid.uuid4()),scope=req.scope,target=req.target,reason=req.reason,created_by=p.user_id,
                          created_at=now(),expires_at=now()+timedelta(seconds=req.ttl_seconds))
        db.add(b)
        record(db,"guardrail.bypass.start",p,source="policy-api",message=req.reason,data=bypass_view(b))
        db.commit()
        return bypass_view(b)

@app.get("/v1/admin/guardrails/bypass")
def list_bypasses(p:Principal=Depends(require("admin","service",service="siem"))):
    with Session() as db:
        out=[bypass_view(b) for b in open_bypasses(db)]
        db.commit()
        return {"bypasses":out}

@app.delete("/v1/admin/guardrails/bypass/{bypass_id}")
def end_bypass(bypass_id:str,reason:str=Query(min_length=1,max_length=500),p:Principal=Depends(require("admin"))):
    with Session() as db:
        b=db.get(GuardrailBypass,bypass_id)
        if not b or b.ended_at: raise HTTPException(404,"no open bypass with this id")
        b.ended_at,b.ended_by=now(),p.user_id
        record(db,"guardrail.bypass.end",p,source="policy-api",message=reason,data={**bypass_view(b),"ended_by":p.user_id,"end_reason":reason})
        db.commit()
        return {"ended":bypass_id}

# --- OpenShell gateway interceptor -------------------------------------------------

@app.get("/v1/sandboxes/{name}/authorization")
def sandbox_authorization(name:str,p:Principal=Depends(require("service",service="gateway-interceptor"))):
    """What the gateway may let exist under this sandbox name: the compiled policy and provider
    set of the newest active session that was issued it. Anything else is refused at the gateway,
    so even stolen orchestrator credentials cannot create or widen a sandbox."""
    with Session() as db:
        q=select(AgentSession,SessionToken).join(SessionToken,SessionToken.session_id==AgentSession.id)\
            .where(AgentSession.sandbox_name==name).order_by(AgentSession.created_at.desc())
        for s,t in db.execute(q):
            if utc(t.expires_at)<=now(): continue
            pol=pinned_policy(db,s)
            if not pol: continue
            compiled=compile_policy(pol.document,WORKSPACE,platform())
            return {"authorized":True,"sandbox_name":name,"session_id":s.id,"user_id":s.user_id,"policy_id":pol.id,"policy_version":pol.version,
                    "policy_hash":s.policy_hash,"openshell_policy":compiled,"providers":sandbox_providers(name,pol.document),"expires_at":utc(t.expires_at).isoformat()}
    raise HTTPException(404,"no active session was issued this sandbox")

# --- web admin console (ADR 0002, B1) -----------------------------------------------
# The console (app/console/) is static: it calls the same admin API as the CLI with the person's own bearer
# token, so it can do nothing the person could not. Served at /admin/ on the people listener only.

class DeviceTokenReq(BaseModel):
    device_code:str=Field(min_length=1,max_length=2048)

@app.get("/v1/auth/config")
def auth_config():
    """How the console signs in: oidc (device sign-in), mtls (the browser's certificate) or dev."""
    return {"mode":env("AUTH_MODE","oidc"),"version":env("TETHER_VERSION","unknown")}

@app.post("/v1/auth/device/start")
def device_start():
    if env("AUTH_MODE","oidc")!="oidc": raise HTTPException(404,"not available in this authentication mode")
    return webauth.start()

@app.post("/v1/auth/device/token")
def device_token(req:DeviceTokenReq,request:Request):
    """Finish a device sign-in: the IdP's ID token, checked like every other call (organization, verified e-mail)."""
    if env("AUTH_MODE","oidc")!="oidc": raise HTTPException(404,"not available in this authentication mode")
    t=webauth.exchange(req.device_code)
    user,groups=verify_user_token(t["id_token"])
    device=verified_device(request)
    p=Principal(kind="user",user_id=user,groups=groups,device_id=device,device_verified=device is not None)
    claims=jwt.decode(t["id_token"],options={"verify_signature":False})  # already verified above
    with Session() as db:
        record(db,"auth.token.issue",p,source="policy-api",data={"method":"device","client":"web-console","expires_at":claims.get("exp")})
        db.commit()
    return {"token":t["id_token"],"expires_at":claims.get("exp"),"user_id":user,"admin":is_admin(p)}

@app.get("/v1/auth/whoami")
def whoami(p:Principal=Depends(require("user"))):
    return {"user_id":p.user_id,"groups":list(p.groups),"admin":is_admin(p),"device_verified":p.device_verified}

@app.get("/v1/admin/overview")
def admin_overview(p:Principal=Depends(require("admin"))):
    """What the console's first screen shows: open work, things in force, and the audit chain."""
    t=now()
    with Session() as db:
        b=db.scalar(select(PolicyBundle).order_by(PolicyBundle.serial.desc()).limit(1))
        active=[{"id":x.id,"version":x.version,"priority":x.priority,"description":(x.document or {}).get("description")}
                for x in db.scalars(select(Policy).where(Policy.active.is_(True)).order_by(Policy.priority.desc()))]
        out={"version":env("TETHER_VERSION","unknown"),
             "sessions_active":db.scalar(select(func.count()).select_from(SessionToken).where(SessionToken.expires_at>t)),
             "jobs_pending":db.scalar(select(func.count()).select_from(AgentJob).where(AgentJob.status=="pending")),
             "bypasses":[bypass_view(x) for x in open_bypasses(db)],
             "holds_open":db.scalar(select(func.count()).select_from(ContentHold).where(ContentHold.released_at.is_(None))),
             "bundle":{"serial":b.serial,"git_commit":b.git_commit,"signed":b.signed,"key_id":b.key_id,"loaded_at":utc(b.loaded_at).isoformat()} if b else None,
             "policies":active,
             # Verified at startup and every AUDIT_ANCHOR_INTERVAL; GET /v1/admin/audit/chain checks it now.
             "audit_chain":{k:metrics.chain.get(k) for k in ("ok","checked","events")},
             "usage_today":usage.today(),"usage_timezone":str(usage.zone())}
        db.commit()  # records bypass expiries noticed by open_bypasses
    return out

@app.get("/v1/admin/sessions")
def admin_sessions(user_id:str|None=Query(default=None,max_length=128),limit:int=Query(default=200,ge=1,le=1000),
                   p:Principal=Depends(require("admin"))):
    """Agent sessions whose token has not expired (not revoked), newest first."""
    with Session() as db:
        q=(select(AgentSession,SessionToken).join(SessionToken,SessionToken.session_id==AgentSession.id)
           .where(SessionToken.expires_at>now()).order_by(AgentSession.created_at.desc()).limit(limit))
        if user_id: q=q.where(AgentSession.user_id==user_id)
        return {"sessions":[{"session_id":s.id,"user_id":s.user_id,"device_id":s.device_id,"agent":s.agent,"repo":s.repo,
                             "environment":s.environment,"policy":f"{s.policy_id}@{s.policy_version}","sandbox_name":s.sandbox_name,
                             "job_id":s.job_id,"created_at":utc(s.created_at).isoformat(),"expires_at":utc(t.expires_at).isoformat(),
                             "device_verified":t.device_verified} for s,t in db.execute(q)]}

@app.get("/v1/admin/audit/events")
def admin_audit_events(before_id:int|None=Query(default=None,ge=1),limit:int=Query(default=100,ge=1,le=500),
                       event_type:str|None=Query(default=None,max_length=128),user_id:str|None=Query(default=None,max_length=128),
                       p:Principal=Depends(require("admin"))):
    """Audit events newest first, for reading (the SIEM pulls oldest first from GET /v1/audit/events)."""
    with Session() as db:
        q=select(AuditEvent).order_by(AuditEvent.id.desc()).limit(limit)
        if before_id: q=q.where(AuditEvent.id<before_id)
        if event_type: q=q.where(AuditEvent.event_type==event_type)
        rows=db.scalars(q).all()
        # Paging follows the unfiltered page, so a page with no match for user_id still leads to the next.
        next_before=rows[-1].id if len(rows)==limit else None
        if user_id:
            # The actor lives in the OCSF payload; filtered here (the console asks for a page at a time).
            rows=[r for r in rows if ((r.payload.get("actor") or {}).get("user") or {}).get("uid")==user_id]
        return {"events":[{"id":r.id,"event_type":r.event_type,"time":utc(r.created_at).isoformat(),"hash":r.hash,
                           "user_id":((r.payload.get("actor") or {}).get("user") or {}).get("uid"),
                           "session_id":((r.payload.get("actor") or {}).get("session") or {}).get("uid"),
                           "success":r.payload.get("status_id")==1,"message":r.payload.get("message"),
                           "data":r.payload.get("unmapped") or {}} for r in rows],
                "next_before_id":next_before}

CONSOLE_DIR=Path(__file__).parent/"console"
CONSOLE_FILES={"index.html":"text/html; charset=utf-8","console.js":"text/javascript; charset=utf-8","console.css":"text/css; charset=utf-8",
               "fonts.css":"text/css; charset=utf-8","favicon.svg":"image/svg+xml"}
# The catalog's typefaces (OFL), one file per character range; listed once so only these names are ever read.
CONSOLE_FONTS={p.name for p in (CONSOLE_DIR/"fonts").glob("*.woff2")}
CONSOLE_HEADERS={
    # Only the console's own files, nothing inline, never framed: an injected script has nowhere to come from.
    "Content-Security-Policy":"default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; "
                              "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
    "X-Content-Type-Options":"nosniff","Referrer-Policy":"no-referrer","Cache-Control":"no-store","X-Frame-Options":"DENY"}

@app.get("/admin",include_in_schema=False)
def console_root():
    return Response(status_code=308,headers={"Location":"/admin/"})

@app.get("/admin/{name:path}",include_in_schema=False)
def console_file(name:str):
    name=name or "index.html"
    if name.startswith("fonts/") and name[6:] in CONSOLE_FONTS:
        # Named by content hash, so a browser keeps them.
        return Response((CONSOLE_DIR/name).read_bytes(),media_type="font/woff2",
                        headers={**CONSOLE_HEADERS,"Cache-Control":"public, max-age=31536000, immutable"})
    if name not in CONSOLE_FILES: raise HTTPException(404,"not found")
    return Response((CONSOLE_DIR/name).read_bytes(),media_type=CONSOLE_FILES[name],headers=CONSOLE_HEADERS)


# --- Claude seat tokens (CLAUDE_AUTH=seat) -----------------------------------------------

# `claude setup-token` prints a one-year OAuth token of a Claude subscription (sk-ant-oat01-...). API keys
# (sk-ant-api...) are refused: they bill a Console account and are not a person's seat.
SEAT_TOKEN=re.compile(r"^sk-ant-oat\d{2}-[A-Za-z0-9_-]{20,500}$")

def claude_auth():
    """How Anthropic requests authenticate on this install: key (the company API key, default) or seat."""
    return "seat" if env("CLAUDE_AUTH","key")=="seat" else "key"

def seat_token_for(db,user_id):
    """(token, fingerprint) of a person's registered seat; 409 when there is none (claude sessions need one)."""
    row=db.get(ClaudeSeatToken,user_id)
    if not row: raise HTTPException(409,"this install uses each person's own Claude seat: run `claude setup-token`, then `tether claude-token`")
    return decrypt_body(content_keyring(),row),row.fingerprint

class SeatTokenReq(BaseModel):
    token:str=Field(min_length=20,max_length=520)

def seat_view(row):
    return {"user_id":row.user_id,"fingerprint":row.fingerprint,"updated_at":utc(row.updated_at).isoformat()}

@app.put("/v1/claude/seat-token")
def put_seat_token(req:SeatTokenReq,p:Principal=Depends(require("user"))):
    """Register (or replace) the caller's own Claude seat token. Never returned again; only its fingerprint."""
    if claude_auth()!="seat": raise HTTPException(409,"this install uses the company API key for Claude (CLAUDE_AUTH=key)")
    token=req.token.strip()
    if not SEAT_TOKEN.fullmatch(token): raise HTTPException(422,"not a Claude seat token: use the token `claude setup-token` prints (sk-ant-oat...), not an API key")
    ring=content_keyring(); key_id,ct=ring.encrypt(token.encode()); fp=hashlib.sha256(token.encode()).hexdigest()[:12]
    with Session() as db:
        row=db.get(ClaudeSeatToken,p.user_id)
        replaced=row.fingerprint if row else None
        if row: row.key_id,row.ciphertext,row.fingerprint,row.updated_at=key_id,ct,fp,now()
        else: db.add(row:=ClaudeSeatToken(user_id=p.user_id,key_id=key_id,ciphertext=ct,fingerprint=fp,updated_at=now()))
        record(db,"claude.seat_token.set",p,source="policy-api",data={"fingerprint":fp,"replaced":replaced})
        db.commit()
        return seat_view(row)

@app.get("/v1/claude/seat-token")
def get_seat_token(p:Principal=Depends(require("user"))):
    with Session() as db:
        row=db.get(ClaudeSeatToken,p.user_id)
        return {"claude_auth":claude_auth(),"registered":bool(row),**(seat_view(row) if row else {})}

def drop_seat_token(user_id,p,reason=None):
    with Session() as db:
        row=db.get(ClaudeSeatToken,user_id)
        if not row: raise HTTPException(404,"no seat token registered")
        db.delete(row)
        record(db,"claude.seat_token.delete",p,source="policy-api",data={"user_id":user_id,"fingerprint":row.fingerprint,**({"reason":reason} if reason else {})})
        db.commit()
    # Sandboxes already running keep the credential until their session ends: revoke the person's sessions to stop them now.
    return {"deleted":True,"user_id":user_id}

@app.delete("/v1/claude/seat-token")
def delete_my_seat_token(p:Principal=Depends(require("user"))):
    return drop_seat_token(p.user_id,p)

@app.get("/v1/admin/claude/seat-tokens")
def list_seat_tokens(p:Principal=Depends(require("admin"))):
    with Session() as db:
        return {"claude_auth":claude_auth(),"tokens":[seat_view(r) for r in db.scalars(select(ClaudeSeatToken).order_by(ClaudeSeatToken.user_id))]}

@app.delete("/v1/admin/claude/seat-tokens/{user_id}")
def delete_seat_token(user_id:str,reason:str=Query(min_length=1,max_length=500),p:Principal=Depends(require("admin"))):
    return drop_seat_token(user_id,p,reason)

# --- Codex seats (CODEX_AUTH=seat) --------------------------------------------------------

# Codex signed in with ChatGPT: each person's own login, registered with `tether codex-login`. The sandbox is
# unchanged (Codex sends its session token to the LLM gateway, as with the company key); the gateway asks this
# service for the person's access token (/v1/codex/seat/access) and sends the request to ChatGPT's Codex
# backend with it. Only this service refreshes the login: OpenAI rotates the refresh token on every refresh,
# so a second refresher would lock the person out. The refresh request is the one Codex itself sends
# (codex-rs/login: auth/manager.rs and oauth/client.rs).
CODEX_CLIENT_ID="app_EMoamEEZ73f0CkXaXp7hrann"   # Codex's public OAuth client; the token's client_id claim wins
CODEX_AUTH_CLAIM="https://api.openai.com/auth"
CODEX_REFRESH_MARGIN=timedelta(minutes=30)
CODEX_PERMANENT=("refresh_token_expired","refresh_token_reused","refresh_token_invalidated")

def codex_auth():
    """How OpenAI requests authenticate on this install: key (the company API key, default) or seat."""
    return "seat" if env("CODEX_AUTH","key")=="seat" else "key"

class CodexRefused(Exception):
    """OpenAI refused the login for good (expired, reused or revoked refresh token): log in again."""

def oauth_error_code(raw:bytes):
    try: d=json.loads(raw or b"{}")
    except ValueError: return None
    if not isinstance(d,dict): return None
    e=d.get("error")
    if isinstance(e,dict): return e.get("code") or e.get("type")
    return e if isinstance(e,str) else d.get("code")

def codex_token_post(url:str,body:dict)->dict:
    """POST JSON to OpenAI's OAuth endpoints; returns the JSON answer. Replaced in tests."""
    req=urllib.request.Request(url,data=json.dumps(body).encode(),method="POST",
                               headers={"content-type":"application/json","accept":"application/json"})
    with urllib.request.urlopen(req,timeout=45) as r: return json.loads(r.read() or b"{}")

def codex_refresh(tokens:dict)->dict:
    """New tokens for a login. CodexRefused when OpenAI refuses it for good, 502 when it cannot be asked now."""
    client_id=tokens.get("client_id") or CODEX_CLIENT_ID
    try: out=codex_token_post(env("CODEX_TOKEN_URL","https://auth.openai.com/oauth/token"),
                              {"grant_type":"refresh_token","client_id":client_id,"refresh_token":tokens["refresh_token"]})
    except urllib.error.HTTPError as e:
        # The body may echo credentials: only its error code is kept.
        code=oauth_error_code(e.read()); code=code if isinstance(code,str) else None
        if e.code==401 or code in CODEX_PERMANENT or (e.code==400 and code=="invalid_grant"):
            raise CodexRefused(code or f"HTTP {e.code}")
        raise HTTPException(502,f"OpenAI could not refresh the Codex login now (HTTP {e.code})")
    except (urllib.error.URLError,TimeoutError,ValueError,OSError) as e:
        raise HTTPException(502,f"OpenAI could not be reached to refresh the Codex login ({type(e).__name__})")
    if not isinstance(out,dict) or not isinstance(out.get("access_token"),str): raise CodexRefused("OpenAI returned no access token")
    return {"access_token":out["access_token"],"refresh_token":out.get("refresh_token") or tokens["refresh_token"],
            "id_token":out.get("id_token") or tokens.get("id_token",""),"client_id":client_id}

def codex_claims(token:str):
    # Only ever read from tokens this service has just received from OpenAI over TLS: not verified again.
    try: return jwt.decode(token,options={"verify_signature":False})
    except jwt.PyJWTError: return None

def codex_identity(tokens:dict)->dict:
    c=codex_claims(tokens["access_token"]) or {}
    a=c.get(CODEX_AUTH_CLAIM) if isinstance(c.get(CODEX_AUTH_CLAIM),dict) else {}
    account=a.get("chatgpt_account_id"); who=a.get("chatgpt_account_user_id") or a.get("chatgpt_user_id") or c.get("sub")
    if not (isinstance(account,str) and account and who and isinstance(c.get("exp"),(int,float))):
        raise CodexRefused("not a ChatGPT login (no ChatGPT workspace in the token)")
    return {"account_id":account[:64],"plan":str(a.get("chatgpt_plan_type") or "unknown")[:32],
            "fingerprint":hashlib.sha256(str(who).encode()).hexdigest()[:12],
            "access_expires_at":datetime.fromtimestamp(c["exp"],timezone.utc)}

def codex_not_allowed(account_id:str,plan:str):
    """Why this ChatGPT workspace or plan may not be used here (CODEX_SEAT_WORKSPACES, CODEX_SEAT_PLANS), or None."""
    workspaces={w.strip() for w in env("CODEX_SEAT_WORKSPACES").split(",") if w.strip()}
    plans={x.strip().lower() for x in env("CODEX_SEAT_PLANS").split(",") if x.strip()}
    if workspaces and account_id not in workspaces: return "this ChatGPT workspace is not allowed on this install (CODEX_SEAT_WORKSPACES)"
    if plans and plan.lower() not in plans: return f"ChatGPT plan {plan!r} is not allowed on this install (CODEX_SEAT_PLANS)"
    return None

def codex_seat_view(row):
    return {"user_id":row.user_id,"fingerprint":row.fingerprint,"workspace":row.account_id,"plan":row.plan,
            "access_expires_at":utc(row.access_expires_at).isoformat(),"refreshed_at":utc(row.refreshed_at).isoformat(),
            "needs_login":row.broken,"updated_at":utc(row.updated_at).isoformat()}

def codex_seat_for(db,user_id):
    """A person's usable Codex seat; 409 when there is none or it needs a new login (codex sessions need one)."""
    row=db.get(CodexSeat,user_id)
    if not row: raise HTTPException(409,"this install uses each person's own ChatGPT login for Codex: run `tether codex-login`")
    if row.broken: raise HTTPException(409,f"your Codex login was refused by OpenAI ({row.broken}): run `tether codex-login` again")
    why=codex_not_allowed(row.account_id,row.plan)
    if why: raise HTTPException(403,why)
    return row

def store_codex(row,ring,tokens,ident):
    row.key_id,row.ciphertext=ring.encrypt(json.dumps(tokens).encode())
    row.fingerprint,row.account_id,row.plan,row.access_expires_at=ident["fingerprint"],ident["account_id"],ident["plan"],ident["access_expires_at"]
    row.refreshed_at=now(); row.broken=None

class CodexSeatReq(BaseModel):
    access_token:str=Field(min_length=20,max_length=20000); refresh_token:str=Field(min_length=4,max_length=4096)
    id_token:str=Field(default="",max_length=20000)

@app.put("/v1/codex/seat")
def put_codex_seat(req:CodexSeatReq,p:Principal=Depends(require("user"))):
    """Register (or replace) the caller's own ChatGPT login for Codex. Never returned to anyone but the LLM gateway."""
    if codex_auth()!="seat": raise HTTPException(409,"this install uses the company API key for OpenAI (CODEX_AUTH=key)")
    first=codex_claims(req.access_token) or {}
    if not isinstance(first.get(CODEX_AUTH_CLAIM),dict): raise HTTPException(422,"not a ChatGPT login: register it with `tether codex-login`")
    ring=content_keyring()
    # Refreshing at once proves the login with OpenAI, gives claims straight from OpenAI, and retires the
    # refresh token the person's machine has seen: from here on only this service holds a usable one.
    try:
        tokens=codex_refresh({"refresh_token":req.refresh_token,"id_token":req.id_token,"client_id":first.get("client_id")})
        ident=codex_identity(tokens)
    except CodexRefused as e: raise HTTPException(422,f"OpenAI refused this login ({e}): run `tether codex-login` again")
    why=codex_not_allowed(ident["account_id"],ident["plan"])
    if why: raise HTTPException(403,why)
    with Session() as db:
        row=db.get(CodexSeat,p.user_id)
        replaced=row.fingerprint if row else None
        if not row: db.add(row:=CodexSeat(user_id=p.user_id))
        store_codex(row,ring,tokens,ident); row.updated_at=now()
        record(db,"codex.seat.set",p,source="policy-api",data={"fingerprint":ident["fingerprint"],"workspace":ident["account_id"],"plan":ident["plan"],"replaced":replaced})
        db.commit()
        return codex_seat_view(row)

@app.get("/v1/codex/seat")
def get_codex_seat(p:Principal=Depends(require("user"))):
    with Session() as db:
        row=db.get(CodexSeat,p.user_id)
        return {"codex_auth":codex_auth(),"registered":bool(row),**(codex_seat_view(row) if row else {})}

class CodexAccessReq(BaseModel):
    user_id:str=Id

@app.post("/v1/codex/seat/access")
def codex_seat_access(req:CodexAccessReq,p:Principal=Depends(require("service",service="llm-gateway"))):
    """The person's current ChatGPT access token, for the LLM gateway alone; refreshed here when it is about to expire."""
    if codex_auth()!="seat": raise HTTPException(409,"CODEX_AUTH is not seat on this install")
    ring=content_keyring()
    with Session() as db:
        # The row lock makes concurrent refreshes wait for the first: a refresh token works once.
        row=db.scalar(select(CodexSeat).where(CodexSeat.user_id==req.user_id).with_for_update())
        if row is None or row.broken: codex_seat_for(db,req.user_id)
        tokens=json.loads(decrypt_body(ring,row))
        if utc(row.access_expires_at)<=now()+CODEX_REFRESH_MARGIN:
            old=row.fingerprint
            try:
                tokens=codex_refresh(tokens); ident=codex_identity(tokens)
            except CodexRefused as e:
                row.broken=str(e)[:200]
                record(db,"codex.seat.refresh",p,source="policy-api",success=False,message="OpenAI refused the Codex login",
                       data={"user_id":req.user_id,"fingerprint":old,"reason":row.broken})
                db.commit()
                raise HTTPException(409,f"your Codex login was refused by OpenAI ({row.broken}): run `tether codex-login` again")
            store_codex(row,ring,tokens,ident)
            record(db,"codex.seat.refresh",p,source="policy-api",data={"user_id":req.user_id,"fingerprint":ident["fingerprint"],"workspace":ident["account_id"],"plan":ident["plan"]})
            db.commit()
        why=codex_not_allowed(row.account_id,row.plan)
        if why: raise HTTPException(403,why)
        return {"access_token":tokens["access_token"],"account_id":row.account_id,"fingerprint":row.fingerprint,"plan":row.plan,
                "expires_at":utc(row.access_expires_at).isoformat()}

def revoke_codex(tokens:dict)->bool:
    """Ask OpenAI to revoke the refresh token (best effort, as `codex logout` does)."""
    try:
        codex_token_post(env("CODEX_REVOKE_URL","https://auth.openai.com/oauth/revoke"),
                         {"token":tokens["refresh_token"],"token_type_hint":"refresh_token","client_id":tokens.get("client_id") or CODEX_CLIENT_ID})
        return True
    except Exception:
        return False

def drop_codex_seat(user_id,p,reason=None):
    with Session() as db:
        row=db.scalar(select(CodexSeat).where(CodexSeat.user_id==user_id).with_for_update())
        if not row: raise HTTPException(404,"no Codex seat registered")
        ring=content_keyring(optional=True)
        try: revoked=revoke_codex(json.loads(decrypt_body(ring,row))) if ring else False
        except HTTPException: revoked=False
        db.delete(row)
        record(db,"codex.seat.delete",p,source="policy-api",data={"user_id":user_id,"fingerprint":row.fingerprint,"revoked_at_openai":revoked,**({"reason":reason} if reason else {})})
        db.commit()
    # The gateway caches an access token for a few seconds; after that the person's Codex requests are refused.
    return {"deleted":True,"user_id":user_id,"revoked_at_openai":revoked}

@app.delete("/v1/codex/seat")
def delete_my_codex_seat(p:Principal=Depends(require("user"))):
    return drop_codex_seat(p.user_id,p)

@app.get("/v1/admin/codex/seats")
def list_codex_seats(p:Principal=Depends(require("admin"))):
    with Session() as db:
        return {"codex_auth":codex_auth(),"seats":[codex_seat_view(r) for r in db.scalars(select(CodexSeat).order_by(CodexSeat.user_id))]}

@app.delete("/v1/admin/codex/seats/{user_id}")
def delete_codex_seat(user_id:str,reason:str=Query(min_length=1,max_length=500),p:Principal=Depends(require("admin"))):
    return drop_codex_seat(user_id,p,reason)
