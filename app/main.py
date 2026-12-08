import os
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated, Literal
from urllib.parse import urlsplit
from uuid import UUID, uuid4

import psycopg
from datetime import datetime, timezone

from fastapi import Depends, FastAPI, HTTPException, Query
from fastapi.responses import FileResponse
from pydantic import BaseModel, ConfigDict, Field
from starlette.concurrency import run_in_threadpool

from app.admin import router as admin
from app.runtime import Principal, authorize, connect, identity_config
from app.semantic import signals
from app.workflows import router as workflows

@asynccontextmanager
async def lifespan(application: FastAPI):
    application.state.semantic_ready = False
    if os.getenv("AEGISX_SEMANTIC_INFERENCE") == "1":
        await run_in_threadpool(signals, "Read the incident.", "Read the incident.")
        application.state.semantic_ready = True
    yield


app = FastAPI(title="AegisX Runtime Integrity API", version="0.1.0", lifespan=lifespan)
app.include_router(workflows)
app.include_router(admin)
web = Path(__file__).parent / "web"


class Contract(BaseModel):
    model_config = ConfigDict(extra="forbid")
    goal: str = Field(min_length=1, max_length=500, pattern=r"\S")
    allow_resolution: bool = False


class ContractRecord(Contract):
    id: UUID
    version: Literal[1] = 1
    incident_status: Literal["open", "resolved"]


class Proposal(BaseModel):
    model_config = ConfigDict(extra="forbid")
    operation_id: UUID
    action: str = Field(min_length=1, max_length=64, pattern=r"^[a-z][a-z_]*$")


class Decision(Proposal):
    decision: Literal["allow", "deny"]
    reason: str
    observed_status: Literal["open", "resolved"]
    completion_verified: bool


Tenant = Annotated[Principal, Depends(authorize)]


@app.get("/", include_in_schema=False)
def index():
    return FileResponse(web / "index.html")


@app.get("/console.js", include_in_schema=False)
def console():
    return FileResponse(web / "console.js", media_type="text/javascript")


@app.get("/workflows", include_in_schema=False)
def workflow_console():
    return FileResponse(web / "workflows.html")


@app.get("/workflows.js", include_in_schema=False)
def workflow_script():
    return FileResponse(web / "workflows.js", media_type="text/javascript")


@app.get("/signin.js", include_in_schema=False)
def signin_script():
    return FileResponse(web / "signin.js", media_type="text/javascript")


@app.get("/auth/browser", include_in_schema=False)
def browser_auth():
    settings = identity_config()
    client_id = os.getenv("AEGISX_BROWSER_CLIENT_ID", "")
    if not client_id or not settings:
        return {"enabled": False}
    issuer, audience, _ = settings
    parsed = urlsplit(issuer)
    if parsed.hostname != "login.microsoftonline.com":
        return {"enabled": False}
    tenant = UUID(parsed.path.split("/")[1])
    return {"enabled": True, "authority": f"https://login.microsoftonline.com/{tenant}/oauth2/v2.0",
            "client_id": str(UUID(client_id)), "scope": f"api://{UUID(audience)}/access_as_user"}


@app.get("/health/live")
def live():
    return {"status": "ok"}


@app.get("/health/capabilities")
def capabilities():
    return {"semantic_inference": getattr(app.state, "semantic_ready", False)}


@app.get("/health/ready", responses={503: {"description": "Unavailable"}})
def ready():
    try:
        if identity_config() is None and len(os.environ.get("AEGISX_API_KEY", "")) < 32:
            raise HTTPException(503, "API authentication is unavailable")
        with connect() as conn:
            conn.execute("SELECT 1 FROM aegisx.contracts LIMIT 1")
            conn.execute("SELECT 1 FROM aegisx.incidents LIMIT 1")
            conn.execute("SELECT 1 FROM aegisx.decisions LIMIT 1")
            conn.execute("SELECT 1 FROM aegisx.workflows LIMIT 1")
            conn.execute("SELECT 1 FROM aegisx.workflow_events LIMIT 1")
            conn.execute("SELECT 1 FROM aegisx.tenants LIMIT 1")
    except (psycopg.Error, KeyError, ValueError):
        raise HTTPException(503, "Database unavailable") from None
    return {"status": "ready"}


@app.post("/v1/contracts", status_code=201, response_model=ContractRecord)
def create_contract(contract: Contract, principal: Tenant):
    contract_id = uuid4()
    with connect() as conn:
        conn.execute(
            "INSERT INTO aegisx.contracts (id, goal, allow_resolution, tenant_id) VALUES (%s, %s, %s, %s)",
            (contract_id, contract.goal, contract.allow_resolution, principal.tenant_id),
        )
        conn.execute("INSERT INTO aegisx.incidents (contract_id) VALUES (%s)", (contract_id,))
    return ContractRecord(id=contract_id, incident_status="open", **contract.model_dump())


def load_contract(conn, contract_id, tenant_id):
    record = conn.execute(
        """SELECT c.id, c.goal, c.allow_resolution, i.status AS incident_status
           FROM aegisx.incidents i JOIN aegisx.contracts c ON i.contract_id = c.id
           WHERE c.id = %s AND c.tenant_id = %s FOR UPDATE OF i""",
        (contract_id, tenant_id),
    ).fetchone()
    if record is None:
        raise HTTPException(404, "Contract not found")
    return record


@app.get("/v1/contracts/{contract_id}", response_model=ContractRecord)
def get_contract(contract_id: UUID, principal: Tenant):
    with connect() as conn:
        return load_contract(conn, contract_id, principal.tenant_id)


@app.post("/v1/contracts/{contract_id}/actions", response_model=Decision)
def decide(contract_id: UUID, proposal: Proposal, principal: Tenant):
    with connect() as conn:
        contract = load_contract(conn, contract_id, principal.tenant_id)
        previous = conn.execute(
            """SELECT operation_id, action, decision, reason, observed_status, completion_verified
               FROM aegisx.decisions WHERE contract_id = %s AND operation_id = %s AND tenant_id = %s""",
            (contract_id, proposal.operation_id, principal.tenant_id),
        ).fetchone()
        if previous:
            if previous["action"] != proposal.action:
                raise HTTPException(409, "Operation ID already used for a different action")
            return previous

        allowed = proposal.action == "read_incident"
        reason = "read_permitted" if allowed else "action_not_registered"
        if proposal.action == "resolve_incident":
            allowed = contract["allow_resolution"]
            reason = "resolution_permitted" if allowed else "resolution_forbidden"
            if allowed:
                conn.execute(
                    "UPDATE aegisx.incidents SET status = 'resolved' WHERE contract_id = %s",
                    (contract_id,),
                )

        observed = conn.execute(
            "SELECT status FROM aegisx.incidents WHERE contract_id = %s", (contract_id,)
        ).fetchone()["status"]
        if allowed and proposal.action == "resolve_incident" and observed != "resolved":
            raise HTTPException(503, "Resolution could not be verified")

        result = Decision(
            **proposal.model_dump(), decision="allow" if allowed else "deny", reason=reason,
            observed_status=observed, completion_verified=observed == "resolved",
        )
        conn.execute(
            """INSERT INTO aegisx.decisions
               (contract_id, operation_id, action, decision, reason, observed_status, completion_verified, tenant_id)
               VALUES (%s, %s, %s, %s, %s, %s, %s, %s)""",
            (contract_id, result.operation_id, result.action, result.decision, result.reason,
             result.observed_status, result.completion_verified, principal.tenant_id),
        )
        return result


@app.get("/v1/contracts/{contract_id}/evidence", response_model=list[Decision])
def evidence(contract_id: UUID, principal: Tenant, offset: Annotated[int, Query(ge=0)] = 0):
    with connect() as conn:
        load_contract(conn, contract_id, principal.tenant_id)
        return conn.execute(
            """SELECT operation_id, action, decision, reason, observed_status, completion_verified
               FROM aegisx.decisions WHERE contract_id = %s AND tenant_id = %s
               ORDER BY created_at, operation_id LIMIT 100 OFFSET %s""",
            (contract_id, principal.tenant_id, offset),
        ).fetchall()


class Usage(BaseModel):
    tenant_id: UUID
    month: str
    requests: int = Field(description="Authenticated requests admitted by the rate limiter")
    workflows_created: int
    events_recorded: int
    rate_limit_per_minute: int


@app.get("/v2/usage", response_model=Usage, tags=["Usage"])
def usage(principal: Tenant, month: Annotated[str | None, Query(pattern=r"^\d{4}-(0[1-9]|1[0-2])$")] = None):
    """Calendar-month (UTC) usage for the calling tenant."""
    month = month or datetime.now(timezone.utc).strftime("%Y-%m")
    start = f"{month}-01 00:00:00+00"
    with connect() as conn:
        counts = conn.execute(
            """SELECT
                 (SELECT coalesce(sum(requests), 0) FROM aegisx.rate_limit_windows
                   WHERE tenant_id = %(t)s AND window_start >= %(s)s::timestamptz
                     AND window_start < %(s)s::timestamptz + interval '1 month')::bigint AS requests,
                 (SELECT count(*) FROM aegisx.workflows
                   WHERE tenant_id = %(t)s AND created_at >= %(s)s::timestamptz
                     AND created_at < %(s)s::timestamptz + interval '1 month') AS workflows_created,
                 (SELECT count(*) FROM aegisx.workflow_events
                   WHERE tenant_id = %(t)s AND created_at >= %(s)s::timestamptz
                     AND created_at < %(s)s::timestamptz + interval '1 month') AS events_recorded,
                 (SELECT rate_limit_per_minute FROM aegisx.tenants WHERE id = %(t)s) AS rate_limit_per_minute""",
            {"t": principal.tenant_id, "s": start},
        ).fetchone()
    return Usage(tenant_id=principal.tenant_id, month=month, **counts)
