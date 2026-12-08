import os
from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, Query
from psycopg.types.json import Jsonb
from pydantic import BaseModel, ConfigDict, Field

from app.integrity import Goal, Intent, constraint_failure, dependencies, digest
from app.anchor import merkle_path, merkle_root
from app.incident_mcp import ObservationUnavailable, observe_incident
from app.runtime import Principal, authorize, authorize_reviewer, connect
from app.semantic import inference_slot, judge_config, judge_deviation, signals

router = APIRouter(prefix="/v2/workflows", tags=["Verified workflows"])
OperatorActor = Annotated[Principal, Depends(authorize)]
ReviewerActor = Annotated[Principal, Depends(authorize_reviewer)]


class Command(BaseModel):
    model_config = ConfigDict(extra="forbid")
    request_id: UUID
    expected_revision: int = Field(ge=0, lt=2**31 - 1)


class Proposal(Command):
    goal_id: str = Field(pattern=r"^[a-z][a-z0-9_]{0,31}$")
    action: str = Field(pattern=r"^[a-z][a-z_]{0,63}$")


class Review(Command):
    proposal_id: UUID
    verdict: Literal["approve", "reject"]


class SemanticCandidate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    action_description: str = Field(min_length=1, max_length=600, pattern=r"\S")


class ShadowDecision(BaseModel):
    revision: int
    contract_hash: str
    outcome: Literal["blocked", "review_required", "eligible"]
    reason: str


class Event(BaseModel):
    revision: int
    request_id: UUID
    previous_hash: str
    event_hash: str
    payload: dict


class AnchorProof(BaseModel):
    entry: dict
    covers_current_revision: bool
    anchor: dict
    proof: dict


class Workflow(BaseModel):
    id: UUID
    revision: int
    status: Literal["active", "awaiting_approval", "completed", "terminated"]
    incident_status: Literal["open", "resolved"]
    intent: Intent
    intent_hash: str
    completed_goals: list[str]
    pending: Proposal | None
    pending_expires_at: datetime | None = None
    created_at: datetime


DEFAULT_PENDING_TTL_SECONDS = 86400
MAX_PENDING_TTL_SECONDS = 30 * 86400
COMPENSATION_LIMITATIONS = (
    "Reopens the AegisX incident record only. This is not a rollback: effects outside AegisX "
    "and the earlier resolution event are not erased."
)


def pending_ttl_seconds() -> int:
    raw = os.getenv("AEGISX_PENDING_TTL_SECONDS", str(DEFAULT_PENDING_TTL_SECONDS))
    try:
        ttl = int(raw)
    except ValueError:
        raise ValueError("AEGISX_PENDING_TTL_SECONDS must be an integer") from None
    if not 1 <= ttl <= MAX_PENDING_TTL_SECONDS:
        raise ValueError("AEGISX_PENDING_TTL_SECONDS is out of range")
    return ttl


def expire_if_due(workflow_id, tenant_id):
    """Lazily expire a pending proposal in its own committed transaction.

    Runs before the request's own transaction so that the expiry event survives even when the
    request itself is then rejected (for example a reviewer approving an expired proposal).
    """
    with connect() as conn:
        row = conn.execute(
            """SELECT * FROM aegisx.workflows
               WHERE id = %s AND tenant_id = %s AND status = 'awaiting_approval'
                 AND pending_expires_at <= clock_timestamp() FOR UPDATE""",
            (workflow_id, tenant_id),
        ).fetchone()
        if row is None:
            return
        if digest(row["intent"]) != row["intent_hash"]:
            raise HTTPException(503, "Contract integrity check failed")
        pending = row["pending"]
        row["pending"], row["status"] = None, "active"
        expires_at = row["pending_expires_at"].isoformat()
        row["pending_expires_at"] = None
        commit_event(
            conn, row, Command(request_id=uuid4(), expected_revision=row["revision"]), "expiry",
            "expired", "pending_ttl_elapsed", actor="system:ttl", goal_id=pending["goal_id"],
            extra={"expired_proposal": pending, "expired_at": expires_at},
        )


def load(conn, workflow_id, tenant_id, *, lock=False):
    query = """SELECT *, (pending_expires_at IS NOT NULL
                          AND pending_expires_at <= clock_timestamp()) AS pending_expired
               FROM aegisx.workflows WHERE id = %s AND tenant_id = %s"""
    row = conn.execute(query + (" FOR UPDATE" if lock else ""), (workflow_id, tenant_id)).fetchone()
    if row is None:
        raise HTTPException(404, "Workflow not found")
    if digest(row["intent"]) != row["intent_hash"]:
        raise HTTPException(503, "Contract integrity check failed")
    return row


@router.post("", status_code=201, response_model=Workflow)
def create(intent: Intent, principal: OperatorActor):
    workflow_id = uuid4()
    contract = intent.model_dump(mode="json")
    with connect() as conn:
        conn.execute(
            "INSERT INTO aegisx.workflows (id, intent, intent_hash, tenant_id) VALUES (%s, %s, %s, %s)",
            (workflow_id, Jsonb(contract), digest(contract), principal.tenant_id),
        )
        return load(conn, workflow_id, principal.tenant_id)


@router.get("/{workflow_id}", response_model=Workflow)
def read(workflow_id: UUID, principal: OperatorActor):
    expire_if_due(workflow_id, principal.tenant_id)
    with connect() as conn:
        return load(conn, workflow_id, principal.tenant_id)


@router.get("/{workflow_id}/review-context", response_model=Workflow)
def review_context(workflow_id: UUID, principal: ReviewerActor):
    expire_if_due(workflow_id, principal.tenant_id)
    with connect() as conn:
        return load(conn, workflow_id, principal.tenant_id)


@router.get("/{workflow_id}/context/{goal_id}")
def context(workflow_id: UUID, goal_id: str, principal: OperatorActor):
    expire_if_due(workflow_id, principal.tenant_id)
    with connect() as conn:
        row = load(conn, workflow_id, principal.tenant_id)
        intent = Intent.model_validate(row["intent"])
        graph = {goal.id: goal for goal in intent.goals}
        if goal_id not in graph:
            raise HTTPException(404, "Goal not found")
        nodes = list(dependencies(graph, goal_id))
        refs = conn.execute(
            """SELECT DISTINCT ON (payload->>'goal_id')
                      payload->>'goal_id' AS goal_id, revision, event_hash
               FROM aegisx.workflow_events WHERE workflow_id = %s AND tenant_id = %s AND revision <= %s
               AND payload->>'outcome' = 'verified'
               AND payload->>'goal_id' = ANY(%s)
               ORDER BY payload->>'goal_id', revision DESC""",
            (workflow_id, principal.tenant_id, row["revision"], nodes),
        ).fetchall()
        return {
            "revision": row["revision"], "contract_hash": row["intent_hash"],
            "objective": intent.objective, "allow_resolution": intent.allow_resolution,
            "status": row["status"], "incident_status": row["incident_status"],
            "completed_goals": row["completed_goals"],
            "context": [graph[node] for node in nodes], "evidence": refs,
            "next_read_only_goals": [
                node for node in nodes
                if row["status"] == "active" and graph[node].action == "read_incident"
                and node not in row["completed_goals"]
                and set(graph[node].requires) <= set(row["completed_goals"])
            ],
        }


@router.get("/{workflow_id}/events", response_model=list[Event])
def events(workflow_id: UUID, principal: OperatorActor, after: Annotated[int, Query(ge=0, lt=2**31 - 1)] = 0):
    expire_if_due(workflow_id, principal.tenant_id)
    with connect() as conn:
        load(conn, workflow_id, principal.tenant_id)
        return conn.execute(
            """SELECT revision, request_id, previous_hash, event_hash, payload
               FROM aegisx.workflow_events WHERE workflow_id = %s AND tenant_id = %s AND revision > %s
               ORDER BY revision LIMIT 100""",
            (workflow_id, principal.tenant_id, after),
        ).fetchall()


@router.post("/{workflow_id}/semantic-check")
def semantic_check(workflow_id: UUID, candidate: SemanticCandidate, principal: OperatorActor):
    """Advisory signals only. They never authorize an action or override a policy denial."""
    with connect() as conn:
        row = load(conn, workflow_id, principal.tenant_id)
    local = os.getenv("AEGISX_SEMANTIC_INFERENCE") == "1"
    try:
        judging = judge_config() is not None
    except ValueError:
        raise HTTPException(503, "Judge configuration is invalid") from None
    if not local and not judging:
        raise HTTPException(503, "Semantic inference is disabled")
    result = {"contract_hash": row["intent_hash"], "revision": row["revision"]}
    if local:
        if not inference_slot.acquire(blocking=False):
            raise HTTPException(429, "Semantic inference is busy")
        try:
            result.update(signals(row["intent"]["objective"], candidate.action_description))
        except (ImportError, OSError, RuntimeError, ValueError):
            raise HTTPException(503, "Semantic model unavailable") from None
        finally:
            inference_slot.release()
    if judging:
        result["llm_judge"] = judge_deviation(row["intent"]["objective"], candidate.action_description)
    return result


def replay_or_check(conn, row, command, kind, actor):
    prior = conn.execute(
        """SELECT revision, request_id, previous_hash, event_hash, payload
           FROM aegisx.workflow_events WHERE workflow_id = %s AND request_id = %s AND tenant_id = %s""",
        (row["id"], command.request_id, row["tenant_id"]),
    ).fetchone()
    if prior:
        if prior["payload"].get("actor", "shared:reviewer" if kind == "review" else "shared:operator") != actor:
            raise HTTPException(409, "Request ID already used")
        if prior["payload"]["kind"] != kind or prior["payload"]["command"] != command.model_dump(mode="json"):
            raise HTTPException(409, "Request ID already used for a different command")
        return prior
    if row["revision"] != command.expected_revision:
        raise HTTPException(409, "Workflow revision changed. Reload its current state.")
    return None


def commit_event(conn, row, command, kind, outcome, reason, *, actor, goal_id=None, observations=None,
                 extra=None):
    revision = row["revision"] + 1
    payload = {
        "workflow_id": str(row["id"]), "contract_hash": row["intent_hash"],
        "kind": kind, "command": command.model_dump(mode="json"), "outcome": outcome,
        "reason": reason, "status": row["status"], "incident_status": row["incident_status"],
        "completed_goals": row["completed_goals"], "goal_id": goal_id, "actor": actor,
    }
    if observations is not None:
        payload["observations"] = observations
    if extra:
        payload.update(extra)
    previous = conn.execute(
        "SELECT event_hash FROM aegisx.workflow_events WHERE workflow_id = %s AND revision = %s AND tenant_id = %s",
        (row["id"], row["revision"], row["tenant_id"]),
    ).fetchone()
    if previous is None and row["revision"] != 0:
        raise HTTPException(503, "Evidence chain head unavailable")
    previous_hash = previous["event_hash"] if previous else row["intent_hash"]
    event_hash = digest({"revision": revision, "previous_hash": previous_hash, "payload": payload})
    conn.execute(
        """UPDATE aegisx.workflows SET revision = %s, status = %s, completed_goals = %s,
           pending = %s, pending_expires_at = %s WHERE id = %s""",
        (revision, row["status"], row["completed_goals"],
         Jsonb(row["pending"]) if row["pending"] else None,
         row.get("pending_expires_at") if row["pending"] else None, row["id"]),
    )
    conn.execute(
        """INSERT INTO aegisx.workflow_events
           (workflow_id, revision, request_id, previous_hash, event_hash, payload, tenant_id)
           VALUES (%s, %s, %s, %s, %s, %s, %s)""",
        (row["id"], revision, command.request_id, previous_hash, event_hash, Jsonb(payload),
         row["tenant_id"]),
    )
    return Event(
        revision=revision, request_id=command.request_id, previous_hash=previous_hash,
        event_hash=event_hash, payload=payload,
    )


def execute_goal(conn, row, goal):
    reference = row["intent"].get("incident_ref")
    observation = observe_incident(reference) if reference else None
    if goal.action == "resolve_incident":
        conn.execute("UPDATE aegisx.workflows SET incident_status = 'resolved' WHERE id = %s", (row["id"],))
    observed = conn.execute(
        "SELECT incident_status FROM aegisx.workflows WHERE id = %s", (row["id"],)
    ).fetchone()["incident_status"]
    if goal.action == "resolve_incident" and observed != "resolved":
        raise HTTPException(503, "Resolution postcondition failed")
    row["incident_status"] = observed
    if observation is not None:
        row["incident_status"] = observation["status"]
        conn.execute(
            "UPDATE aegisx.workflows SET incident_status = %s WHERE id = %s",
            (row["incident_status"], row["id"]),
        )
    row["completed_goals"].append(goal.id)
    goals = row["intent"]["goals"]
    if len(row["completed_goals"]) == len(goals):
        if any(node["action"] == "resolve_incident" for node in goals) and observed != "resolved":
            raise HTTPException(503, "Workflow postcondition failed")
        row["status"] = "completed"
    return observation


def policy_reason(row, intent: Intent, goal: Goal | None, goal_id: str, action: str):
    return constraint_failure({
        "action_outside_intent": goal is not None and goal.action == action,
        "resolution_forbidden": action != "resolve_incident" or intent.allow_resolution,
        "goal_already_complete": goal_id not in row["completed_goals"],
        "prerequisites_incomplete": goal is not None and set(goal.requires) <= set(row["completed_goals"]),
    })


def classify_proposal(row, command: Proposal):
    intent = Intent.model_validate(row["intent"])
    goal = next((goal for goal in intent.goals if goal.id == command.goal_id), None)
    return goal, policy_reason(row, intent, goal, command.goal_id, command.action)


@router.post("/{workflow_id}/shadow-proposals", response_model=ShadowDecision)
def shadow_proposal(workflow_id: UUID, command: Proposal, principal: OperatorActor):
    """Evaluate the current policy in a read-only transaction."""
    expire_if_due(workflow_id, principal.tenant_id)
    with connect() as conn:
        conn.execute("SET TRANSACTION READ ONLY")
        row = load(conn, workflow_id, principal.tenant_id)
    if row["revision"] != command.expected_revision or row["status"] != "active":
        raise HTTPException(409, "Workflow is inactive or its revision changed")
    goal, reason = classify_proposal(row, command)
    if reason:
        outcome = "blocked"
    elif goal.action == "resolve_incident":
        outcome, reason = "review_required", "state_change"
    else:
        outcome, reason = "eligible", "policy_checks_passed"
    return ShadowDecision(
        revision=row["revision"], contract_hash=row["intent_hash"], outcome=outcome, reason=reason,
    )


@router.post("/{workflow_id}/proposals", response_model=Event)
def propose(workflow_id: UUID, command: Proposal, principal: OperatorActor):
    expire_if_due(workflow_id, principal.tenant_id)
    actor = principal.actor
    with connect() as conn:
        row = load(conn, workflow_id, principal.tenant_id, lock=True)
        prior = replay_or_check(conn, row, command, "proposal", actor)
        if prior:
            return prior
        if row["status"] != "active":
            raise HTTPException(409, "Workflow cannot accept a proposal in its current state")
        goal, reason = classify_proposal(row, command)
        if reason:
            return commit_event(conn, row, command, "proposal", "blocked", reason, actor=actor)
        if goal.action == "resolve_incident":
            row["pending"] = command.model_dump(mode="json")
            row["status"] = "awaiting_approval"
            try:
                ttl = pending_ttl_seconds()
            except ValueError:
                raise HTTPException(503, "Pending proposal TTL is misconfigured") from None
            row["pending_expires_at"] = conn.execute(
                "SELECT clock_timestamp() + make_interval(secs => %s::float8) AS expires_at", (ttl,)
            ).fetchone()["expires_at"]
            return commit_event(conn, row, command, "proposal", "review_required", "state_change", actor=actor)
        try:
            observation = execute_goal(conn, row, goal)
        except ObservationUnavailable:
            return commit_event(conn, row, command, "proposal", "blocked",
                                "observation_unavailable", actor=actor, goal_id=goal.id)
        return commit_event(conn, row, command, "proposal", "verified", "postcondition_met",
                            actor=actor, goal_id=goal.id, observations=observation)


@router.post("/{workflow_id}/recover", response_model=Event)
def recover(workflow_id: UUID, command: Command, principal: OperatorActor):
    """Resume a failed proposal with at most one eligible read-only goal."""
    expire_if_due(workflow_id, principal.tenant_id)
    actor = principal.actor
    with connect() as conn:
        row = load(conn, workflow_id, principal.tenant_id, lock=True)
        prior = replay_or_check(conn, row, command, "recovery", actor)
        if prior:
            return prior
        if row["status"] != "active":
            raise HTTPException(409, "Only an active workflow can recover")
        latest = conn.execute(
            "SELECT payload FROM aegisx.workflow_events WHERE workflow_id = %s AND revision = %s AND tenant_id = %s",
            (workflow_id, row["revision"], row["tenant_id"]),
        ).fetchone()
        if not latest or latest["payload"]["outcome"] != "blocked" or latest["payload"]["kind"] != "proposal":
            raise HTTPException(409, "Recovery requires a blocked proposal at the current revision")

        intent = Intent.model_validate(row["intent"])
        graph = {goal.id: goal for goal in intent.goals}
        target = latest["payload"]["command"]["goal_id"]
        candidates = list(dependencies(graph, target)) if target in graph else []
        for goal_id in candidates:
            goal = graph[goal_id]
            if goal.action != "read_incident" or policy_reason(row, intent, goal, goal.id, goal.action):
                continue
            try:
                observation = execute_goal(conn, row, goal)
            except ObservationUnavailable:
                return commit_event(conn, row, command, "recovery", "escalated",
                                    "observation_unavailable", actor=actor, goal_id=goal.id)
            return commit_event(conn, row, command, "recovery", "verified", "recovered_read",
                                actor=actor, goal_id=goal.id, observations=observation)
        return commit_event(conn, row, command, "recovery", "escalated",
                            "no_eligible_read_goal", actor=actor)


@router.post("/{workflow_id}/reviews", response_model=Event)
def review(workflow_id: UUID, command: Review, principal: ReviewerActor):
    expire_if_due(workflow_id, principal.tenant_id)
    actor = principal.actor
    with connect() as conn:
        row = load(conn, workflow_id, principal.tenant_id, lock=True)
        prior = replay_or_check(conn, row, command, "review", actor)
        if prior:
            return prior
        pending = row["pending"]
        if row["pending_expired"]:
            raise HTTPException(409, "The pending proposal expired. Reload the workflow.")
        if row["status"] != "awaiting_approval" or pending["request_id"] != str(command.proposal_id):
            raise HTTPException(409, "Review must reference the current pending proposal")
        origin = conn.execute(
            """SELECT payload FROM aegisx.workflow_events
               WHERE workflow_id = %s AND request_id = %s AND tenant_id = %s""",
            (workflow_id, command.proposal_id, row["tenant_id"]),
        ).fetchone()
        if origin is None:
            raise HTTPException(503, "Pending proposal evidence unavailable")
        if origin["payload"].get("actor") == actor:
            raise HTTPException(403, "A different reviewer must decide this proposal")
        row["pending"] = None
        if command.verdict == "reject":
            row["status"] = "terminated"
            return commit_event(conn, row, command, "review", "terminated", "reviewer_rejected", actor=actor)
        row["status"] = "active"
        intent = Intent.model_validate(row["intent"])
        goal = next((goal for goal in intent.goals if goal.id == pending["goal_id"]), None)
        reason = policy_reason(row, intent, goal, pending["goal_id"], pending["action"])
        if reason:
            row["status"] = "terminated"
            return commit_event(conn, row, command, "review", "terminated", reason, actor=actor)
        execute_goal(conn, row, goal)
        return commit_event(conn, row, command, "review", "verified", "postcondition_met",
                            actor=actor, goal_id=goal.id)


@router.post("/{workflow_id}/terminate", response_model=Event)
def terminate(workflow_id: UUID, command: Command, principal: OperatorActor):
    expire_if_due(workflow_id, principal.tenant_id)
    actor = principal.actor
    with connect() as conn:
        row = load(conn, workflow_id, principal.tenant_id, lock=True)
        prior = replay_or_check(conn, row, command, "terminate", actor)
        if prior:
            return prior
        if row["status"] in {"completed", "terminated"}:
            raise HTTPException(409, "Workflow already ended")
        row["status"] = "terminated"
        row["pending"] = None
        return commit_event(conn, row, command, "terminate", "terminated", "operator_terminated", actor=actor)


@router.post("/{workflow_id}/compensate", response_model=Event)
def compensate(workflow_id: UUID, command: Command, principal: OperatorActor):
    """Reopen the incident record when the intent lists `reopen_incident`. Not a rollback."""
    expire_if_due(workflow_id, principal.tenant_id)
    actor = principal.actor
    with connect() as conn:
        row = load(conn, workflow_id, principal.tenant_id, lock=True)
        prior = replay_or_check(conn, row, command, "compensation", actor)
        if prior:
            return prior
        intent = Intent.model_validate(row["intent"])
        if "reopen_incident" not in intent.compensations:
            raise HTTPException(403, "The workflow's intent does not list this compensation")
        if row["status"] == "awaiting_approval":
            raise HTTPException(409, "Resolve the pending proposal before compensating")
        if row["incident_status"] != "resolved":
            raise HTTPException(409, "There is no resolved incident to reopen")
        conn.execute("UPDATE aegisx.workflows SET incident_status = 'open' WHERE id = %s", (row["id"],))
        row["incident_status"] = "open"
        return commit_event(
            conn, row, command, "compensation", "compensated", "incident_reopened", actor=actor,
            extra={"compensation": "reopen_incident", "limitations": COMPENSATION_LIMITATIONS},
        )


@router.get("/{workflow_id}/anchor", response_model=AnchorProof)
def anchor_proof(workflow_id: UUID, principal: OperatorActor):
    """Return the latest anchor covering this workflow with a Merkle inclusion proof."""
    with connect() as conn:
        row = load(conn, workflow_id, principal.tenant_id)
        entry = conn.execute(
            """SELECT e.anchor_id, e.leaf_index, e.revision, e.event_hash, e.leaf_hash,
                      a.sequence, a.previous_anchor_hash, a.merkle_root, a.leaf_count, a.anchor_hash,
                      a.sink, a.location, a.created_at
               FROM aegisx.anchor_entries e JOIN aegisx.anchors a ON a.id = e.anchor_id
               WHERE e.workflow_id = %s AND e.tenant_id = %s
               ORDER BY e.revision DESC, a.sequence DESC LIMIT 1""",
            (workflow_id, principal.tenant_id),
        ).fetchone()
        if entry is None:
            raise HTTPException(404, "No anchor covers this workflow yet")
        leaves = [item["leaf_hash"] for item in conn.execute(
            "SELECT leaf_hash FROM aegisx.anchor_entries WHERE anchor_id = %s ORDER BY leaf_index",
            (entry["anchor_id"],),
        ).fetchall()]
    if len(leaves) != entry["leaf_count"] or merkle_root(leaves) != entry["merkle_root"] \
            or leaves[entry["leaf_index"]] != entry["leaf_hash"]:
        raise HTTPException(503, "Anchor integrity check failed")
    return AnchorProof(
        entry={"workflow_id": str(workflow_id), "revision": entry["revision"], "event_hash": entry["event_hash"]},
        covers_current_revision=entry["revision"] == row["revision"],
        anchor={key: (value.isoformat() if key == "created_at" else value) for key, value in entry.items()
                if key in {"sequence", "previous_anchor_hash", "merkle_root", "leaf_count", "anchor_hash",
                           "sink", "location", "created_at"}},
        proof={"leaf_hash": entry["leaf_hash"], "path": merkle_path(leaves, entry["leaf_index"])},
    )
