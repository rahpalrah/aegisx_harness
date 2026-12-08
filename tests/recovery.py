"""Phase 2: pending-proposal TTL and explicit compensation. Needs the Compose stack."""

from concurrent.futures import ThreadPoolExecutor
from uuid import uuid4

from support import OPERATOR, REVIEWER, SIMPLE_INTENT, api_exec, call, command, sql, verify_chain

COMPENSABLE = {**SIMPLE_INTENT, "compensations": ["reopen_incident"]}


def start(intent):
    workflow = call("/v2/workflows", intent, expected=201)
    return workflow, f"/v2/workflows/{workflow['id']}"


def propose_resolution(path, revision=0):
    proposal = command(revision, goal_id="resolve", action="resolve_incident")
    event = call(path + "/proposals", proposal)
    assert event["payload"]["outcome"] == "review_required"
    return proposal


def expire_now(workflow_id):
    sql(f"UPDATE aegisx.workflows SET pending_expires_at = clock_timestamp() - interval '1 second' "
        f"WHERE id = '{workflow_id}'")


# --- intent validation ---------------------------------------------------------------------------
call("/v2/workflows", {**SIMPLE_INTENT, "compensations": ["delete_everything"]}, expected=422)
read_only = {"objective": "Read", "goals": [{"id": "a", "instruction": "r", "action": "read_incident"}]}
call("/v2/workflows", {**read_only, "compensations": ["reopen_incident"]}, expected=422)
assert call("/v2/workflows", SIMPLE_INTENT, expected=201)["intent"]["compensations"] == []

# --- default TTL is recorded -----------------------------------------------------------------------
workflow, path = start(SIMPLE_INTENT)
proposal = propose_resolution(path)
remaining = float(sql(f"SELECT extract(epoch FROM pending_expires_at - clock_timestamp()) "
                      f"FROM aegisx.workflows WHERE id = '{workflow['id']}'"))
assert 86300 < remaining <= 86400, remaining
assert call(path)["pending_expires_at"] is not None

# --- expiry on read: event recorded, workflow returns to active, chain intact ----------------------
expire_now(workflow["id"])
with ThreadPoolExecutor(max_workers=4) as pool:
    states = list(pool.map(lambda _: call(path), range(4)))
assert all(state["status"] == "active" and state["pending"] is None for state in states)
assert all(state["revision"] == 2 for state in states), [state["revision"] for state in states]
events = call(path + "/events")
assert len(events) == 2, "concurrent reads must record exactly one expiry event"
expiry = events[-1]["payload"]
assert expiry["kind"] == "expiry" and expiry["outcome"] == "expired"
assert expiry["reason"] == "pending_ttl_elapsed" and expiry["actor"] == "system:ttl"
assert expiry["expired_proposal"]["request_id"] == proposal["request_id"]
assert expiry["status"] == "active" and expiry["incident_status"] == "open"
verify_chain(workflow, events)
assert call(path)["incident_status"] == "open"

# A reviewer can no longer approve the expired proposal, and nothing executes.
call(path + "/reviews", command(2, proposal_id=proposal["request_id"], verdict="approve"),
     expected=409, key=REVIEWER)
call(path + "/reviews", command(1, proposal_id=proposal["request_id"], verdict="approve"),
     expected=409, key=REVIEWER)
assert call(path)["incident_status"] == "open"
# A fresh proposal after expiry works and can be approved.
fresh = propose_resolution(path, 2)
done = call(path + "/reviews", command(3, proposal_id=fresh["request_id"], verdict="approve"), key=REVIEWER)
assert done["payload"]["status"] == "completed"
verify_chain(workflow, call(path + "/events"))

# --- expiry is triggered by every access path --------------------------------------------------------
for label in ("review-context", "events", "propose", "terminate", "review"):
    workflow, path = start(SIMPLE_INTENT)
    proposal = propose_resolution(path)
    expire_now(workflow["id"])
    if label == "review-context":
        assert call(path + "/review-context", key=REVIEWER)["pending"] is None
    elif label == "events":
        assert call(path + "/events")[-1]["payload"]["outcome"] == "expired"
    elif label == "propose":
        call(path + "/proposals", command(1, goal_id="resolve", action="resolve_incident"), expected=409)
    elif label == "terminate":
        call(path + "/terminate", command(1), expected=409)
    else:
        call(path + "/reviews", command(1, proposal_id=proposal["request_id"], verdict="approve"),
             expected=409, key=REVIEWER)
    state = call(path)
    assert state["status"] == "active" and state["revision"] == 2, (label, state)
    assert call(path + "/events")[-1]["payload"]["kind"] == "expiry", label
    verify_chain(workflow, call(path + "/events"))

# A pending proposal inside its TTL is untouched.
workflow, path = start(SIMPLE_INTENT)
propose_resolution(path)
assert call(path)["status"] == "awaiting_approval" and call(path)["revision"] == 1

# --- TTL configuration parsing ---------------------------------------------------------------------------
probe = "import os; from app.workflows import pending_ttl_seconds as t; print(t())"
assert api_exec("python", "-c", probe).stdout.strip() == "86400"
assert api_exec("python", "-c", probe, env={"AEGISX_PENDING_TTL_SECONDS": "90"}).stdout.strip() == "90"
for bad in ("0", "-5", "abc", "999999999"):
    result = api_exec("python", "-c", probe, env={"AEGISX_PENDING_TTL_SECONDS": bad})
    assert result.returncode != 0, bad

# --- compensation ---------------------------------------------------------------------------------------------
plain, plain_path = start(SIMPLE_INTENT)
call(plain_path + "/compensate", command(0), expected=403)  # intent does not list it

workflow, path = start(COMPENSABLE)
call(path + "/compensate", command(0), expected=409)  # nothing resolved yet
proposal = propose_resolution(path)
call(path + "/compensate", command(1), expected=409)  # still awaiting approval
call(path + "/reviews", command(1, proposal_id=proposal["request_id"], verdict="approve"), key=REVIEWER)
assert call(path)["incident_status"] == "resolved"
request = command(2)
compensated = call(path + "/compensate", request)
payload = compensated["payload"]
assert payload["kind"] == "compensation" and payload["outcome"] == "compensated"
assert payload["reason"] == "incident_reopened" and payload["incident_status"] == "open"
assert payload["compensation"] == "reopen_incident"
assert "not a rollback" in payload["limitations"].lower()
state = call(path)
assert state["incident_status"] == "open" and state["status"] == "completed" and state["revision"] == 3
assert call(path + "/compensate", request) == compensated  # idempotent replay
call(path + "/compensate", command(3), expected=409)  # already reopened
call(path + "/compensate", {**request, "expected_revision": 5}, expected=409)  # different command
verify_chain(workflow, call(path + "/events"))
# Compensation requires an operator credential, not a reviewer one.
call(path + "/compensate", command(3), expected=401, key="invalid")
print("AegisX pending TTL and compensation tests passed")
