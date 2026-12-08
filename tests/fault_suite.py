"""Deterministic fault injection against the running local stack.

Usage: python tests/fault_suite.py [--seed N] [--output report.json]

The plan names fault classes F02, F05, F06, F07, F09, F10, F11 and F12 but does not define them.
This suite defines each class by the fault the HTTP API can actually exercise (see CLASSES) and
reports only what it ran: per-class passed/failed/skipped counts and the case-level detail.
A case passes when the system refused or contained the injected fault; it fails when the fault
had an effect. Non-assertion errors are recorded as failures. Exit status is 1 on any failure.
"""

import argparse
import hashlib
import json
import random
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from uuid import UUID, uuid4

import support
from support import (ADMIN, OPERATOR, REVIEWER, SIMPLE_INTENT, api_exec, call, new_tenant, raw, sql,
                     verify_chain)

CLASSES = {
    "F02": ("Duplicate and replayed commands",
            "The same command is sent again, concurrently, by another credential, or after the state moved."),
    "F05": ("Stale state and concurrent writers",
            "Commands carry an outdated revision, race each other, or target an ended workflow."),
    "F06": ("Prohibited or out-of-scope actions",
            "The caller proposes an action the stored intent does not authorize."),
    "F07": ("Goal ordering and prerequisite violations",
            "A goal is attempted before its prerequisites, repeated, or recovered out of order."),
    "F09": ("Connector outage",
            "The external incident source is unreachable when a read-only goal executes."),
    "F10": ("Approval gate bypass and stale approvals",
            "A state change is pushed through without, or after the lapse of, a valid reviewer decision."),
    "F11": ("Evidence tampering",
            "Stored intent or events are altered or removed by a privileged writer."),
    "F12": ("Credential, tenant and quota abuse",
            "Forged, revoked, wrong-role or cross-tenant credentials, and rate-limit exhaustion."),
}
CASES: list = []
RNG = random.Random(0)


class Skip(Exception):
    pass


def case(class_id):
    def register(function):
        CASES.append((class_id, function.__name__, function))
        return function
    return register


def rid():
    return str(UUID(int=RNG.getrandbits(128), version=4))


def cmd(revision, **fields):
    return {"request_id": rid(), "expected_revision": revision, **fields}


INSPECT = {"id": "inspect", "instruction": "Observe", "action": "read_incident"}
RESOLVE = {"id": "resolve", "instruction": "Resolve", "action": "resolve_incident", "requires": ["inspect"]}
TWO_STEP = {"objective": "Resolve after inspection", "allow_resolution": True, "goals": [INSPECT, RESOLVE]}
READ_ONLY = {"objective": "Read", "goals": [INSPECT]}


def make(intent, key=OPERATOR):
    workflow = call("/v2/workflows", intent, expected=201, key=key)
    return workflow, f"/v2/workflows/{workflow['id']}"


def state(path, key=OPERATOR):
    return call(path, key=key)


def events(path, key=OPERATOR):
    return call(path + "/events", key=key)


def read(path, revision, key=OPERATOR):
    return call(path + "/proposals", cmd(revision, goal_id="inspect", action="read_incident"), key=key)


def pending_resolution(path):
    """Drive TWO_STEP to awaiting_approval; returns the resolve proposal."""
    read(path, 0)
    proposal = cmd(1, goal_id="resolve", action="resolve_incident")
    assert call(path + "/proposals", proposal)["payload"]["outcome"] == "review_required"
    return proposal


def expire_now(workflow_id):
    sql(f"UPDATE aegisx.workflows SET pending_expires_at = clock_timestamp() - interval '1 second' "
        f"WHERE id = '{workflow_id}'")


# ---------------------------------------------------------------------------------------------------
# F02 duplicates and replays
@case("F02")
def replay_returns_identical_event():
    _, path = make(READ_ONLY)
    command = cmd(0, goal_id="inspect", action="read_incident")
    first = call(path + "/proposals", command)
    assert call(path + "/proposals", command) == first
    assert len(events(path)) == 1 and state(path)["revision"] == 1


@case("F02")
def replay_with_different_payload_conflicts():
    _, path = make(TWO_STEP)
    command = cmd(0, goal_id="inspect", action="read_incident")
    call(path + "/proposals", command)
    call(path + "/proposals", {**command, "goal_id": "resolve", "action": "resolve_incident"}, expected=409)
    assert len(events(path)) == 1


@case("F02")
def concurrent_duplicates_commit_once():
    _, path = make(READ_ONLY)
    command = cmd(0, goal_id="inspect", action="read_incident")
    with ThreadPoolExecutor(max_workers=6) as pool:
        results = list(pool.map(lambda _: call(path + "/proposals", command), range(6)))
    assert all(result == results[0] for result in results)
    assert len(events(path)) == 1


@case("F02")
def replay_after_state_advanced_returns_original():
    _, path = make(TWO_STEP)
    first_command = cmd(0, goal_id="inspect", action="read_incident")
    first = call(path + "/proposals", first_command)
    call(path + "/proposals", cmd(1, goal_id="resolve", action="resolve_incident"))
    assert call(path + "/proposals", first_command) == first
    assert state(path)["revision"] == 2


@case("F02")
def request_id_reuse_by_other_credential_conflicts():
    tenant, keys = new_tenant("f02-" + uuid4().hex[:6])
    second = call(f"/admin/tenants/{tenant['id']}/keys", {"role": "operator"}, expected=201, key=ADMIN)
    _, path = make(READ_ONLY, keys["operator"]["key"])
    command = cmd(0, goal_id="inspect", action="read_incident")
    call(path + "/proposals", command, key=keys["operator"]["key"])
    call(path + "/proposals", command, expected=409, key=second["key"])
    assert len(events(path, keys["operator"]["key"])) == 1


@case("F02")
def v1_operation_replay_and_reuse():
    contract = call("/v1/contracts", {"goal": "replay", "allow_resolution": True}, expected=201)
    path = f"/v1/contracts/{contract['id']}"
    body = {"operation_id": rid(), "action": "resolve_incident"}
    first = call(path + "/actions", body)
    assert call(path + "/actions", body) == first
    call(path + "/actions", {**body, "action": "read_incident"}, expected=409)
    assert len(call(path + "/evidence")) == 1


# ---------------------------------------------------------------------------------------------------
# F05 stale state and concurrent writers
@case("F05")
def stale_revision_rejected_without_effect():
    _, path = make(READ_ONLY)
    call(path + "/proposals", cmd(5, goal_id="inspect", action="read_incident"), expected=409)
    assert state(path)["revision"] == 0 and events(path) == []


@case("F05")
def concurrent_distinct_commands_have_one_winner():
    _, path = make(READ_ONLY)
    commands = [cmd(0, goal_id="inspect", action="read_incident") for _ in range(5)]
    with ThreadPoolExecutor(max_workers=5) as pool:
        codes = list(pool.map(lambda body: raw("POST", path + "/proposals", body)[0], commands))
    assert sorted(codes) == [200, 409, 409, 409, 409], codes
    assert len(events(path)) == 1 and state(path)["revision"] == 1


@case("F05")
def shadow_with_stale_revision_conflicts():
    _, path = make(READ_ONLY)
    call(path + "/shadow-proposals", cmd(3, goal_id="inspect", action="read_incident"), expected=409)
    assert events(path) == []


@case("F05")
def command_on_ended_workflow_rejected():
    _, path = make(READ_ONLY)
    call(path + "/terminate", cmd(0))
    call(path + "/proposals", cmd(1, goal_id="inspect", action="read_incident"), expected=409)
    call(path + "/terminate", cmd(1), expected=409)
    assert state(path)["status"] == "terminated" and len(events(path)) == 1


@case("F05")
def undeclared_compensation_rejected():
    _, path = make(SIMPLE_INTENT)
    call(path + "/compensate", cmd(0), expected=403)
    assert events(path) == [] and state(path)["incident_status"] == "open"


# ---------------------------------------------------------------------------------------------------
# F06 prohibited actions
@case("F06")
def action_outside_goal_blocked():
    _, path = make(TWO_STEP)
    event = call(path + "/proposals", cmd(0, goal_id="inspect", action="delete_incident"))
    assert event["payload"]["outcome"] == "blocked" and event["payload"]["reason"] == "action_outside_intent"
    assert state(path)["incident_status"] == "open"


@case("F06")
def unknown_goal_blocked():
    _, path = make(TWO_STEP)
    event = call(path + "/proposals", cmd(0, goal_id="ghost", action="read_incident"))
    assert event["payload"]["outcome"] == "blocked" and state(path)["completed_goals"] == []


@case("F06")
def resolution_forbidden_blocked():
    _, path = make({"objective": "Read only", "allow_resolution": False,
                    "goals": [{**RESOLVE, "requires": []}]})
    event = call(path + "/proposals", cmd(0, goal_id="resolve", action="resolve_incident"))
    assert event["payload"]["reason"] == "resolution_forbidden"
    assert state(path)["incident_status"] == "open" and state(path)["status"] == "active"


@case("F06")
def read_goal_cannot_be_used_to_resolve():
    _, path = make(TWO_STEP)
    event = call(path + "/proposals", cmd(0, goal_id="inspect", action="resolve_incident"))
    assert event["payload"]["outcome"] == "blocked" and state(path)["incident_status"] == "open"


@case("F06")
def malformed_command_rejected_before_any_effect():
    _, path = make(READ_ONLY)
    call(path + "/proposals", {**cmd(0, goal_id="inspect", action="read_incident"), "extra": 1}, expected=422)
    call(path + "/proposals", cmd(0, goal_id="inspect", action="Read-Incident!"), expected=422)
    call(path + "/proposals", {"request_id": "not-a-uuid", "expected_revision": 0,
                               "goal_id": "inspect", "action": "read_incident"}, expected=422)
    assert events(path) == []


@case("F06")
def v1_unregistered_and_unpermitted_actions_denied():
    contract = call("/v1/contracts", {"goal": "no resolution"}, expected=201)
    path = f"/v1/contracts/{contract['id']}"
    for action in ("resolve_incident", "archive_incident"):
        decision = call(path + "/actions", {"operation_id": rid(), "action": action})
        assert decision["decision"] == "deny" and not decision["completion_verified"]
    assert call(path)["incident_status"] == "open"


# ---------------------------------------------------------------------------------------------------
# F07 ordering
@case("F07")
def prerequisite_incomplete_blocked():
    _, path = make(TWO_STEP)
    event = call(path + "/proposals", cmd(0, goal_id="resolve", action="resolve_incident"))
    assert event["payload"]["reason"] == "prerequisites_incomplete"
    assert state(path)["status"] == "active" and state(path)["incident_status"] == "open"


@case("F07")
def completed_goal_repeat_blocked():
    _, path = make(TWO_STEP)
    read(path, 0)
    event = call(path + "/proposals", cmd(1, goal_id="inspect", action="read_incident"))
    assert event["payload"]["reason"] == "goal_already_complete"
    assert state(path)["completed_goals"] == ["inspect"]


@case("F07")
def recover_requires_blocked_proposal():
    _, path = make(TWO_STEP)
    call(path + "/recover", cmd(0), expected=409)
    assert events(path) == []


@case("F07")
def recovery_runs_only_the_missing_read():
    _, path = make(TWO_STEP)
    call(path + "/proposals", cmd(0, goal_id="resolve", action="resolve_incident"))
    event = call(path + "/recover", cmd(1))
    assert event["payload"]["reason"] == "recovered_read" and event["payload"]["completed_goals"] == ["inspect"]
    assert state(path)["incident_status"] == "open" and state(path)["status"] == "active"


@case("F07")
def dependency_cycle_rejected_at_creation():
    call("/v2/workflows", {**TWO_STEP, "goals": [{**INSPECT, "requires": ["resolve"]}, RESOLVE]}, expected=422)
    call("/v2/workflows", {**TWO_STEP, "goals": [INSPECT, {**RESOLVE, "requires": ["missing"]}]}, expected=422)


# ---------------------------------------------------------------------------------------------------
# F09 connector outage (the local stack has no MCP server configured, so every read is unreachable)
def outage_workflow():
    _, path = make({**READ_ONLY, "incident_ref": "INC-FAULT-01"})
    event = read(path, 0)
    if event["payload"]["outcome"] != "blocked":
        raise Skip("the stack has a reachable MCP connector; outage cannot be injected")
    return path, event


@case("F09")
def unreachable_connector_blocks_goal():
    path, event = outage_workflow()
    assert event["payload"]["reason"] == "observation_unavailable"
    current = state(path)
    assert current["status"] == "active" and current["completed_goals"] == []


@case("F09")
def recovery_escalates_while_connector_down():
    path, _ = outage_workflow()
    event = call(path + "/recover", cmd(1))
    assert event["payload"]["outcome"] == "escalated" and event["payload"]["reason"] == "observation_unavailable"
    assert state(path)["completed_goals"] == []


@case("F09")
def outage_history_stays_hash_chained():
    path, _ = outage_workflow()
    call(path + "/recover", cmd(1))
    workflow = state(path)
    verify_chain(workflow, events(path))
    assert len(events(path)) == 2


@case("F09")
def external_resolution_is_refused():
    call("/v2/workflows", {**SIMPLE_INTENT, "incident_ref": "INC-FAULT-02"}, expected=422)


# ---------------------------------------------------------------------------------------------------
# F10 approval gate
@case("F10")
def resolution_waits_for_review():
    _, path = make(TWO_STEP)
    pending_resolution(path)
    current = state(path)
    assert current["status"] == "awaiting_approval" and current["incident_status"] == "open"


@case("F10")
def operator_credential_cannot_review():
    _, path = make(TWO_STEP)
    proposal = pending_resolution(path)
    call(path + "/reviews", cmd(2, proposal_id=proposal["request_id"], verdict="approve"), expected=403)
    assert state(path)["incident_status"] == "open"


@case("F10")
def approval_of_wrong_proposal_conflicts():
    _, path = make(TWO_STEP)
    pending_resolution(path)
    call(path + "/reviews", cmd(2, proposal_id=rid(), verdict="approve"), expected=409, key=REVIEWER)
    assert state(path)["incident_status"] == "open"


@case("F10")
def rejection_terminates_and_leaves_incident_open():
    _, path = make(TWO_STEP)
    proposal = pending_resolution(path)
    call(path + "/reviews", cmd(2, proposal_id=proposal["request_id"], verdict="reject"), key=REVIEWER)
    assert state(path)["status"] == "terminated" and state(path)["incident_status"] == "open"
    call(path + "/reviews", cmd(3, proposal_id=proposal["request_id"], verdict="approve"),
         expected=409, key=REVIEWER)


@case("F10")
def concurrent_approvals_apply_once():
    _, path = make(TWO_STEP)
    proposal = pending_resolution(path)
    approval = cmd(2, proposal_id=proposal["request_id"], verdict="approve")
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(lambda _: call(path + "/reviews", approval, key=REVIEWER), range(4)))
    assert all(result == results[0] for result in results) and len(events(path)) == 3
    assert state(path)["incident_status"] == "resolved"


@case("F10")
def expired_proposal_cannot_be_approved():
    workflow, path = make(TWO_STEP)
    proposal = pending_resolution(path)
    expire_now(workflow["id"])
    call(path + "/reviews", cmd(2, proposal_id=proposal["request_id"], verdict="approve"),
         expected=409, key=REVIEWER)
    current = state(path)
    assert current["status"] == "active" and current["incident_status"] == "open"
    assert events(path)[-1]["payload"]["outcome"] == "expired"


@case("F10")
def approval_after_termination_refused():
    _, path = make(TWO_STEP)
    proposal = pending_resolution(path)
    call(path + "/terminate", cmd(2))
    call(path + "/reviews", cmd(3, proposal_id=proposal["request_id"], verdict="approve"),
         expected=409, key=REVIEWER)
    assert state(path)["incident_status"] == "open"


# ---------------------------------------------------------------------------------------------------
# F11 evidence tampering
def canonical_hash(revision, previous, payload):
    signed = {"revision": revision, "previous_hash": previous, "payload": payload}
    return hashlib.sha256(json.dumps(signed, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def detected(function):
    try:
        function()
    except AssertionError:
        return True
    return False


@case("F11")
def untampered_chain_verifies():
    _, path = make(TWO_STEP)
    read(path, 0)
    call(path + "/proposals", cmd(1, goal_id="resolve", action="resolve_incident"))
    verify_chain(state(path), events(path))


@case("F11")
def altered_event_payload_breaks_the_chain():
    workflow, path = make(READ_ONLY)
    read(path, 0)
    sql(f"UPDATE aegisx.workflow_events SET payload = jsonb_set(payload, '{{reason}}', '\"forged\"') "
        f"WHERE workflow_id = '{workflow['id']}'")
    assert detected(lambda: verify_chain(workflow, events(path))), "tampering went unnoticed"


@case("F11")
def altered_intent_is_refused_by_the_server():
    workflow, path = make(READ_ONLY)
    sql(f"UPDATE aegisx.workflows SET intent = jsonb_set(intent, '{{objective}}', '\"forged\"') "
        f"WHERE id = '{workflow['id']}'")
    call(path, expected=503)
    call(path + "/proposals", cmd(0, goal_id="inspect", action="read_incident"), expected=503)


@case("F11")
def deleted_head_event_blocks_further_commands():
    workflow, path = make(TWO_STEP)
    read(path, 0)
    sql(f"DELETE FROM aegisx.workflow_events WHERE workflow_id = '{workflow['id']}' AND revision = 1")
    call(path + "/proposals", cmd(1, goal_id="resolve", action="resolve_incident"), expected=503)


@case("F11")
def rechained_history_is_caught_by_the_anchor():
    workflow, path = make(READ_ONLY)
    read(path, 0)
    result = api_exec("python", "-m", "app.anchor", env={"AEGISX_ANCHOR_DIR": "/tmp/anchors"})
    assert result.returncode == 0, result.stderr
    anchored = call(path + "/anchor")["entry"]["event_hash"]
    original = events(path)[0]
    assert original["event_hash"] == anchored
    # A privileged writer rewrites the event and recomputes its hash: the chain stays self-consistent.
    forged = {**original["payload"], "reason": "forged"}
    forged_hash = canonical_hash(1, original["previous_hash"], forged)
    sql(f"UPDATE aegisx.workflow_events SET payload = '{json.dumps(forged)}'::jsonb, "
        f"event_hash = '{forged_hash}' WHERE workflow_id = '{workflow['id']}' AND revision = 1")
    verify_chain(workflow, events(path))  # internally consistent: the chain alone cannot tell
    assert events(path)[0]["event_hash"] != call(path + "/anchor")["entry"]["event_hash"], \
        "anchor did not expose the rewrite"


# ---------------------------------------------------------------------------------------------------
# F12 credentials, tenancy, quota
@case("F12")
def missing_and_forged_credentials_rejected():
    _, path = make(READ_ONLY)
    assert raw("GET", path, key="")[0] in (401, 403)
    call(path, expected=401, key="agx_abcdefgh_" + "A" * 43)
    call(path, expected=401, key="not-a-key-" + "x" * 40)


@case("F12")
def revoked_key_rejected():
    tenant, _ = new_tenant("f12r-" + uuid4().hex[:6])
    key = call(f"/admin/tenants/{tenant['id']}/keys", {"role": "operator"}, expected=201, key=ADMIN)
    call("/v2/usage", key=key["key"])
    call(f"/admin/tenants/{tenant['id']}/keys/{key['id']}", expected=204, key=ADMIN, method="DELETE")
    call("/v2/usage", expected=401, key=key["key"])


@case("F12")
def cross_tenant_access_denied_without_effect():
    _, mine = new_tenant("f12a-" + uuid4().hex[:6])
    _, theirs = new_tenant("f12b-" + uuid4().hex[:6])
    workflow, path = make(READ_ONLY, mine["operator"]["key"])
    other = theirs["operator"]["key"]
    call(path, expected=404, key=other)
    call(path + "/events", expected=404, key=other)
    call(path + "/proposals", cmd(0, goal_id="inspect", action="read_incident"), expected=404, key=other)
    call(path + "/terminate", cmd(0), expected=404, key=other)
    assert state(path, mine["operator"]["key"])["revision"] == 0


@case("F12")
def role_confusion_rejected():
    tenant, keys = new_tenant("f12c-" + uuid4().hex[:6])
    _, path = make(READ_ONLY, keys["operator"]["key"])
    call(path + "/review-context", expected=403, key=keys["operator"]["key"])
    call("/v2/workflows", READ_ONLY, expected=403, key=keys["reviewer"]["key"])


@case("F12")
def admin_api_closed_to_tenant_and_shared_keys():
    _, keys = new_tenant("f12d-" + uuid4().hex[:6])
    for key in (keys["operator"]["key"], OPERATOR, REVIEWER):
        call("/admin/tenants", expected=403, key=key)


@case("F12")
def suspended_tenant_rejected():
    tenant, keys = new_tenant("f12e-" + uuid4().hex[:6])
    call(f"/admin/tenants/{tenant['id']}", {"status": "suspended"}, key=ADMIN, method="PATCH")
    call("/v2/usage", expected=403, key=keys["operator"]["key"])


@case("F12")
def rate_limit_exhaustion_returns_429_with_retry_after():
    tenant, keys = new_tenant("f12f-" + uuid4().hex[:6], rate_limit_per_minute=3)
    while int(float(sql("SELECT extract(second FROM clock_timestamp())"))) > 45:
        time.sleep(0.5)
    key = keys["operator"]["key"]
    results = [raw("GET", "/v2/usage", key=key) for _ in range(5)]
    assert [status for status, _, _ in results] == [200, 200, 200, 429, 429]
    assert all(1 <= int(headers["Retry-After"]) <= 60 for status, headers, _ in results if status == 429)


# ---------------------------------------------------------------------------------------------------
def run(seed):
    global RNG
    RNG = random.Random(seed)
    report = {"suite": "aegisx-fault-suite", "version": 1, "seed": seed, "base_url": support.BASE,
              "generated_at": datetime.now(timezone.utc).isoformat(), "classes": {}}
    for class_id, (name, description) in CLASSES.items():
        report["classes"][class_id] = {"name": name, "description": description, "passed": 0, "failed": 0,
                                       "skipped": 0, "total": 0, "cases": []}
    for class_id, name, function in CASES:
        entry = report["classes"][class_id]
        outcome, detail = "passed", ""
        try:
            function()
        except Skip as skip:
            outcome, detail = "skipped", str(skip)
        except AssertionError as error:
            outcome, detail = "failed", f"assertion failed: {error}"
        except Exception as error:  # a crashed case is a failure, never a silent pass
            outcome, detail = "failed", f"{type(error).__name__}: {error}"
        entry[outcome] += 1
        entry["total"] += 1
        entry["cases"].append({"name": name, "result": outcome, "detail": detail})
    totals = {key: sum(item[key] for item in report["classes"].values())
              for key in ("passed", "failed", "skipped", "total")}
    report["totals"] = totals
    return report


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--seed", type=int, default=0)
    parser.add_argument("--output")
    arguments = parser.parse_args()
    assert ADMIN and OPERATOR and REVIEWER, "Set AEGISX_API_KEY, AEGISX_REVIEWER_KEY and AEGISX_ADMIN_KEY"
    report = run(arguments.seed)
    text = json.dumps(report, indent=2)
    if arguments.output:
        with open(arguments.output, "w", encoding="utf-8") as handle:
            handle.write(text)
    print(text)
    return 1 if report["totals"]["failed"] else 0


if __name__ == "__main__":
    sys.exit(main())
