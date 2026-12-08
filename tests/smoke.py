import json
import os
from concurrent.futures import ThreadPoolExecutor
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import ProxyHandler, Request, build_opener, urlopen
from uuid import uuid4

BASE = os.getenv("AEGISX_BASE_URL", "http://127.0.0.1:8000")
KEY = os.environ["AEGISX_API_KEY"]
open_request = (
    build_opener(ProxyHandler({})).open
    if urlsplit(BASE).hostname in {"localhost", "127.0.0.1", "::1"}
    else urlopen
)


def call(path, body=None, *, expected=200, key=KEY):
    data = None if body is None else json.dumps(body).encode()
    request = Request(
        BASE + path, data, {"Authorization": f"Bearer {key}", "Content-Type": "application/json"}
    )
    try:
        response = open_request(request, timeout=15)
    except HTTPError as error:
        response = error
    with response:
        assert response.status == expected, (path, response.status, response.read())
        return json.load(response)


assert call("/health/ready") == {"status": "ready"}
assert "/v1/contracts/{contract_id}/actions" in call("/openapi.json")["paths"]
call("/v1/contracts", {"goal": "Unauthorized"}, expected=401, key="invalid")

contract = call("/v1/contracts", {"goal": "Inspect incident"}, expected=201)
path = f"/v1/contracts/{contract['id']}"
call(path + "/evidence?offset=-1", expected=422)
proposal = {"operation_id": str(uuid4()), "action": "resolve_incident"}
with ThreadPoolExecutor(max_workers=4) as pool:
    attempts = list(pool.map(lambda _: call(path + "/actions", proposal), range(4)))
assert all(result == attempts[0] for result in attempts)
assert attempts[0]["decision"] == "deny"
assert call(path)["incident_status"] == "open"
assert call(path + "/evidence") == [attempts[0]]
call(path + "/actions", {**proposal, "action": "read_incident"}, expected=409)

contract = call("/v1/contracts", {"goal": "Resolve incident", "allow_resolution": True}, expected=201)
path = f"/v1/contracts/{contract['id']}"
unknown = call(path + "/actions", {"operation_id": str(uuid4()), "action": "archive_incident"})
assert unknown["decision"] == "deny" and not unknown["completion_verified"]
resolved = call(path + "/actions", proposal)
assert resolved["decision"] == "allow" and resolved["completion_verified"]
assert call(path)["incident_status"] == "resolved"
assert call(path + "/evidence") == [unknown, resolved]
assert call(path + "/evidence?offset=1") == [resolved]
print("AegisX API smoke test passed")

reviewer = os.getenv("AEGISX_REVIEWER_KEY")
if reviewer:
    import hashlib

    root = "/v2/workflows"
    inspect = {"id": "inspect", "instruction": "Observe", "action": "read_incident"}
    resolve = {
        "id": "resolve", "instruction": "Resolve", "action": "resolve_incident", "requires": ["inspect"]
    }
    intent = {"objective": "Resolve after inspection", "allow_resolution": True, "goals": [inspect, resolve]}
    cycle = [{**inspect, "requires": ["resolve"]}, resolve]
    call(root, {**intent, "goals": cycle}, expected=422)
    workflow = call(root, intent, expected=201)
    path = f"{root}/{workflow['id']}"

    def command(revision, **fields):
        return {"request_id": str(uuid4()), "expected_revision": revision, **fields}

    assert call(path + "/context/resolve")["next_read_only_goals"] == ["inspect"]
    early = command(0, goal_id="resolve", action="resolve_incident")
    shadow = call(path + "/shadow-proposals", early)
    assert shadow["outcome"] == "blocked" and shadow["reason"] == "prerequisites_incomplete"
    assert call(path)["revision"] == 0 and call(path + "/events") == []
    assert call(path + "/proposals", early)["payload"]["reason"] == "prerequisites_incomplete"
    call(path + "/proposals", command(0, goal_id="inspect", action="read_incident"), expected=409)
    checked = call(path + "/proposals", command(1, goal_id="inspect", action="read_incident"))
    assert checked["payload"]["outcome"] == "verified"
    proposal = command(2, goal_id="resolve", action="resolve_incident")
    assert call(path + "/shadow-proposals", proposal)["outcome"] == "review_required"
    assert call(path)["revision"] == 2 and len(call(path + "/events")) == 2
    proposed = call(path + "/proposals", proposal)
    assert proposed["payload"]["outcome"] == "review_required"
    assert call(path)["incident_status"] == "open"
    approval = command(3, proposal_id=proposal["request_id"], verdict="approve")
    call(path + "/reviews", approval, expected=403)
    assert call(path + "/review-context", key=reviewer)["pending"] == proposal
    call(path + "/reviews", {**approval, "proposal_id": str(uuid4())}, expected=409, key=reviewer)
    with ThreadPoolExecutor(max_workers=4) as pool:
        approvals = list(pool.map(lambda _: call(path + "/reviews", approval, key=reviewer), range(4)))
    assert all(event == approvals[0] for event in approvals)
    final = call(path)
    assert final["status"] == "completed" and final["incident_status"] == "resolved"
    assert len(call(path + "/context/resolve")["evidence"]) == 2
    history = call(path + "/events")
    assert len(history) == 4
    previous = workflow["intent_hash"]
    for event in history:
        assert event["previous_hash"] == previous
        signed = {field: event[field] for field in ("revision", "previous_hash", "payload")}
        previous = hashlib.sha256(json.dumps(signed, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        assert event["event_hash"] == previous
    call(path + "/terminate", command(4), expected=409)

    single = {**intent, "goals": [{**resolve, "requires": []}]}
    for termination in ("review", "operator"):
        row = call(root, single, expected=201)
        path = f"{root}/{row['id']}"
        proposal = command(0, goal_id="resolve", action="resolve_incident")
        call(path + "/proposals", proposal)
        if termination == "review":
            rejection = command(1, proposal_id=proposal["request_id"], verdict="reject")
            event = call(path + "/reviews", rejection, key=reviewer)
        else:
            event = call(path + "/terminate", command(1))
        assert event["payload"]["status"] == "terminated"
        assert call(path)["incident_status"] == "open"
        call(path + "/reviews", command(2, proposal_id=proposal["request_id"], verdict="approve"),
             expected=409, key=reviewer)
    row = call(root, {**single, "allow_resolution": False}, expected=201)
    path = f"{root}/{row['id']}"
    blocked = call(path + "/proposals", command(0, goal_id="resolve", action="resolve_incident"))
    assert blocked["payload"]["reason"] == "resolution_forbidden"
    row = call(root, intent, expected=201)
    path = f"{root}/{row['id']}"
    call(path + "/proposals", command(0, goal_id="resolve", action="resolve_incident"))
    recovery = command(1)
    recovered = call(path + "/recover", recovery)
    assert recovered["payload"]["reason"] == "recovered_read"
    assert recovered["payload"]["completed_goals"] == ["inspect"]
    assert call(path + "/recover", recovery) == recovered
    assert call(path)["incident_status"] == "open"
    call(root, {**intent, "incident_ref": "INC001"}, expected=422)
    print("AegisX workflow approval, denial, termination and evidence tests passed")
