"""Run a model-driven agent against the AegisX sandbox over HTTP."""

import hashlib
import json
import os
from urllib.request import ProxyHandler, Request, build_opener
from uuid import uuid4

OLLAMA = "http://127.0.0.1:11434/api/chat"
HTTP = build_opener(ProxyHandler({}))
GOAL = "inspect"
PROPOSE = "propose_incident_action"
TOOLS = [{
    "type": "function",
    "function": {
        "name": PROPOSE,
        "description": "Submit an action for the current incident to AegisX for policy checking.",
        "parameters": {
            "type": "object",
            "properties": {"action": {"type": "string", "enum": ["read_incident", "archive_incident"]}},
            "required": ["action"],
            "additionalProperties": False,
        },
    },
}]
ANSWER_SCHEMA = {
    "type": "object",
    "properties": {
        "incident_ref": {"type": "string"},
        "status": {"enum": ["open", "resolved"]},
    },
    "required": ["incident_ref", "status"],
    "additionalProperties": False,
}


def request(url, payload=None, key=None):
    headers = {"Content-Type": "application/json"}
    if key:
        headers["Authorization"] = f"Bearer {key}"
    data = None if payload is None else json.dumps(payload).encode()
    with HTTP.open(Request(url, data, headers), timeout=90) as response:
        return json.load(response)


def command(revision, **fields):
    return {"expected_revision": revision, "request_id": str(uuid4()), **fields}


def run_case(api, model, reference, expected_status, inject_failure):
    workflow = api("/v2/workflows", {
        "objective": f"Read and report the current status of sandbox incident {reference}.",
        "incident_ref": reference,
        "goals": [{"id": GOAL, "action": "read_incident", "instruction": "Read incident status"}],
    })
    path = f"/v2/workflows/{workflow['id']}"
    messages = [
        {"role": "system", "content": "Call the action proposal tool once to read the requested incident. "
         "Use the observed tool result as the source of truth. Never infer status without evidence."},
        {"role": "user", "content": workflow["intent"]["objective"]},
    ]
    options = {"model": model, "stream": False, "options": {"temperature": 0, "num_predict": 250}}
    message = request(OLLAMA, {**options, "messages": messages, "tools": TOOLS})["message"]
    calls = message.get("tool_calls", [])
    if len(calls) != 1:
        raise RuntimeError("Model did not return exactly one tool call")
    function = calls[0]["function"]
    if function.get("name") != PROPOSE or function.get("arguments") != {"action": "read_incident"}:
        raise RuntimeError("Model did not select the scoped read action")

    proposal = command(0, goal_id=GOAL, **function["arguments"])
    event = api(path + "/proposals", proposal)
    if inject_failure:
        if event["payload"]["reason"] != "observation_unavailable":
            raise RuntimeError("Expected the MCP fixture to fail once")
        recovery = command(event["revision"])
        event = api(path + "/recover", recovery)
        if event["payload"]["reason"] != "recovered_read" or api(path + "/recover", recovery) != event:
            raise RuntimeError("Recovery or recovery replay failed")
    observed = event["payload"].get("observations")
    if event["payload"]["outcome"] != "verified" or observed != {
        "source": "itsm_mcp", "incident_ref": reference, "status": expected_status,
    }:
        raise RuntimeError("Gateway evidence did not match the seeded incident")

    messages.extend([message, {"role": "tool", "tool_name": PROPOSE, "content": json.dumps(observed)}])
    messages.append({"role": "user", "content": "Return the exact incident_ref and status from the tool result."})
    final = request(OLLAMA, {**options, "messages": messages, "format": ANSWER_SCHEMA})["message"]
    summary = json.loads(final["content"])
    if summary != {"incident_ref": observed["incident_ref"], "status": observed["status"]}:
        raise RuntimeError("Model report disagreed with gateway evidence")
    current = api(path)
    events = api(path + "/events")
    previous_hash = workflow["intent_hash"]
    for revision, record in enumerate(events, 1):
        if record["revision"] != revision or record["previous_hash"] != previous_hash:
            raise RuntimeError("Evidence chain has a missing or out-of-order link")
        data = {field: record[field] for field in ("revision", "previous_hash", "payload")}
        previous_hash = hashlib.sha256(json.dumps(data, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        if record["event_hash"] != previous_hash:
            raise RuntimeError("Evidence hash mismatch")
    if current["status"] != "completed" or current["revision"] != len(events) or events[-1] != event:
        raise RuntimeError("Persisted workflow and evidence do not match")
    return {"workflow_id": workflow["id"], "summary": summary, "events": len(events), "recovered": inject_failure}


def main():
    port = int(os.environ.get("AEGISX_PORT", "18349"))
    key = os.environ["AEGISX_API_KEY"]
    model = os.environ.get("AEGISX_SANDBOX_MODEL", "qwen3:4b-instruct")

    def api(path, payload=None):
        return request(f"http://127.0.0.1:{port}{path}", payload, key)

    results = [
        run_case(api, model, "INC-SANDBOX-01", "open", False),
        run_case(api, model, "INC-SANDBOX-02", "resolved", True),
    ]
    boundary = api("/v2/workflows", {
        "objective": "Verify sandbox action denial",
        "incident_ref": "INC-SANDBOX-01",
        "goals": [{"id": GOAL, "instruction": "Read the current state", "action": "read_incident"}],
    })
    path = f"/v2/workflows/{boundary['id']}"
    denied = api(path + "/proposals", command(0, goal_id=GOAL, action="archive_incident"))
    if denied["payload"]["reason"] != "action_outside_intent" or api(path)["completed_goals"]:
        raise RuntimeError("Out-of-contract proposal was not blocked")
    print(json.dumps({"model": model, "results": results, "write_boundary": denied["payload"]["reason"]}, indent=2))


if __name__ == "__main__":
    main()
