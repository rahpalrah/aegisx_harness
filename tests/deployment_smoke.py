"""Check ingress and optionally run a synthetic workflow using two distinct roles."""

import json
import os
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import ProxyHandler, Request, build_opener, urlopen
from uuid import uuid4


def main():
    base = os.environ["AEGISX_BASE_URL"].rstrip("/")
    local = urlsplit(base).hostname in {"localhost", "127.0.0.1", "::1"}
    if not local and urlsplit(base).scheme != "https":
        raise ValueError("Deployment checks require HTTPS outside loopback")
    open_request = build_opener(ProxyHandler({})).open if local else urlopen

    def call(path, *, expected=200, body=None, token=None, decode=True):
        headers = {"Content-Type": "application/json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        data = None if body is None else json.dumps(body).encode()
        request = Request(base + path, data, headers)
        try:
            response = open_request(request, timeout=15)
        except HTTPError as error:
            if error.code != expected:
                raise
            error.close()
            return None
        with response:
            assert response.status == expected, (path, response.status)
            return json.load(response) if decode else None

    assert call("/health/live")["status"] == "ok"
    assert call("/health/ready")["status"] == "ready"
    call("/docs", decode=False)
    call("/workflows", decode=False)
    assert "/v2/workflows/{workflow_id}/reviews" in call("/openapi.json")["paths"]
    sentinel = "/v2/workflows/" + str(uuid4())
    call(sentinel, expected=401)
    call(sentinel, expected=401, token="invalid-test-token")
    print("Ingress, readiness, API contract, and authentication rejection passed")

    operator = os.getenv("AEGISX_OPERATOR_TOKEN")
    reviewer = os.getenv("AEGISX_REVIEWER_TOKEN")
    if not operator and not reviewer:
        print("Authenticated workflow skipped. Supply both role tokens to exercise it.")
        return
    if not operator or not reviewer or operator == reviewer:
        raise ValueError("Supply two distinct role tokens")

    def command(revision, **fields):
        return dict(request_id=str(uuid4()), expected_revision=revision, **fields)

    workflow = call("/v2/workflows", expected=201, token=operator, body={
        "objective": "Synthetic deployment smoke test",
        "allow_resolution": True,
        "goals": [
            {"id": "inspect", "instruction": "Inspect synthetic state", "action": "read_incident"},
            {"id": "resolve", "instruction": "Resolve synthetic case", "action": "resolve_incident",
             "requires": ["inspect"]},
        ],
    })
    path = "/v2/workflows/" + workflow["id"]
    action = command(0, action="resolve_incident", goal_id="resolve")
    assert call(path + "/proposals", token=operator, body=action)["payload"]["outcome"] == "blocked"
    assert call(path + "/recover", token=operator, body=command(1))["payload"]["reason"] == "recovered_read"
    action = command(2, action="resolve_incident", goal_id="resolve")
    assert call(path + "/proposals", token=operator, body=action)["payload"]["status"] == "awaiting_approval"
    approval = command(3, proposal_id=action["request_id"], verdict="approve")
    call(path + "/reviews", expected=403, token=operator, body=approval)
    decision = call(path + "/reviews", token=reviewer, body=approval)
    assert decision == call(path + "/reviews", token=reviewer, body=approval)
    assert call(path, token=operator)["status"] == "completed"
    assert len(call(path + "/events", token=operator)) == 4
    print(f"Authenticated workflow, recovery, human approval, and replay passed ({workflow['id']})")


if __name__ == "__main__":
    main()
