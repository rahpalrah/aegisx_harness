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

    def call(path, *, expected=200, body=None, token=None, decode=True, method=None):
        headers = {"Content-Type": "application/json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        data = None if body is None else json.dumps(body).encode()
        request = Request(base + path, data, headers, method=method)
        try:
            response = open_request(request, timeout=15)
        except HTTPError as error:
            if error.code != expected:
                raise
            error.close()
            return None
        with response:
            assert response.status == expected, (path, response.status)
            return json.load(response) if decode and expected != 204 else None

    assert call("/health/live")["status"] == "ok"
    assert call("/health/ready")["status"] == "ready"
    call("/docs", decode=False)
    call("/workflows", decode=False)
    paths = call("/openapi.json")["paths"]
    for required in ("/v2/workflows/{workflow_id}/reviews", "/v2/usage", "/admin/tenants",
                     "/v2/workflows/{workflow_id}/anchor", "/v2/workflows/{workflow_id}/compensate"):
        assert required in paths, required
    sentinel = "/v2/workflows/" + str(uuid4())
    call(sentinel, expected=401)
    call(sentinel, expected=401, token="invalid-test-token")
    for admin_path in ("/admin/tenants",):
        status = None
        try:
            call(admin_path, expected=401)
        except HTTPError as error:
            status = error.code
        assert status in (None, 403), status
    print("Ingress, readiness, API contract, and authentication rejection passed")

    admin = os.getenv("AEGISX_ADMIN_KEY")
    if admin:
        tenant = call("/admin/tenants", expected=201, token=admin,
                      body={"name": "smoke-" + uuid4().hex[:10], "rate_limit_per_minute": 60})
        keys = {role: call(f"/admin/tenants/{tenant['id']}/keys", expected=201, token=admin,
                           body={"role": role}) for role in ("operator", "reviewer")}
        other = call("/admin/tenants", expected=201, token=admin, body={"name": "smoke-" + uuid4().hex[:10]})
        other_key = call(f"/admin/tenants/{other['id']}/keys", expected=201, token=admin,
                         body={"role": "operator"})
        try:
            created = call("/v2/workflows", expected=201, token=keys["operator"]["key"], body={
                "objective": "Tenant smoke test", "allow_resolution": True,
                "goals": [{"id": "resolve", "instruction": "Resolve", "action": "resolve_incident"}]})
            path = "/v2/workflows/" + created["id"]
            assert call(path, token=keys["operator"]["key"])["id"] == created["id"]
            call(path, expected=404, token=other_key["key"])
            assert call("/v2/usage", token=keys["operator"]["key"])["workflows_created"] == 1
        finally:
            for tenant_id, issued in ((tenant["id"], list(keys.values())), (other["id"], [other_key])):
                for issued_key in issued:
                    call(f"/admin/tenants/{tenant_id}/keys/{issued_key['id']}", expected=204, token=admin,
                         method="DELETE")
                call(f"/admin/tenants/{tenant_id}", token=admin, method="PATCH", body={"status": "suspended"})
        print("Tenant onboarding, key authentication, isolation, and usage passed")
    else:
        print("Tenant smoke skipped. Set AEGISX_ADMIN_KEY to exercise it.")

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
