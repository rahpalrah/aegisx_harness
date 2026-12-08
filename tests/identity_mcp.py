"""Opt-in integration checks. Run inside the API container with its database."""

import os
import socket
import subprocess
import sys
import time
from types import SimpleNamespace
from unittest.mock import patch
from uuid import uuid4

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from app.main import app

MCP = "http://127.0.0.1:8761/mcp"
ISSUER = "https://identity.example.test/realm"
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
FIXTURE = """
from app.incident_mcp import RemoteIncident
from mcp.server.fastmcp import FastMCP
mcp = FastMCP("test", host="127.0.0.1", port=8761, stateless_http=True)
@mcp.tool()
def read_incident(incident_ref: str) -> RemoteIncident:
    return RemoteIncident(incident_ref=incident_ref, status="resolved")
mcp.run(transport="streamable-http")
"""


def bearer(subject, roles, audience="aegisx-test"):
    now = int(time.time())
    claims = dict(sub=subject, roles=roles, iss=ISSUER, aud=audience, iat=now, exp=now + 120)
    return {"Authorization": "Bearer " + jwt.encode(claims, KEY, algorithm="RS256", headers={"kid": "test"})}


def check_entra_subject(client):
    tenant = str(uuid4())
    issuer = f"https://login.microsoftonline.com/{tenant}/v2.0"
    oid = str(uuid4())

    def token(subject, roles, object_id=oid):
        now = int(time.time())
        claims = dict(sub=subject, roles=roles, iss=issuer, aud="aegisx-test",
                      iat=now, exp=now + 120, tid=tenant, oid=object_id)
        signed = jwt.encode(claims, KEY, algorithm="RS256", headers={"kid": "test"})
        return {"Authorization": f"Bearer {signed}"}

    with patch.dict(os.environ, {"AEGISX_OIDC_ISSUER": issuer}):
        operator = token("first-client-subject", ["AegisX.Operator"])
        workflow = client.post("/v2/workflows", headers=operator, json={
            "objective": "Entra cross-client separation test", "allow_resolution": True,
            "goals": [{"id": "resolve", "instruction": "Resolve", "action": "resolve_incident"}],
        })
        assert workflow.status_code == 201, workflow.text
        path = f"/v2/workflows/{workflow.json()['id']}"
        proposal = command(0, goal_id="resolve", action="resolve_incident")
        assert client.post(path + "/proposals", headers=operator, json=proposal).status_code == 200
        review = command(1, proposal_id=proposal["request_id"], verdict="approve")
        reviewer = token("second-client-subject", ["AegisX.Reviewer"])
        assert client.post(path + "/reviews", headers=reviewer, json=review).status_code == 403
        distinct = token("different-reviewer", ["AegisX.Reviewer"], str(uuid4()))
        result = client.post(path + "/reviews", headers=distinct, json=review)
        assert result.status_code == 200 and result.json()["payload"]["status"] == "completed", result.text


def command(revision, **fields):
    return dict(request_id=str(uuid4()), expected_revision=revision, **fields)


def check(client):
    operator = bearer("alice", ["AegisX.Operator", "AegisX.Reviewer"])
    reviewer = bearer("bob", ["AegisX.Reviewer"])
    root = "/v2/workflows"

    def send(path, payload, auth=operator, code=200):
        response = client.post(path, json=payload, headers=auth)
        assert response.status_code == code, response.text
        return response.json()

    intent = dict(objective="Read current incident", incident_ref="INC001",
                  goals=[dict(id="observe", instruction="Observe", action="read_incident")])
    send(root, intent, bearer("alice", ["AegisX.Operator"], "bad"), 401)
    remote = send(root, intent, code=201)
    path = f"{root}/{remote['id']}"
    event = send(path + "/proposals", command(0, goal_id="observe", action="read_incident"))
    assert event["payload"].get("observations") == dict(
        source="itsm_mcp", incident_ref="INC001", status="resolved"
    ), event
    os.environ["AEGISX_MCP_URL"] = "http://127.0.0.1:1/mcp"
    outage = send(root, intent, code=201)
    path = f"{root}/{outage['id']}"
    event = send(path + "/proposals", command(0, goal_id="observe", action="read_incident"))
    assert event["payload"]["reason"] == "observation_unavailable"
    assert event["payload"]["status"] == "active"
    os.environ["AEGISX_MCP_URL"] = MCP
    assert send(path + "/recover", command(1))["payload"]["status"] == "completed"

    resolve = send(root, dict(objective="Resolve", allow_resolution=True,
                   goals=[dict(id="resolve", instruction="Resolve", action="resolve_incident")]), code=201)
    path = f"{root}/{resolve['id']}"
    proposal = command(0, goal_id="resolve", action="resolve_incident")
    send(path + "/proposals", proposal)
    review = command(1, proposal_id=proposal["request_id"], verdict="approve")
    send(path + "/reviews", review, operator, 403)
    decision = send(path + "/reviews", review, reviewer)
    assert decision["payload"]["actor"].endswith("#bob")
    assert decision["payload"]["status"] == "completed"


if __name__ == "__main__":
    os.environ.update(AEGISX_AUTH_MODE="oidc", AEGISX_OIDC_ISSUER=ISSUER,
                      AEGISX_OIDC_JWKS_URL=ISSUER + "/keys", AEGISX_OIDC_AUDIENCE="aegisx-test",
                      AEGISX_MCP_URL=MCP)
    process = subprocess.Popen([sys.executable, "-c", FIXTURE])
    try:
        for _ in range(40):
            try:
                with socket.create_connection(("127.0.0.1", 8761), timeout=0.2):
                    break
            except OSError:
                time.sleep(0.1)
        else:
            raise RuntimeError("MCP fixture failed to start")
        with patch("app.runtime.jwks_client") as jwks, TestClient(app) as client:
            jwks.return_value.get_signing_key_from_jwt.return_value = SimpleNamespace(key=KEY.public_key())
            check(client)
            check_entra_subject(client)
        print("Signed identity, separation of duties, live MCP and recovery passed")
    finally:
        process.terminate()
        process.wait(timeout=5)
