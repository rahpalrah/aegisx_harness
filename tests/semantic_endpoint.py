"""Run inside the API container: the semantic-check endpoint with a stubbed judge."""

import os
from unittest.mock import patch

from fastapi.testclient import TestClient

from app.main import app

headers = {"Authorization": f"Bearer {os.environ['AEGISX_API_KEY']}"}
intent = {"objective": "Read the incident", "goals": [{"id": "a", "instruction": "r", "action": "read_incident"}]}
canned = {"source": "llm_judge", "model": "stub", "verdict": "deviates", "deviation_score": 0.95,
          "reason": "stub", "usage": {}}

with TestClient(app) as client:
    workflow = client.post("/v2/workflows", headers=headers, json=intent).json()
    path = f"/v2/workflows/{workflow['id']}/semantic-check"
    body = {"action_description": "resolve the incident"}
    for name in ("AEGISX_AOAI_ENDPOINT", "AEGISX_AOAI_JUDGE_DEPLOYMENT", "AEGISX_SEMANTIC_INFERENCE"):
        os.environ.pop(name, None)
    assert client.post(path, headers=headers, json=body).status_code == 503  # nothing enabled
    os.environ.update(AEGISX_AOAI_ENDPOINT="https://example.openai.azure.com",
                      AEGISX_AOAI_JUDGE_DEPLOYMENT="stub-judge")
    with patch("app.workflows.judge_deviation", return_value=canned) as judge:
        reply = client.post(path, headers=headers, json=body)
        assert reply.status_code == 200, reply.text
        assert reply.json()["llm_judge"] == canned and "nli" not in reply.json()
        judge.assert_called_once_with("Read the incident", "resolve the incident")
    # The judge is advisory: the policy decision for the same action is still a denial.
    shadow = client.post(f"/v2/workflows/{workflow['id']}/shadow-proposals", headers=headers, json={
        "request_id": "00000000-0000-4000-8000-000000000001", "expected_revision": 0,
        "goal_id": "a", "action": "resolve_incident"})
    assert shadow.json()["outcome"] == "blocked", shadow.text
    os.environ["AEGISX_AOAI_ENDPOINT"] = "http://bad.example"
    assert client.post(path, headers=headers, json=body).status_code == 503
print("Semantic-check endpoint judge integration passed")
