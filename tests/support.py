"""Shared helpers for host-run integration tests against the local Compose stack."""

import json
import os
import subprocess
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import ProxyHandler, Request, build_opener, urlopen
from uuid import uuid4

ROOT = Path(__file__).resolve().parent.parent
BASE = os.getenv("AEGISX_BASE_URL", "http://127.0.0.1:8000").rstrip("/")
OPERATOR = os.environ.get("AEGISX_API_KEY", "")
REVIEWER = os.environ.get("AEGISX_REVIEWER_KEY", "")
ADMIN = os.environ.get("AEGISX_ADMIN_KEY", "")
DEFAULT_TENANT = "00000000-0000-0000-0000-000000000001"
_open = (
    build_opener(ProxyHandler({})).open
    if urlsplit(BASE).hostname in {"localhost", "127.0.0.1", "::1"} else urlopen
)


def raw(method, path, body=None, *, key=OPERATOR):
    """Return (status, headers, parsed JSON or None)."""
    data = None if body is None else json.dumps(body).encode()
    headers = {"Content-Type": "application/json"}
    if key:
        headers["Authorization"] = f"Bearer {key}"
    request = Request(BASE + path, data, headers, method=method)
    try:
        response = _open(request, timeout=15)
    except HTTPError as error:
        response = error
    with response:
        text = response.read()
        return response.status, response.headers, (json.loads(text) if text else None)


def call(path, body=None, *, expected=200, key=OPERATOR, method=None):
    status, _, payload = raw(method or ("GET" if body is None else "POST"), path, body, key=key)
    assert status == expected, (path, status, expected, payload)
    return payload


def command(revision, **fields):
    return {"request_id": str(uuid4()), "expected_revision": revision, **fields}


def sql(statement, *, database="aegisx", stdin=None):
    """Run SQL as the database owner inside the Compose db container (fault injection only)."""
    args = ["-c", statement] if stdin is None else []
    result = subprocess.run(
        ["docker", "compose", "exec", "-T", "db", "psql", "-v", "ON_ERROR_STOP=1", "-U", "aegisx",
         "-d", database, "-tA", *args],
        cwd=ROOT, capture_output=True, text=True, check=False, input=stdin,
    )
    if result.returncode != 0:
        raise RuntimeError(f"psql failed: {result.stderr}")
    return result.stdout.strip()


def api_exec(*args, env=None):
    """Run a command inside the api container; returns CompletedProcess (not checked)."""
    extra = [item for key, value in (env or {}).items() for item in ("-e", f"{key}={value}")]
    return subprocess.run(["docker", "compose", "exec", "-T", *extra, "api", *args],
                          cwd=ROOT, capture_output=True, text=True, check=False)


def new_tenant(name, **fields):
    tenant = call("/admin/tenants", {"name": name, **fields}, expected=201, key=ADMIN)
    keys = {}
    for role in ("operator", "reviewer"):
        keys[role] = call(f"/admin/tenants/{tenant['id']}/keys", {"role": role}, expected=201, key=ADMIN)
    return tenant, keys


SIMPLE_INTENT = {
    "objective": "Resolve the incident", "allow_resolution": True,
    "goals": [{"id": "resolve", "instruction": "Resolve", "action": "resolve_incident"}],
}


def verify_chain(workflow, events):
    """Recompute every event hash from the contract hash; return the final head hash."""
    import hashlib

    previous = workflow["intent_hash"]
    for event in events:
        assert event["previous_hash"] == previous, event
        signed = {field: event[field] for field in ("revision", "previous_hash", "payload")}
        previous = hashlib.sha256(json.dumps(signed, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        assert event["event_hash"] == previous, event
    return previous
