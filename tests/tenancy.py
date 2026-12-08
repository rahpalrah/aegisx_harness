"""Phase 1: tenants, API keys, isolation, rate limits, usage. Needs the Compose stack."""

import hashlib
import re
from concurrent.futures import ThreadPoolExecutor
from uuid import uuid4

from support import ADMIN, ROOT, DEFAULT_TENANT, OPERATOR, REVIEWER, SIMPLE_INTENT, call, command, raw, sql

assert ADMIN and len(ADMIN) >= 32, "Set AEGISX_ADMIN_KEY (>=32 chars) for the stack and the test"

# --- migration backfills legacy rows into the default tenant ---------------------------------------
sql("DROP DATABASE IF EXISTS legacy_check")
sql("CREATE DATABASE legacy_check")
for name in ("001_initial.sql", "002_workflows.sql"):
    sql("", database="legacy_check", stdin=(ROOT / "db" / name).read_text())
sql("""INSERT INTO aegisx.contracts (id, goal) VALUES ('11111111-1111-1111-1111-111111111111', 'legacy');
       INSERT INTO aegisx.incidents (contract_id) VALUES ('11111111-1111-1111-1111-111111111111');
       INSERT INTO aegisx.decisions (contract_id, operation_id, action, decision, reason, observed_status,
         completion_verified) VALUES ('11111111-1111-1111-1111-111111111111', gen_random_uuid(),
         'read_incident', 'allow', 'read_permitted', 'open', false);
       INSERT INTO aegisx.workflows (id, intent, intent_hash) VALUES
         ('22222222-2222-2222-2222-222222222222', '{}', repeat('a', 64));
       INSERT INTO aegisx.workflow_events (workflow_id, revision, request_id, previous_hash, event_hash, payload)
         VALUES ('22222222-2222-2222-2222-222222222222', 1, gen_random_uuid(), repeat('a', 64), repeat('b', 64), '{}');""",
    database="legacy_check")
sql("", database="legacy_check", stdin=(ROOT / "db" / "003_tenancy.sql").read_text())
for table in ("contracts", "decisions", "workflows", "workflow_events"):
    assert sql(f"SELECT count(*) FROM aegisx.{table} WHERE tenant_id = '{DEFAULT_TENANT}'",
               database="legacy_check") == "1", table
sql("DROP DATABASE legacy_check")

# --- admin gating -------------------------------------------------------------------------
call("/admin/tenants", expected=403, key=OPERATOR)
call("/admin/tenants", expected=401, key="")  # no credential at all
call("/admin/tenants", {"name": "x"}, expected=403, key=OPERATOR)
spec = call("/openapi.json")
assert spec["paths"]["/admin/tenants"]["post"]["tags"] == ["Admin"], "admin routes must be tagged"

# --- tenant and key lifecycle ---------------------------------------------------------------
alpha = call("/admin/tenants", {"name": "alpha-" + uuid4().hex[:6]}, expected=201, key=ADMIN)
assert alpha["rate_limit_per_minute"] == 120 and alpha["status"] == "active"
beta = call("/admin/tenants", {"name": "beta-" + uuid4().hex[:6], "rate_limit_per_minute": 400},
            expected=201, key=ADMIN)
assert beta["rate_limit_per_minute"] == 400
call("/admin/tenants", {"name": "bad", "rate_limit_per_minute": 0}, expected=422, key=ADMIN)

created = {}
for tenant, label in ((alpha, "alpha"), (beta, "beta")):
    for role in ("operator", "reviewer"):
        created[label, role] = call(f"/admin/tenants/{tenant['id']}/keys", {"role": role},
                                    expected=201, key=ADMIN)
call(f"/admin/tenants/{alpha['id']}/keys", {"role": "admin"}, expected=422, key=ADMIN)
call(f"/admin/tenants/{uuid4()}/keys", {"role": "operator"}, expected=404, key=ADMIN)

op_a, rev_a = created["alpha", "operator"], created["alpha", "reviewer"]
assert re.fullmatch(r"agx_[a-z0-9]{8}_[A-Za-z0-9_-]{32,}", op_a["key"]), op_a["key"]
assert op_a["key"].split("_")[1] == op_a["prefix"] and op_a["role"] == "operator"
listing = call(f"/admin/tenants/{alpha['id']}/keys", key=ADMIN)
assert all("key" not in item and "key_hash" not in item for item in listing), listing
# Only the sha256 of the full key is stored; the secret itself is never persisted.
stored = sql(f"SELECT key_hash FROM aegisx.api_keys WHERE prefix = '{op_a['prefix']}'")
assert stored == hashlib.sha256(op_a["key"].encode()).hexdigest()
assert sql(f"SELECT count(*) FROM aegisx.api_keys WHERE key_hash LIKE '%{op_a['key'][-12:]}%'") == "0"

# --- key authentication ----------------------------------------------------------------------
KA, RA = op_a["key"], rev_a["key"]
wf_a = call("/v2/workflows", SIMPLE_INTENT, expected=201, key=KA)
tampered = KA[:-1] + ("A" if KA[-1] != "A" else "B")
call(f"/v2/workflows/{wf_a['id']}", expected=401, key=tampered)
call(f"/v2/workflows/{wf_a['id']}", expected=401, key="agx_zzzzzzzz_" + "x" * 43)
call(f"/v2/workflows/{wf_a['id']}", expected=401, key="agx_malformed")
call("/v2/workflows", SIMPLE_INTENT, expected=403, key=RA)  # reviewer key cannot operate
call(f"/v2/workflows/{wf_a['id']}/review-context", expected=403, key=KA)  # operator cannot review
assert call(f"/v2/workflows/{wf_a['id']}/review-context", key=RA)["id"] == wf_a["id"]
used = call(f"/admin/tenants/{alpha['id']}/keys", key=ADMIN)
assert next(item for item in used if item["prefix"] == op_a["prefix"])["last_used_at"] is not None
assert next(item for item in used if item["prefix"] == rev_a["prefix"])["last_used_at"] is not None

# v1 works with tenant keys too
contract_a = call("/v1/contracts", {"goal": "alpha contract", "allow_resolution": True},
                  expected=201, key=KA)

# --- cross-tenant denial for every endpoint family --------------------------------------------
KB, RB = created["beta", "operator"]["key"], created["beta", "reviewer"]["key"]
wf = f"/v2/workflows/{wf_a['id']}"
call(wf, expected=404, key=KB)
call(wf + "/review-context", expected=404, key=RB)
call(wf + "/context/resolve", expected=404, key=KB)
call(wf + "/events", expected=404, key=KB)
call(wf + "/semantic-check", {"action_description": "x"}, expected=404, key=KB)
call(wf + "/shadow-proposals", command(0, goal_id="resolve", action="resolve_incident"),
     expected=404, key=KB)
call(wf + "/proposals", command(0, goal_id="resolve", action="resolve_incident"),
     expected=404, key=KB)
call(wf + "/recover", command(0), expected=404, key=KB)
call(wf + "/terminate", command(0), expected=404, key=KB)
call(wf + "/reviews", command(0, proposal_id=str(uuid4()), verdict="approve"), expected=404, key=RB)
call(wf + "/compensate", command(0), expected=404, key=KB)
call(wf + "/anchor", expected=404, key=KB)
v1 = f"/v1/contracts/{contract_a['id']}"
call(v1, expected=404, key=KB)
call(v1 + "/evidence", expected=404, key=KB)
call(v1 + "/actions", {"operation_id": str(uuid4()), "action": "read_incident"}, expected=404, key=KB)
assert call(wf, key=KA)["revision"] == 0 and call(wf + "/events", key=KA) == []
assert call(v1 + "/evidence", key=KA) == []
# The shared (default-tenant) key cannot see tenant data either.
call(wf, expected=404, key=OPERATOR)
call(v1, expected=404, key=OPERATOR)
# ...and tenant keys cannot see legacy default-tenant data.
legacy = call("/v2/workflows", SIMPLE_INTENT, expected=201, key=OPERATOR)
call(f"/v2/workflows/{legacy['id']}", expected=404, key=KA)
assert sql(f"SELECT tenant_id FROM aegisx.workflows WHERE id = '{legacy['id']}'") == DEFAULT_TENANT

# Same request_id in two tenants does not collide or leak.
shared_request = str(uuid4())
wf_b = call("/v2/workflows", SIMPLE_INTENT, expected=201, key=KB)
body = {"request_id": shared_request, "expected_revision": 0, "goal_id": "resolve",
        "action": "resolve_incident"}
call(wf + "/proposals", body, key=KA)
call(f"/v2/workflows/{wf_b['id']}/proposals", body, key=KB)
assert wf_b["id"] != wf_a["id"]

# Separation of duties still holds with tenant keys; reviewer in the same tenant can approve.
approval = command(1, proposal_id=shared_request, verdict="approve")
call(wf + "/reviews", approval, expected=404, key=RB)
done = call(wf + "/reviews", approval, key=RA)
assert done["payload"]["status"] == "completed" and done["payload"]["actor"].startswith("key:")

# --- revocation --------------------------------------------------------------------------------
fresh = call(f"/admin/tenants/{alpha['id']}/keys", {"role": "operator"}, expected=201, key=ADMIN)
call("/v2/workflows/" + wf_a["id"], key=fresh["key"])
call(f"/admin/tenants/{alpha['id']}/keys/{fresh['id']}", expected=204, key=ADMIN, method="DELETE")
call("/v2/workflows/" + wf_a["id"], expected=401, key=fresh["key"])
call(f"/admin/tenants/{alpha['id']}/keys/{uuid4()}", expected=404, key=ADMIN, method="DELETE")
call(f"/admin/tenants/{beta['id']}/keys/{fresh['id']}", expected=404, key=ADMIN, method="DELETE")

# --- rate limiting (beta: 5/min) -----------------------------------------------------------------
# Align to the start of a minute window so the burst is not split across two windows.
while int(float(sql("SELECT extract(second FROM clock_timestamp())"))) > 45:
    pass
call(f"/admin/tenants/{beta['id']}", {"rate_limit_per_minute": 5}, key=ADMIN, method="PATCH")
sql(f"DELETE FROM aegisx.rate_limit_windows WHERE tenant_id = '{beta['id']}'")
statuses = []
for _ in range(7):
    status, headers, _ = raw("GET", f"/v2/workflows/{wf_b['id']}", key=KB)
    statuses.append((status, headers.get("Retry-After")))
assert [code for code, _ in statuses] == [200] * 5 + [429] * 2, statuses
assert all(1 <= int(after) <= 60 for code, after in statuses if code == 429), statuses
# Other tenants are unaffected by beta's exhaustion.
call(wf, key=KA)
# Unauthenticated/invalid requests do not consume a tenant's budget.
before = sql(f"SELECT coalesce(sum(requests),0) FROM aegisx.rate_limit_windows WHERE tenant_id = '{beta['id']}'")
call(f"/v2/workflows/{wf_b['id']}", expected=401, key=KB[:-1] + "!")
assert sql(f"SELECT coalesce(sum(requests),0) FROM aegisx.rate_limit_windows WHERE tenant_id = '{beta['id']}'") == before
# Raising the limit takes effect.
call(f"/admin/tenants/{beta['id']}", {"rate_limit_per_minute": 500}, key=ADMIN, method="PATCH")
call(f"/v2/workflows/{wf_b['id']}", key=KB)

# --- concurrency: counter is exact under parallel load ---------------------------------------------
gamma = call("/admin/tenants", {"name": "gamma-" + uuid4().hex[:6], "rate_limit_per_minute": 20},
             expected=201, key=ADMIN)
KG = call(f"/admin/tenants/{gamma['id']}/keys", {"role": "operator"}, expected=201, key=ADMIN)["key"]
while int(float(sql("SELECT extract(second FROM clock_timestamp())"))) > 40:
    pass
with ThreadPoolExecutor(max_workers=8) as pool:
    codes = list(pool.map(lambda _: raw("GET", "/v2/usage", key=KG)[0], range(30)))
assert codes.count(200) == 20 and codes.count(429) == 10, codes

# --- usage ---------------------------------------------------------------------------------------------
usage = call("/v2/usage", key=KA)
assert usage["tenant_id"] == alpha["id"] and usage["requests"] >= 10
assert usage["workflows_created"] == 1 and usage["events_recorded"] == 2
assert usage["rate_limit_per_minute"] == 120 and re.fullmatch(r"\d{4}-\d{2}", usage["month"])
assert call(f"/v2/usage?month={usage['month']}", key=KA)["workflows_created"] == 1
assert call("/v2/usage?month=2001-01", key=KA)["requests"] == 0
call("/v2/usage?month=bad", expected=422, key=KA)
assert call("/v2/usage", key=KB)["workflows_created"] == 1  # isolated from alpha

# --- suspension -------------------------------------------------------------------------------------------
call(f"/admin/tenants/{alpha['id']}", {"status": "suspended"}, key=ADMIN, method="PATCH")
call(wf, expected=403, key=KA)
call(f"/admin/tenants/{alpha['id']}", {"status": "active"}, key=ADMIN, method="PATCH")
call(wf, key=KA)

# --- legacy default tenant retains shared-key behavior ----------------------------------------------------------
assert call("/v2/usage")["tenant_id"] == DEFAULT_TENANT
assert call(f"/v2/workflows/{legacy['id']}/review-context", key=REVIEWER)["id"] == legacy["id"]
print("AegisX tenancy, keys, isolation, rate limit and usage tests passed")
