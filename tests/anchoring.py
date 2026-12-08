"""Phase 3: evidence anchoring. Unit checks run anywhere; integration needs the Compose stack."""

import hashlib
import json
import sys
from uuid import uuid4

from support import ROOT, SIMPLE_INTENT, api_exec, call, command, new_tenant, sql, verify_chain

sys.path.insert(0, str(ROOT))
from azure.core.exceptions import ResourceExistsError  # noqa: E402

from app import anchor  # noqa: E402

# --- Merkle tree ---------------------------------------------------------------------------------
for count in range(1, 12):
    leaves = [anchor.leaf_hash(str(uuid4()), index + 1, hashlib.sha256(bytes([index])).hexdigest())
              for index in range(count)]
    root = anchor.merkle_root(leaves)
    for index, leaf in enumerate(leaves):
        path = anchor.merkle_path(leaves, index)
        assert anchor.verify_path(leaf, path, root), (count, index)
        assert not anchor.verify_path(leaves[index][:-1] + "0" if leaves[index][-1] != "0" else
                                      leaves[index][:-1] + "1", path, root)
        assert all(set(step) == {"position", "hash"} for step in path)
    if count > 1:
        assert not anchor.verify_path(leaves[0], anchor.merkle_path(leaves, 1), root)
assert anchor.merkle_root([]) is None
# Domain separation: a single leaf's root is not the leaf hash itself being re-hashed as a node.
only = anchor.leaf_hash("w", 1, "e" * 64)
assert anchor.merkle_root([only]) == only


# --- sinks -----------------------------------------------------------------------------------------
import tempfile  # noqa: E402
from pathlib import Path  # noqa: E402

with tempfile.TemporaryDirectory() as directory:
    local = anchor.LocalDirSink(Path(directory))
    location = local.put("anchors/000000000001.json", b"one")
    assert local.get("anchors/000000000001.json") == b"one" and location.endswith("000000000001.json")
    try:
        local.put("anchors/000000000001.json", b"two")
        raise AssertionError("local sink must not overwrite")
    except anchor.AnchorExists:
        pass
    assert local.get("anchors/000000000001.json") == b"one"
    for bad in ("../escape", "/abs", "a/../../b"):
        try:
            local.put(bad, b"x")
            raise AssertionError(bad)
        except ValueError:
            pass


class FakeDownload:
    def __init__(self, data):
        self.data = data

    def readall(self):
        return self.data


class FakeContainer:
    url = "https://account.blob.core.windows.net/anchors"

    def __init__(self):
        self.blobs, self.calls = {}, []

    def upload_blob(self, name, data, overwrite=False, **kwargs):
        self.calls.append((name, overwrite))
        if overwrite:
            raise AssertionError("anchors must never be uploaded with overwrite=True")
        if name in self.blobs:
            raise ResourceExistsError("exists")
        self.blobs[name] = data

    def download_blob(self, name):
        return FakeDownload(self.blobs[name])


fake = FakeContainer()
blob = anchor.AzureBlobSink(fake)
assert blob.put("anchors/000000000001.json", b"x") == fake.url + "/anchors/000000000001.json"
try:
    blob.put("anchors/000000000001.json", b"y")
    raise AssertionError("azure sink must surface an existing blob")
except anchor.AnchorExists:
    pass
assert blob.get("anchors/000000000001.json") == b"x" and fake.calls[-1][1] is False

import os  # noqa: E402

for env, expectation in (
    ({}, "not configured"),
    ({"AEGISX_ANCHOR_DIR": "/x", "AEGISX_ANCHOR_ACCOUNT_URL": "https://a.blob.core.windows.net"}, "exactly one"),
    ({"AEGISX_ANCHOR_ACCOUNT_URL": "http://insecure.example"}, "https"),
):
    saved = {key: os.environ.pop(key, None) for key in
             ("AEGISX_ANCHOR_DIR", "AEGISX_ANCHOR_ACCOUNT_URL", "AEGISX_ANCHOR_CONTAINER")}
    os.environ.update(env)
    try:
        anchor.sink_from_env()
        raise AssertionError(env)
    except anchor.AnchorConfigError as error:
        assert expectation in str(error), (env, error)
    finally:
        for key in env:
            os.environ.pop(key, None)
        os.environ.update({key: value for key, value in saved.items() if value is not None})

# --- integration ------------------------------------------------------------------------------------------
ANCHOR_ENV = {"AEGISX_ANCHOR_DIR": "/tmp/anchors"}


def run_anchor(env=ANCHOR_ENV):
    return api_exec("python", "-m", "app.anchor", env=env)


def make_workflow(key, reviewer_key):
    workflow = call("/v2/workflows", SIMPLE_INTENT, expected=201, key=key)
    path = f"/v2/workflows/{workflow['id']}"
    proposal = command(0, goal_id="resolve", action="resolve_incident")
    call(path + "/proposals", proposal, key=key)
    return workflow, path, proposal


def blob_text(sequence):
    result = api_exec("cat", f"/tmp/anchors/anchors/{sequence:012d}.json")
    assert result.returncode == 0, result.stderr
    return result.stdout


tenant_a, keys_a = new_tenant("anchor-a-" + uuid4().hex[:6])
tenant_b, keys_b = new_tenant("anchor-b-" + uuid4().hex[:6])
KA, RA, KB = keys_a["operator"]["key"], keys_a["reviewer"]["key"], keys_b["operator"]["key"]
wf_a, path_a, proposal_a = make_workflow(KA, RA)
wf_b, path_b, _ = make_workflow(KB, keys_b["reviewer"]["key"])
untouched = call("/v2/workflows", SIMPLE_INTENT, expected=201, key=KA)  # revision 0: never anchored

call(path_a + "/anchor", expected=404, key=KA)  # nothing anchored yet
bad = run_anchor({})
assert bad.returncode != 0 and "not configured" in bad.stderr, bad

first = run_anchor()
assert first.returncode == 0, first.stderr
summary = json.loads(first.stdout.strip().splitlines()[-1])
assert summary["status"] == "anchored" and summary["leaf_count"] >= 2
seq1 = summary["sequence"]


def check_proof(path, key, workflow, expect_current=True):
    proof = call(path + "/anchor", key=key)
    events = call(path + "/events", key=key)
    head = verify_chain(workflow, events)
    entry = proof["entry"]
    assert entry["workflow_id"] == workflow["id"]
    anchored = next(event for event in events if event["revision"] == entry["revision"])
    assert anchored["event_hash"] == entry["event_hash"]
    assert proof["covers_current_revision"] is expect_current
    if expect_current:
        assert entry["event_hash"] == head
    leaf = anchor.leaf_hash(workflow["id"], entry["revision"], entry["event_hash"])
    assert leaf == proof["proof"]["leaf_hash"]
    assert anchor.verify_path(leaf, proof["proof"]["path"], proof["anchor"]["merkle_root"])
    stored = json.loads(blob_text(proof["anchor"]["sequence"]))
    assert stored["merkle_root"] == proof["anchor"]["merkle_root"]
    assert stored["anchor_hash"] == proof["anchor"]["anchor_hash"]
    assert anchor.digest({k: v for k, v in stored.items() if k != "anchor_hash"}) == stored["anchor_hash"]
    assert proof["anchor"]["sink"] == "local"
    return proof


proof_a = check_proof(path_a, KA, wf_a)
proof_b = check_proof(path_b, KB, wf_b)
assert proof_a["anchor"]["sequence"] == seq1 == proof_b["anchor"]["sequence"]
# A proof reveals no other tenant's identifiers or hashes of their content.
text = json.dumps(proof_a)
assert wf_b["id"] not in text and tenant_b["id"] not in text
call(f"/v2/workflows/{untouched['id']}/anchor", expected=404, key=KA)  # revision 0 not anchored
# Cross-tenant denial for the anchor endpoint.
call(path_a + "/anchor", expected=404, key=KB)
call(path_b + "/anchor", expected=404, key=KA)
call(path_a + "/anchor", expected=403, key=RA)  # reviewers have no operator access
call(path_a + "/anchor", expected=401, key="invalid")

# No changes -> no new anchor and no new blob.
count = sql("SELECT count(*) FROM aegisx.anchors")
again = run_anchor()
assert again.returncode == 0 and json.loads(again.stdout.strip().splitlines()[-1])["status"] == "unchanged"
assert sql("SELECT count(*) FROM aegisx.anchors") == count

# A new event makes the earlier proof stale; the next run chains to the previous anchor.
call(path_a + "/reviews", command(1, proposal_id=proposal_a["request_id"], verdict="approve"), key=RA)
stale = call(path_a + "/anchor", key=KA)
assert stale["covers_current_revision"] is False and stale["entry"]["revision"] == 1
second = run_anchor()
assert second.returncode == 0, second.stderr
summary2 = json.loads(second.stdout.strip().splitlines()[-1])
assert summary2["sequence"] == seq1 + 1 and summary2["leaf_count"] == 1
proof_a2 = check_proof(path_a, KA, wf_a)
assert proof_a2["anchor"]["previous_anchor_hash"] == proof_a["anchor"]["anchor_hash"]
assert proof_a2["anchor"]["leaf_count"] == 1 and proof_a2["proof"]["path"] == []
check_proof(path_b, KB, wf_b)  # B's older anchor still verifies

# Re-running the same sequence blob (orphan adoption): remove DB rows, blob stays, same state -> adopt.
sql(f"DELETE FROM aegisx.anchor_entries WHERE anchor_id = (SELECT id FROM aegisx.anchors WHERE sequence = {seq1 + 1});"
    f"DELETE FROM aegisx.anchors WHERE sequence = {seq1 + 1}")
adopted = run_anchor()
assert adopted.returncode == 0, adopted.stderr
check_proof(path_a, KA, wf_a)

# --- tamper detection -------------------------------------------------------------------------------------------
sql(f"UPDATE aegisx.anchors SET merkle_root = repeat('0', 64) WHERE sequence = {seq1}")
call(path_b + "/anchor", expected=503, key=KB)  # stored root no longer matches the recomputed tree
call(path_a + "/events", key=KA)  # unrelated endpoints keep working
call(path_a + "/reviews", command(2, proposal_id=str(uuid4()), verdict="approve"), expected=409, key=RA)
call(path_a + "/terminate", command(2), expected=409, key=KA)
call(path_a + "/compensate", command(2), expected=403, key=KA)
call(path_a + "/anchor", key=KA)  # covered by sequence 2, still fine
call("/v2/workflows", SIMPLE_INTENT, expected=201, key=KA)
failed = run_anchor()
assert failed.returncode != 0 and "mismatch" in failed.stderr.lower(), (failed.stdout, failed.stderr)
sql(f"UPDATE aegisx.anchors SET merkle_root = "
    f"'{proof_b['anchor']['merkle_root']}' WHERE sequence = {seq1}")
recovered = run_anchor()
assert recovered.returncode == 0, recovered.stderr
print("AegisX evidence anchoring tests passed")
