"""Evidence anchoring: publish a Merkle root over changed workflow chain heads to a WORM sink.

Run as `python -m app.anchor` (for example from a scheduled Container Apps job). Each run:
verifies the existing anchor chain against the database and the sink, collects every workflow
whose chain head changed since its last anchored revision, builds a Merkle tree over
(workflow_id, revision, event_hash) leaves, writes one immutable blob, and records the anchor.
"""

import hashlib
import json
import os
import sys
from pathlib import Path
from urllib.parse import urlsplit
from uuid import uuid4

from app.integrity import digest

LEAF_PREFIX, NODE_PREFIX = b"\x00", b"\x01"
ADVISORY_LOCK = 811231988
GENESIS = "0" * 64


class AnchorError(Exception):
    pass


class AnchorExists(AnchorError):
    pass


class AnchorConfigError(AnchorError):
    pass


class AnchorMismatch(AnchorError):
    pass


# --- Merkle tree (domain-separated; an odd node is promoted unchanged) ---------------------------


def leaf_hash(workflow_id: str, revision: int, event_hash: str) -> str:
    encoded = json.dumps({"workflow_id": str(workflow_id), "revision": revision, "event_hash": event_hash},
                         sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(LEAF_PREFIX + encoded).hexdigest()


def node_hash(left: str, right: str) -> str:
    return hashlib.sha256(NODE_PREFIX + bytes.fromhex(left) + bytes.fromhex(right)).hexdigest()


def merkle_root(leaves: list[str]) -> str | None:
    if not leaves:
        return None
    level = list(leaves)
    while len(level) > 1:
        level = [node_hash(level[i], level[i + 1]) if i + 1 < len(level) else level[i]
                 for i in range(0, len(level), 2)]
    return level[0]


def merkle_path(leaves: list[str], index: int) -> list[dict]:
    """Sibling hashes from leaf to root. `position` is the sibling's side."""
    path, level = [], list(leaves)
    while len(level) > 1:
        sibling = index ^ 1
        if sibling < len(level):
            path.append({"position": "right" if sibling > index else "left", "hash": level[sibling]})
        level = [node_hash(level[i], level[i + 1]) if i + 1 < len(level) else level[i]
                 for i in range(0, len(level), 2)]
        index //= 2
    return path


def verify_path(leaf: str, path: list[dict], root: str) -> bool:
    current = leaf
    for step in path:
        current = node_hash(step["hash"], current) if step["position"] == "left" else node_hash(current, step["hash"])
    return current == root


# --- sinks ---------------------------------------------------------------------------------------------


class LocalDirSink:
    """Exclusive-create files in a directory. For tests and single-host evaluation only."""

    name = "local"

    def __init__(self, root: Path):
        self.root = Path(root).resolve()

    def _path(self, name: str) -> Path:
        path = (self.root / name).resolve()
        if not path.is_relative_to(self.root) or Path(name).is_absolute():
            raise ValueError("Blob name escapes the anchor directory")
        return path

    def put(self, name: str, data: bytes) -> str:
        path = self._path(name)
        path.parent.mkdir(parents=True, exist_ok=True)
        try:
            with open(path, "xb") as handle:
                handle.write(data)
        except FileExistsError:
            raise AnchorExists(name) from None
        return str(path)

    def get(self, name: str) -> bytes:
        return self._path(name).read_bytes()


class AzureBlobSink:
    """Azure Blob container, expected to carry a time-based immutability policy."""

    name = "azure_blob"

    def __init__(self, container_client):
        self.container = container_client

    def put(self, name: str, data: bytes) -> str:
        from azure.core.exceptions import ResourceExistsError

        try:
            self.container.upload_blob(name, data, overwrite=False)
        except ResourceExistsError:
            raise AnchorExists(name) from None
        return f"{self.container.url}/{name}"

    def get(self, name: str) -> bytes:
        return self.container.download_blob(name).readall()


def sink_from_env():
    directory = os.environ.get("AEGISX_ANCHOR_DIR", "")
    account = os.environ.get("AEGISX_ANCHOR_ACCOUNT_URL", "")
    if bool(directory) == bool(account):
        if directory:
            raise AnchorConfigError("Set exactly one of AEGISX_ANCHOR_DIR or AEGISX_ANCHOR_ACCOUNT_URL")
        raise AnchorConfigError(
            "Anchor sink not configured: set AEGISX_ANCHOR_DIR or AEGISX_ANCHOR_ACCOUNT_URL "
            "(exactly one of the two is required)"
        )
    if directory:
        return LocalDirSink(Path(directory))
    parsed = urlsplit(account)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
        raise AnchorConfigError("AEGISX_ANCHOR_ACCOUNT_URL must be an https URL")
    from azure.identity import DefaultAzureCredential
    from azure.storage.blob import BlobServiceClient

    service = BlobServiceClient(account, credential=DefaultAzureCredential())
    return AzureBlobSink(service.get_container_client(os.environ.get("AEGISX_ANCHOR_CONTAINER", "anchors")))


# --- anchoring --------------------------------------------------------------------------------------------


def blob_name(sequence: int) -> str:
    return f"anchors/{sequence:012d}.json"


def anchor_body(sequence, previous, root, count) -> dict:
    return {"version": 1, "sequence": sequence, "previous_anchor_hash": previous,
            "merkle_root": root, "leaf_count": count}


def serialize(body: dict) -> bytes:
    return json.dumps({**body, "anchor_hash": digest(body)}, sort_keys=True, separators=(",", ":")).encode()


def verify_chain(conn, sink) -> dict | None:
    """Check DB anchor linkage and hashes, and the newest blob in the sink. Returns the last row."""
    rows = conn.execute(
        """SELECT sequence, previous_anchor_hash, merkle_root, leaf_count, anchor_hash
           FROM aegisx.anchors ORDER BY sequence"""
    ).fetchall()
    previous, expected = GENESIS, 1
    for row in rows:
        body = anchor_body(row["sequence"], row["previous_anchor_hash"], row["merkle_root"], row["leaf_count"])
        if row["sequence"] != expected or row["previous_anchor_hash"] != previous \
                or digest(body) != row["anchor_hash"]:
            raise AnchorMismatch(f"Anchor chain mismatch at sequence {row['sequence']}")
        previous, expected = row["anchor_hash"], expected + 1
    if not rows:
        return None
    last = rows[-1]
    try:
        published = sink.get(blob_name(last["sequence"]))
    except (OSError, KeyError) as error:
        raise AnchorMismatch(f"Published anchor {last['sequence']} is unavailable: {error}") from error
    if published != serialize(anchor_body(last["sequence"], last["previous_anchor_hash"],
                                          last["merkle_root"], last["leaf_count"])):
        raise AnchorMismatch(f"Published anchor {last['sequence']} does not match the database")
    return last


def run_once(sink) -> dict:
    from app.runtime import connect

    with connect() as conn:
        conn.execute("SET LOCAL statement_timeout = '120s'")
        if not conn.execute("SELECT pg_try_advisory_xact_lock(%s) AS ok", (ADVISORY_LOCK,)).fetchone()["ok"]:
            return {"status": "busy"}
        last = verify_chain(conn, sink)
        changed = conn.execute(
            """SELECT w.id, w.tenant_id, w.revision, e.event_hash
               FROM aegisx.workflows w
               JOIN aegisx.workflow_events e ON e.workflow_id = w.id AND e.revision = w.revision
               WHERE w.revision > coalesce(
                 (SELECT max(a.revision) FROM aegisx.anchor_entries a WHERE a.workflow_id = w.id), 0)
               ORDER BY w.id"""
        ).fetchall()
        if not changed:
            return {"status": "unchanged"}
        leaves = [leaf_hash(row["id"], row["revision"], row["event_hash"]) for row in changed]
        sequence = (last["sequence"] if last else 0) + 1
        previous = last["anchor_hash"] if last else GENESIS
        body = anchor_body(sequence, previous, merkle_root(leaves), len(leaves))
        data = serialize(body)
        name = blob_name(sequence)
        try:
            location = sink.put(name, data)
        except AnchorExists:
            if sink.get(name) != data:
                raise AnchorMismatch(
                    f"An unrelated blob already exists at sequence {sequence}; reconcile it manually"
                ) from None
            location = f"{name} (adopted existing identical blob)"
        anchor_id = uuid4()
        conn.execute(
            """INSERT INTO aegisx.anchors (id, sequence, previous_anchor_hash, merkle_root, leaf_count,
                                           anchor_hash, sink, location)
               VALUES (%s, %s, %s, %s, %s, %s, %s, %s)""",
            (anchor_id, sequence, previous, body["merkle_root"], len(leaves), digest(body), sink.name, location),
        )
        with conn.cursor() as cursor:
            cursor.executemany(
                """INSERT INTO aegisx.anchor_entries (anchor_id, leaf_index, workflow_id, tenant_id, revision,
                                                      event_hash, leaf_hash) VALUES (%s, %s, %s, %s, %s, %s, %s)""",
                [(anchor_id, index, row["id"], row["tenant_id"], row["revision"], row["event_hash"], leaves[index])
                 for index, row in enumerate(changed)],
            )
    return {"status": "anchored", "sequence": sequence, "leaf_count": len(leaves),
            "merkle_root": body["merkle_root"], "location": location}


def main() -> int:
    try:
        result = run_once(sink_from_env())
    except AnchorError as error:
        print(f"anchor failed: {error}", file=sys.stderr)
        return 1
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
