BEGIN;

CREATE TABLE aegisx.anchors (
    id uuid PRIMARY KEY,
    sequence bigint NOT NULL UNIQUE CHECK (sequence > 0),
    previous_anchor_hash text NOT NULL CHECK (length(previous_anchor_hash) = 64),
    merkle_root text NOT NULL CHECK (length(merkle_root) = 64),
    leaf_count integer NOT NULL CHECK (leaf_count > 0),
    anchor_hash text NOT NULL UNIQUE CHECK (length(anchor_hash) = 64),
    sink text NOT NULL,
    location text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE aegisx.anchor_entries (
    anchor_id uuid NOT NULL REFERENCES aegisx.anchors(id),
    leaf_index integer NOT NULL CHECK (leaf_index >= 0),
    workflow_id uuid NOT NULL REFERENCES aegisx.workflows(id),
    tenant_id uuid NOT NULL REFERENCES aegisx.tenants(id),
    revision integer NOT NULL CHECK (revision > 0),
    event_hash text NOT NULL CHECK (length(event_hash) = 64),
    leaf_hash text NOT NULL CHECK (length(leaf_hash) = 64),
    PRIMARY KEY (anchor_id, leaf_index),
    UNIQUE (anchor_id, workflow_id)
);
CREATE INDEX anchor_entries_workflow_idx ON aegisx.anchor_entries (workflow_id, revision DESC);

COMMIT;
