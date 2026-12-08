BEGIN;

CREATE TABLE aegisx.workflows (
    id uuid PRIMARY KEY,
    intent jsonb NOT NULL,
    intent_hash text NOT NULL CHECK (length(intent_hash) = 64),
    revision integer NOT NULL DEFAULT 0 CHECK (revision >= 0),
    status text NOT NULL DEFAULT 'active'
        CHECK (status IN ('active', 'awaiting_approval', 'completed', 'terminated')),
    incident_status text NOT NULL DEFAULT 'open' CHECK (incident_status IN ('open', 'resolved')),
    completed_goals text[] NOT NULL DEFAULT '{}',
    pending jsonb,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CHECK ((status = 'awaiting_approval') = (pending IS NOT NULL))
);

CREATE TABLE aegisx.workflow_events (
    workflow_id uuid NOT NULL REFERENCES aegisx.workflows(id),
    revision integer NOT NULL CHECK (revision > 0),
    request_id uuid NOT NULL,
    previous_hash text NOT NULL CHECK (length(previous_hash) = 64),
    event_hash text NOT NULL CHECK (length(event_hash) = 64),
    payload jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (workflow_id, revision),
    UNIQUE (workflow_id, request_id)
);

COMMIT;
