BEGIN;
CREATE SCHEMA aegisx;

CREATE TABLE aegisx.contracts (
    id uuid PRIMARY KEY,
    goal text NOT NULL CHECK (length(goal) BETWEEN 1 AND 500),
    allow_resolution boolean NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE aegisx.incidents (
    contract_id uuid REFERENCES aegisx.contracts(id),
    status text NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'resolved')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (contract_id)
);

CREATE TABLE aegisx.decisions (
    contract_id uuid NOT NULL REFERENCES aegisx.contracts(id),
    operation_id uuid NOT NULL,
    action text NOT NULL,
    decision text NOT NULL CHECK (decision IN ('allow', 'deny')),
    reason text NOT NULL,
    observed_status text NOT NULL CHECK (observed_status IN ('open', 'resolved')),
    completion_verified boolean NOT NULL CHECK (completion_verified = (observed_status = 'resolved')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (contract_id, operation_id)
);

CREATE INDEX decisions_history_idx ON aegisx.decisions (contract_id, created_at, operation_id);
COMMIT;
