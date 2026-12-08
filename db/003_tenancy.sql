BEGIN;

CREATE TABLE aegisx.tenants (
    id uuid PRIMARY KEY,
    name text NOT NULL UNIQUE CHECK (length(name) BETWEEN 1 AND 100),
    status text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended')),
    rate_limit_per_minute integer NOT NULL DEFAULT 120 CHECK (rate_limit_per_minute > 0),
    oidc_tenant_id text UNIQUE,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

-- Legacy rows and shared-key / OIDC callers without a tenant mapping belong to this tenant.
-- Its limit is high because it carries all pre-tenancy traffic.
INSERT INTO aegisx.tenants (id, name, rate_limit_per_minute)
VALUES ('00000000-0000-0000-0000-000000000001', 'default', 6000);

CREATE TABLE aegisx.api_keys (
    id uuid PRIMARY KEY,
    tenant_id uuid NOT NULL REFERENCES aegisx.tenants(id),
    prefix text NOT NULL UNIQUE CHECK (prefix ~ '^[a-z0-9]{8}$'),
    key_hash text NOT NULL CHECK (length(key_hash) = 64),
    role text NOT NULL CHECK (role IN ('operator', 'reviewer')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    last_used_at timestamptz,
    revoked_at timestamptz
);
CREATE INDEX api_keys_tenant_idx ON aegisx.api_keys (tenant_id);

CREATE TABLE aegisx.rate_limit_windows (
    tenant_id uuid NOT NULL REFERENCES aegisx.tenants(id),
    window_start timestamptz NOT NULL,
    requests integer NOT NULL CHECK (requests > 0),
    PRIMARY KEY (tenant_id, window_start)
);

ALTER TABLE aegisx.contracts ADD COLUMN tenant_id uuid REFERENCES aegisx.tenants(id);
ALTER TABLE aegisx.workflows ADD COLUMN tenant_id uuid REFERENCES aegisx.tenants(id);
ALTER TABLE aegisx.decisions ADD COLUMN tenant_id uuid REFERENCES aegisx.tenants(id);
ALTER TABLE aegisx.workflow_events ADD COLUMN tenant_id uuid REFERENCES aegisx.tenants(id);

UPDATE aegisx.contracts SET tenant_id = '00000000-0000-0000-0000-000000000001';
UPDATE aegisx.workflows SET tenant_id = '00000000-0000-0000-0000-000000000001';
UPDATE aegisx.decisions SET tenant_id = '00000000-0000-0000-0000-000000000001';
UPDATE aegisx.workflow_events SET tenant_id = '00000000-0000-0000-0000-000000000001';

ALTER TABLE aegisx.contracts ALTER COLUMN tenant_id SET NOT NULL;
ALTER TABLE aegisx.workflows ALTER COLUMN tenant_id SET NOT NULL;
ALTER TABLE aegisx.decisions ALTER COLUMN tenant_id SET NOT NULL;
ALTER TABLE aegisx.workflow_events ALTER COLUMN tenant_id SET NOT NULL;

CREATE INDEX contracts_tenant_idx ON aegisx.contracts (tenant_id);
CREATE INDEX workflows_tenant_idx ON aegisx.workflows (tenant_id, created_at);
CREATE INDEX workflow_events_tenant_idx ON aegisx.workflow_events (tenant_id, created_at);

COMMIT;
