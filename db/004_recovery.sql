BEGIN;

ALTER TABLE aegisx.workflows ADD COLUMN pending_expires_at timestamptz;

-- Proposals already awaiting review when this migration runs get the default 24 h window.
UPDATE aegisx.workflows
SET pending_expires_at = clock_timestamp() + interval '24 hours'
WHERE pending IS NOT NULL;

COMMIT;
