-- OpenPatch remote agent deployment ledger.
--
-- A deployment job records the operator's selected AD computers, the chosen
-- ring and the generated artifact name. It deliberately does not store the
-- plaintext enrollment token: that token is embedded once in the downloadable
-- artifact and its hash lives in enrollment_tokens.

CREATE TABLE IF NOT EXISTS deployment_jobs (
    id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    method         TEXT NOT NULL CHECK (method IN ('gpo', 'winrm', 'ssh', 'ansible')),
    ring_id        TEXT NOT NULL DEFAULT '',
    status         TEXT NOT NULL DEFAULT 'ready'
                   CHECK (status IN ('ready', 'dispatched', 'complete', 'cancelled', 'failed')),
    token_id       UUID REFERENCES enrollment_tokens (id) ON DELETE SET NULL,
    token_prefix   TEXT NOT NULL DEFAULT '',
    target_count   INT NOT NULL DEFAULT 0 CHECK (target_count >= 0),
    targets        JSONB NOT NULL DEFAULT '[]'::jsonb,
    artifact_name  TEXT NOT NULL DEFAULT '',
    created_by     TEXT NOT NULL DEFAULT 'system',
    dispatched_at  TIMESTAMPTZ,
    last_error     TEXT NOT NULL DEFAULT '',
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS deployment_jobs_created_idx
    ON deployment_jobs (created_at DESC);

CREATE INDEX IF NOT EXISTS deployment_jobs_status_idx
    ON deployment_jobs (status, created_at DESC);

-- Grant the new deployment permissions without changing any existing grants.
-- super_admin already holds the '*' wildcard.
UPDATE roles
SET permissions = permissions || '["deployment:read"]'::jsonb
WHERE NOT permissions ? 'deployment:read';

UPDATE roles
SET permissions = permissions || '["deployment:write"]'::jsonb
WHERE name IN ('super_admin', 'patch_operator')
  AND NOT permissions ? 'deployment:write';
