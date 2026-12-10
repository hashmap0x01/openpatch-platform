-- OpenPatch AI copilot settings and permissions.
--
-- The model endpoint is optional. When it is not configured the console still
-- returns a deterministic local analysis, so the copilot view is never a dead
-- button. A saved API key is sealed with AES-256-GCM under
-- OPENPATCH_MASTER_KEY and is never returned by the read API.

CREATE TABLE IF NOT EXISTS ai_settings (
    id                BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (id),
    enabled           BOOLEAN NOT NULL DEFAULT FALSE,
    base_url          TEXT NOT NULL DEFAULT '',
    model             TEXT NOT NULL DEFAULT '',
    api_key_encrypted TEXT NOT NULL DEFAULT '',
    updated_by        TEXT NOT NULL DEFAULT 'system',
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Allow operators to configure the optional model, while auditors may only
-- read the non-secret status. super_admin already holds the wildcard.
UPDATE roles
SET permissions = permissions || '["ai:read"]'::jsonb
WHERE NOT permissions ? 'ai:read';

UPDATE roles
SET permissions = permissions || '["ai:write"]'::jsonb
WHERE name IN ('super_admin', 'patch_operator')
  AND NOT permissions ? 'ai:write';

-- Add the AI actions to the audit vocabulary without constraining older rows.
COMMENT ON TABLE ai_settings IS
    'Singleton OpenAI-compatible endpoint settings; API keys are sealed, never plain text.';
