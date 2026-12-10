-- OpenPatch security hardening slice.
--
-- Adds operator sessions, directory group mappings and certificate revocation
-- reasons. Existing installations upgrade in place; nothing is rewritten.
--
-- Secrets (AD bind passwords) stay encrypted with AES-256-GCM under
-- OPENPATCH_MASTER_KEY. Session tokens are stored as SHA-256 hashes only.

ALTER TABLE users ADD COLUMN IF NOT EXISTS source TEXT NOT NULL DEFAULT 'local'
    CHECK (source IN ('local', 'ldap'));
ALTER TABLE users ADD COLUMN IF NOT EXISTS ldap_groups JSONB NOT NULL DEFAULT '[]'::jsonb;
ALTER TABLE users ADD COLUMN IF NOT EXISTS external_id TEXT;
CREATE UNIQUE INDEX IF NOT EXISTS users_external_id_uidx
    ON users (source, external_id) WHERE external_id IS NOT NULL;

-- Password hashes are bcrypt strings; LDAP-only accounts keep the column NULL
-- and can never sign in with a local password.
ALTER TABLE users ALTER COLUMN password_hash DROP NOT NULL;

CREATE TABLE IF NOT EXISTS user_sessions (
    id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id      UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    token_hash   TEXT NOT NULL UNIQUE,
    ip_address   TEXT,
    user_agent   TEXT,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at   TIMESTAMPTZ NOT NULL,
    revoked_at   TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS user_sessions_user_idx ON user_sessions (user_id, expires_at DESC);
CREATE INDEX IF NOT EXISTS user_sessions_expiry_idx ON user_sessions (expires_at);

-- Optional directory settings beyond the first integration slice.
ALTER TABLE directory_integrations
    ADD COLUMN IF NOT EXISTS group_role_mappings JSONB NOT NULL DEFAULT '[]'::jsonb;
ALTER TABLE directory_integrations
    ADD COLUMN IF NOT EXISTS user_filter TEXT NOT NULL DEFAULT '(sAMAccountName=*)';
ALTER TABLE directory_integrations
    ADD COLUMN IF NOT EXISTS computer_filter TEXT NOT NULL DEFAULT '(objectClass=computer)';
ALTER TABLE directory_integrations
    ADD COLUMN IF NOT EXISTS username_attribute TEXT NOT NULL DEFAULT 'sAMAccountName';
ALTER TABLE directory_integrations
    ADD COLUMN IF NOT EXISTS tls_ca_pem TEXT NOT NULL DEFAULT '';

ALTER TABLE agent_certificates
    ADD COLUMN IF NOT EXISTS revoked_reason TEXT NOT NULL DEFAULT '';
ALTER TABLE agent_certificates
    ADD COLUMN IF NOT EXISTS issued_ip TEXT;
CREATE INDEX IF NOT EXISTS agent_certificates_active_idx
    ON agent_certificates (node_id, expires_at DESC) WHERE revoked_at IS NULL;

-- Permission sets used by the HTTP authorizer. super_admin keeps the wildcard;
-- operators and auditors get exactly the reads and writes their job needs.
UPDATE roles SET permissions = '["*"]'::jsonb WHERE name = 'super_admin';
UPDATE roles SET permissions =
    '["nodes:read","patches:read","patches:write","cache:read","cache:write","rings:read","rings:write","tokens:read","tokens:write","feeds:read","feeds:write","reports:read","directory:read","certificates:read","certificates:write"]'::jsonb
    WHERE name = 'patch_operator';
UPDATE roles SET permissions =
    '["nodes:read","patches:read","vulnerabilities:read","cache:read","rings:read","reports:read","audit:read","directory:read","certificates:read"]'::jsonb
    WHERE name = 'security_auditor';

-- Revoked serials are looked up by the TLS verifier, so keep them indexed.
CREATE INDEX IF NOT EXISTS agent_certificates_revoked_idx
    ON agent_certificates (serial) WHERE revoked_at IS NOT NULL;

-- Password rotation forces every existing session to be re-issued.
ALTER TABLE users ADD COLUMN IF NOT EXISTS password_changed_at TIMESTAMPTZ;
