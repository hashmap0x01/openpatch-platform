-- Scoped API tokens (roadmap T0.4).
--
-- Automation presents op_api_<random> as a bearer token. Only a SHA-256 hash
-- is stored; the plaintext is shown once when the token is created. A token
-- is scoped to read-only or patch-operator permissions, may expire, can be
-- revoked, and records its last use. Every successful use is written to the
-- audit trail.
--
-- A read-only token maps to the security_auditor role permission set, which
-- now also covers Prometheus scraping so the shared admin token is no longer
-- needed for daily monitoring.

CREATE TABLE IF NOT EXISTS api_tokens (
    id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name         TEXT NOT NULL CHECK (char_length(name) BETWEEN 1 AND 120),
    token_prefix TEXT NOT NULL,
    token_hash   TEXT NOT NULL UNIQUE,
    scope        TEXT NOT NULL CHECK (scope IN ('read-only', 'patch-operator')),
    created_by   TEXT NOT NULL DEFAULT '',
    expires_at   TIMESTAMPTZ,
    revoked_at   TIMESTAMPTZ,
    revoked_by   TEXT NOT NULL DEFAULT '',
    last_used_at TIMESTAMPTZ,
    last_used_ip TEXT,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS api_tokens_created_idx ON api_tokens (created_at DESC);

UPDATE roles
   SET permissions = permissions || '["metrics:read"]'::jsonb
 WHERE name = 'security_auditor'
   AND NOT permissions @> '["metrics:read"]'::jsonb;
