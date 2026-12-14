-- Two-step sign-in (TOTP) and signed outbound alert channels.
--
-- MFA secrets are sealed with OPENPATCH_MASTER_KEY (AES-256-GCM) and are never
-- returned by the API after enrollment. Recovery codes are stored as SHA-256
-- hashes and can be used exactly once. Alert channel signing secrets use the
-- same envelope as directory bind passwords.

CREATE TABLE IF NOT EXISTS user_mfa (
    user_id           UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    secret_ciphertext TEXT NOT NULL,
    confirmed_at      TIMESTAMPTZ,
    last_used_at      TIMESTAMPTZ,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS mfa_challenges (
    id          TEXT PRIMARY KEY,
    user_id     UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at  TIMESTAMPTZ NOT NULL,
    attempts    INTEGER NOT NULL DEFAULT 0,
    consumed_at TIMESTAMPTZ,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS mfa_challenges_expiry_idx ON mfa_challenges (expires_at);

CREATE TABLE IF NOT EXISTS mfa_recovery_codes (
    id         BIGSERIAL PRIMARY KEY,
    user_id    UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash  TEXT NOT NULL,
    used_at    TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS mfa_recovery_codes_user_idx
    ON mfa_recovery_codes (user_id) WHERE used_at IS NULL;

CREATE TABLE IF NOT EXISTS notification_channels (
    id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name              TEXT NOT NULL,
    kind              TEXT NOT NULL DEFAULT 'webhook',
    url               TEXT NOT NULL,
    secret_ciphertext TEXT NOT NULL DEFAULT '',
    events            TEXT[] NOT NULL DEFAULT ARRAY['patch.failed', 'rollout.paused'],
    enabled           BOOLEAN NOT NULL DEFAULT true,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT notification_channel_kind CHECK (kind IN ('webhook')),
    CONSTRAINT notification_channel_url CHECK (url ~ '^https?://')
);

DROP TRIGGER IF EXISTS notification_channels_set_updated_at ON notification_channels;
CREATE TRIGGER notification_channels_set_updated_at
    BEFORE UPDATE ON notification_channels
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE IF NOT EXISTS notification_deliveries (
    id            BIGSERIAL PRIMARY KEY,
    channel_id    UUID REFERENCES notification_channels(id) ON DELETE SET NULL,
    channel_name  TEXT NOT NULL,
    event         TEXT NOT NULL,
    subject       TEXT NOT NULL,
    status        TEXT NOT NULL,
    attempts      INTEGER NOT NULL DEFAULT 0,
    response_code INTEGER,
    error         TEXT NOT NULL DEFAULT '',
    payload       JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    delivered_at  TIMESTAMPTZ,
    CONSTRAINT notification_delivery_status CHECK (status IN ('delivered', 'failed'))
);

CREATE INDEX IF NOT EXISTS notification_deliveries_created_idx
    ON notification_deliveries (created_at DESC);

COMMENT ON TABLE user_mfa IS
    'One TOTP enrollment per local user; the shared secret is sealed with the server master key.';
COMMENT ON TABLE notification_channels IS
    'Outbound webhooks. Each delivery is signed with HMAC-SHA256 over the request body.';
