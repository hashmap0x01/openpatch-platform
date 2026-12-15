-- P1.3 signed evidence packs with retention.
--
-- A pack is generated from a node snapshot, signed with the server's Ed25519
-- evidence key and stored as immutable signed JSON until expires_at. The
-- retention worker removes expired packs; generated/downloaded packs are audited.
CREATE TABLE IF NOT EXISTS evidence_packs (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    node_id       UUID NOT NULL REFERENCES nodes (id) ON DELETE CASCADE,
    scope         TEXT NOT NULL DEFAULT 'node' CHECK (scope IN ('node')),
    framework     TEXT NOT NULL DEFAULT 'all',
    generated_by  TEXT NOT NULL DEFAULT 'system',
    note          TEXT NOT NULL DEFAULT '',
    signer_key_id TEXT NOT NULL DEFAULT '',
    sha256        TEXT NOT NULL DEFAULT '',
    payload_json  TEXT NOT NULL,
    generated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at    TIMESTAMPTZ NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS evidence_packs_node_generated_idx
    ON evidence_packs (node_id, generated_at DESC);
CREATE INDEX IF NOT EXISTS evidence_packs_expires_idx
    ON evidence_packs (expires_at);

UPDATE roles
SET permissions = permissions || '["reports:write"]'::jsonb
WHERE name IN ('super_admin', 'patch_operator')
  AND NOT permissions ? 'reports:write';
