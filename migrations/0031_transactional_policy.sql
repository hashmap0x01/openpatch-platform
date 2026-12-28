-- T1.1: transactional patch policy and operator-configured health probes.
-- Probes are definitions only in this slice; execution comes with T1.3.
ALTER TABLE patch_rings
    ADD COLUMN IF NOT EXISTS transactional BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE patch_rings
    ADD COLUMN IF NOT EXISTS auto_rollback BOOLEAN NOT NULL DEFAULT FALSE;

CREATE TABLE IF NOT EXISTS health_probes (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    ring_id     TEXT NOT NULL REFERENCES patch_rings (id) ON DELETE CASCADE,
    name        TEXT NOT NULL,
    kind        TEXT NOT NULL CHECK (kind IN ('systemd-active', 'tcp-port', 'http-get', 'process-alive')),
    target      TEXT NOT NULL,
    expected    TEXT NOT NULL DEFAULT '',
    timeout_s   INTEGER NOT NULL DEFAULT 10 CHECK (timeout_s BETWEEN 1 AND 60),
    retries     INTEGER NOT NULL DEFAULT 0 CHECK (retries BETWEEN 0 AND 5),
    enabled     BOOLEAN NOT NULL DEFAULT TRUE,
    created_by  TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (ring_id, name)
);

CREATE INDEX IF NOT EXISTS health_probes_ring_idx ON health_probes (ring_id);
