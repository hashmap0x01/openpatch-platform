-- OpenPatch air-gap transfer ledger.
--
-- Both sides of an air gap are recorded: an export on the connected staging
-- server and the matching import on the isolated server. The archive itself
-- lives on the bundle volume; this table is the searchable, auditable index.
-- A transfer row is created only after the archive exists, so a missing file
-- can never be mistaken for a completed export.

CREATE TABLE IF NOT EXISTS bundle_transfers (
    id                 TEXT PRIMARY KEY,
    filename           TEXT NOT NULL,
    direction          TEXT NOT NULL CHECK (direction IN ('export', 'import')),
    size_bytes         BIGINT NOT NULL DEFAULT 0,
    sha256             TEXT NOT NULL DEFAULT '',
    status             TEXT NOT NULL DEFAULT 'ready'
                       CHECK (status IN ('ready', 'verified', 'imported', 'failed')),
    file_count         INTEGER NOT NULL DEFAULT 0,
    artifact_count     INTEGER NOT NULL DEFAULT 0,
    signer_fingerprint TEXT NOT NULL DEFAULT '',
    created_by         TEXT NOT NULL DEFAULT '',
    error              TEXT NOT NULL DEFAULT '',
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS bundle_transfers_created_idx
    ON bundle_transfers (created_at DESC);
CREATE INDEX IF NOT EXISTS bundle_transfers_direction_idx
    ON bundle_transfers (direction, status, created_at DESC);
