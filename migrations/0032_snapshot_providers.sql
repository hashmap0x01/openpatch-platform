-- T1.2: rollback-point providers the endpoint reported at its last inventory.
-- Informational until T1.4 enforces it: a transactional ring with no available
-- provider must refuse the patch, and the server will read this column for that.
ALTER TABLE nodes ADD COLUMN IF NOT EXISTS snapshot_providers TEXT[] NOT NULL DEFAULT '{}';
