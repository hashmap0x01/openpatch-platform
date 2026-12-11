-- ---------------------------------------------------------------------------
-- Rollout windows use the ring's own timezone.
--
-- A five-field cron expression has no timezone of its own. The dashboard shows
-- "15:00 on Fridays" as local time, so the server must evaluate it in the same
-- zone instead of silently treating it as UTC. Existing rings keep the old
-- behaviour of the server's local time through the 'local' sentinel.
-- ---------------------------------------------------------------------------
ALTER TABLE patch_rings ADD COLUMN IF NOT EXISTS timezone TEXT NOT NULL DEFAULT 'local';

-- The activity view reads the newest tasks across every ring and filters by
-- status, so keep that ordering cheap even on a large task ledger.
CREATE INDEX IF NOT EXISTS agent_tasks_status_created_idx
    ON agent_tasks (status, created_at DESC);
