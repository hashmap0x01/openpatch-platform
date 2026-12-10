-- ---------------------------------------------------------------------------
-- Staged rollout state.
--
-- Patch rings are definitions (priority, maintenance window, failure budget).
-- The live state of a rollout belongs to the orchestrator, so it lives in its
-- own table and can be paused, resumed, retried or rolled back without
-- rewriting the ring definition.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS ring_rollouts (
    ring_id      TEXT PRIMARY KEY REFERENCES patch_rings (id) ON DELETE CASCADE,
    state        TEXT NOT NULL DEFAULT 'scheduled'
                 CHECK (state IN ('scheduled', 'in_progress', 'paused', 'complete', 'rolled_back')),
    pause_reason TEXT NOT NULL DEFAULT '',
    started_at   TIMESTAMPTZ,
    finished_at  TIMESTAMPTZ,
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

INSERT INTO ring_rollouts (ring_id, state) VALUES
    ('canary', 'complete'),
    ('pilot', 'in_progress'),
    ('production', 'scheduled')
ON CONFLICT (ring_id) DO NOTHING;

-- ---------------------------------------------------------------------------
-- Maintenance windows gate when agents may claim a task. A push outside the
-- window is still accepted, but its tasks carry the next window opening time
-- and stay invisible to the agent poll until then.
-- ---------------------------------------------------------------------------
ALTER TABLE agent_tasks ADD COLUMN IF NOT EXISTS available_at TIMESTAMPTZ NOT NULL DEFAULT now();
CREATE INDEX IF NOT EXISTS agent_tasks_available_idx
    ON agent_tasks (node_id, status, available_at);
