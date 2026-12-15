-- Rollout attempt accounting.
--
-- attempt_started_at marks the beginning of the current rollout so progress and
-- totals ignore historical installed patches and unapproved pending updates.
-- failure_baseline_at resets when an operator resumes a paused ring, so a
-- failure from before the resume does not immediately re-pause the rollout.
ALTER TABLE ring_rollouts ADD COLUMN IF NOT EXISTS attempt_started_at TIMESTAMPTZ;
ALTER TABLE ring_rollouts ADD COLUMN IF NOT EXISTS failure_baseline_at TIMESTAMPTZ;

UPDATE ring_rollouts
SET attempt_started_at = COALESCE(attempt_started_at, started_at, updated_at, now()),
    failure_baseline_at = COALESCE(failure_baseline_at, started_at, updated_at, now());
