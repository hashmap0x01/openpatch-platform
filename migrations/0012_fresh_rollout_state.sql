-- ---------------------------------------------------------------------------
-- A fresh installation has nothing in progress.
--
-- Older seeds marked Pilot as an active rollout on the very first start, which
-- made an untouched control plane look as if a rollout was already running and
-- hid the fact that no endpoints were assigned. Bring those placeholder rows
-- back to "scheduled" only when the ring has never produced a task, so a real
-- rollout (complete, paused or running) is never disturbed.
-- ---------------------------------------------------------------------------
UPDATE ring_rollouts ro
SET state = 'scheduled',
    pause_reason = '',
    started_at = NULL,
    finished_at = NULL,
    updated_at = now()
WHERE ro.state IN ('in_progress', 'complete')
  AND NOT EXISTS (
    SELECT 1
    FROM agent_tasks t
    JOIN nodes n ON n.id = t.node_id
    WHERE n.ring_id = ro.ring_id
      AND t.kind IN ('INSTALL_PATCH', 'ROLLBACK_PATCH', 'DOWNLOAD_PATCH')
  );
