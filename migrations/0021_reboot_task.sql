-- Operator-requested endpoint reboot tasks (roadmap T3.5, first slice).
-- REBOOT has no patch_id; payload carries {"delay_seconds": 10, "reason": "..."}.
ALTER TABLE agent_tasks DROP CONSTRAINT IF EXISTS agent_tasks_kind_check;
ALTER TABLE agent_tasks ADD CONSTRAINT agent_tasks_kind_check
    CHECK (kind IN ('DOWNLOAD_PATCH', 'INSTALL_PATCH', 'ROLLBACK_PATCH', 'UPDATE_AGENT', 'REBOOT'));

-- At most one active reboot request per endpoint at a time.
CREATE UNIQUE INDEX IF NOT EXISTS agent_tasks_active_reboot_uidx
    ON agent_tasks (node_id)
    WHERE kind = 'REBOOT' AND status IN ('pending', 'claimed', 'running');
