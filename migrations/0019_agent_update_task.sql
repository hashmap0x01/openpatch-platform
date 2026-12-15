-- Agent self-update tasks (roadmap T0.2). UPDATE_AGENT has no patch_id; the
-- signed release manifest entry travels in payload.
ALTER TABLE agent_tasks DROP CONSTRAINT IF EXISTS agent_tasks_kind_check;
ALTER TABLE agent_tasks ADD CONSTRAINT agent_tasks_kind_check
    CHECK (kind IN ('DOWNLOAD_PATCH', 'INSTALL_PATCH', 'ROLLBACK_PATCH', 'UPDATE_AGENT'));
