-- P1.4: four-eyes approvals and external change-ticket references.
-- Ring policy flags gate patch pushes, agent reboots and host restarts.
ALTER TABLE patch_rings
    ADD COLUMN IF NOT EXISTS require_second_approval BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE patch_rings
    ADD COLUMN IF NOT EXISTS require_change_ticket BOOLEAN NOT NULL DEFAULT FALSE;

CREATE TABLE IF NOT EXISTS approval_requests (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    action TEXT NOT NULL CHECK (action IN ('patch.push', 'node.reboot', 'node.host_reboot')),
    target_type TEXT NOT NULL DEFAULT 'node',
    target_id UUID NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    target_name TEXT NOT NULL DEFAULT '',
    ring_id TEXT NOT NULL DEFAULT '',
    payload JSONB NOT NULL DEFAULT '{}'::jsonb,
    summary TEXT NOT NULL DEFAULT '',
    change_ticket TEXT NOT NULL DEFAULT '',
    reason TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'approved', 'rejected', 'executed', 'failed')),
    requested_by TEXT NOT NULL,
    requested_ip TEXT NOT NULL DEFAULT '',
    decided_by TEXT NOT NULL DEFAULT '',
    decided_ip TEXT NOT NULL DEFAULT '',
    decision_note TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    decided_at TIMESTAMPTZ,
    executed_at TIMESTAMPTZ,
    result JSONB,
    error TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS approval_requests_status_created_idx
    ON approval_requests (status, created_at DESC);
CREATE INDEX IF NOT EXISTS approval_requests_target_created_idx
    ON approval_requests (target_id, created_at DESC);

COMMENT ON COLUMN approval_requests.requested_by IS
    'Operator who requested the gated action; cannot approve their own request.';
COMMENT ON COLUMN approval_requests.change_ticket IS
    'Optional or ring-required external change reference (Jira/ServiceNow key or URL).';
