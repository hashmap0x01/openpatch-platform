-- P2.7: reboot deferral/maintenance policy and reboot-required SLA evidence.
ALTER TABLE patch_rings
    ADD COLUMN IF NOT EXISTS reboot_window_cron TEXT NOT NULL DEFAULT '';
ALTER TABLE patch_rings
    ADD COLUMN IF NOT EXISTS reboot_sla_hours INTEGER NOT NULL DEFAULT 24
    CHECK (reboot_sla_hours BETWEEN 1 AND 168);

ALTER TABLE nodes
    ADD COLUMN IF NOT EXISTS pending_reboot_since TIMESTAMPTZ;
ALTER TABLE nodes
    ADD COLUMN IF NOT EXISTS reboot_deferrals INTEGER NOT NULL DEFAULT 0;
ALTER TABLE nodes
    ADD COLUMN IF NOT EXISTS reboot_deferred_until TIMESTAMPTZ;
ALTER TABLE nodes
    ADD COLUMN IF NOT EXISTS reboot_overdue_notified_at TIMESTAMPTZ;

UPDATE nodes
SET pending_reboot_since = COALESCE(updated_at, now())
WHERE pending_reboot AND pending_reboot_since IS NULL;
