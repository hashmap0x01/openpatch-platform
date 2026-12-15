-- P1.2 reboot completion evidence.
--
-- boot_id is the endpoint's current OS boot identity reported by the agent
-- (Linux /proc/sys/kernel/random/boot_id). When it changes, the server records
-- the previous/current kernel and rebooted_at and writes a node.reboot_completed
-- audit row. kernel_before keeps the last boot's kernel for evidence.
ALTER TABLE nodes ADD COLUMN IF NOT EXISTS boot_id TEXT NOT NULL DEFAULT '';
ALTER TABLE nodes ADD COLUMN IF NOT EXISTS kernel_before TEXT NOT NULL DEFAULT '';
ALTER TABLE nodes ADD COLUMN IF NOT EXISTS rebooted_at TIMESTAMPTZ;
