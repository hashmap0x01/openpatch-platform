-- Endpoint virtualization / container detection reported by the agent so the
-- console can hide self-reboot for LXC and other containers (restart comes from
-- the host) and show the platform type on endpoint records.
ALTER TABLE nodes ADD COLUMN IF NOT EXISTS virtualization TEXT NOT NULL DEFAULT '';
