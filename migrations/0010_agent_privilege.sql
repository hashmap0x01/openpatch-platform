-- Track whether an enrolled agent can install system packages.
--
-- A patch agent that runs as an unprivileged user can inventory a host and run
-- the harmless pipeline self-test, but it cannot install apt/dnf/pacman/rpm
-- updates. Surfacing root/admin/user in the console stops an operator from
-- scheduling a real patch against a service that cannot apply it.

ALTER TABLE nodes
    ADD COLUMN IF NOT EXISTS agent_privilege TEXT NOT NULL DEFAULT '';

COMMENT ON COLUMN nodes.agent_privilege IS
    'root (Linux/macOS), admin (Windows) or user; reported by the agent heartbeat.';
