-- OpenPatch next vertical slice.
--
-- Adds the pieces the first slice deliberately left for later: operator
-- accounts and RBAC, patch rings, hardening results, encrypted directory
-- integration settings, feed sync state, issued agent certificates and the
-- agent task ledger. Existing tables are extended, never rewritten, so an
-- installation that already ran 0001 and 0002 upgrades in place.

-- ---------------------------------------------------------------------------
-- RBAC. Roles are seeded, users stay empty until an operator is created.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS roles (
    name        TEXT PRIMARY KEY,
    description TEXT NOT NULL DEFAULT '',
    permissions JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

INSERT INTO roles (name, description, permissions) VALUES
    ('super_admin', 'Full control of the control plane', '["*"]'::jsonb),
    ('patch_operator', 'Approve, cache and deploy patches', '["nodes:read","patches:write","cache:write","reports:read"]'::jsonb),
    ('security_auditor', 'Read fleet, vulnerability and audit data', '["nodes:read","vulnerabilities:read","audit:read","reports:read"]'::jsonb)
ON CONFLICT (name) DO NOTHING;

CREATE TABLE IF NOT EXISTS users (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email         TEXT NOT NULL UNIQUE,
    display_name  TEXT NOT NULL DEFAULT '',
    password_hash TEXT,
    role          TEXT NOT NULL DEFAULT 'security_auditor' REFERENCES roles (name),
    ldap_dn       TEXT,
    disabled      BOOLEAN NOT NULL DEFAULT FALSE,
    last_login_at TIMESTAMPTZ,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ---------------------------------------------------------------------------
-- Staged rollout rings.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS patch_rings (
    id                         TEXT PRIMARY KEY,
    name                       TEXT NOT NULL UNIQUE,
    priority_order             INTEGER NOT NULL DEFAULT 0,
    auto_approve_severity      TEXT NOT NULL DEFAULT 'critical'
                               CHECK (auto_approve_severity IN ('critical', 'high', 'medium', 'low', 'none')),
    maintenance_window_cron    TEXT NOT NULL DEFAULT '0 2 * * 6',
    max_failure_percent_threshold NUMERIC(5, 2) NOT NULL DEFAULT 8.0
                               CHECK (max_failure_percent_threshold >= 0 AND max_failure_percent_threshold <= 100),
    reboot_policy              TEXT NOT NULL DEFAULT 'prompt_user_deferrable'
                               CHECK (reboot_policy IN ('never', 'auto_if_required', 'prompt_user_deferrable')),
    created_at                 TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at                 TIMESTAMPTZ NOT NULL DEFAULT now()
);

INSERT INTO patch_rings (id, name, priority_order, auto_approve_severity, maintenance_window_cron, max_failure_percent_threshold, reboot_policy) VALUES
    ('canary', 'Canary', 1, 'critical', '0 2 * * 2', 2.0, 'prompt_user_deferrable'),
    ('pilot', 'Pilot', 2, 'critical', '0 2 * * 4', 5.0, 'prompt_user_deferrable'),
    ('production', 'Production', 3, 'high', '0 2 * * 6', 8.0, 'auto_if_required')
ON CONFLICT (id) DO NOTHING;

-- ---------------------------------------------------------------------------
-- Custom application packages later served from the local cache.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS custom_apps (
    id                    UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name                  TEXT NOT NULL,
    os_type               TEXT NOT NULL CHECK (os_type IN ('windows', 'linux', 'macos', 'any')),
    version               TEXT NOT NULL,
    minio_object_key      TEXT NOT NULL,
    sha256_hash           TEXT NOT NULL,
    silent_install_args   TEXT NOT NULL DEFAULT '',
    silent_uninstall_args TEXT NOT NULL DEFAULT '',
    detection_cmd         TEXT NOT NULL DEFAULT '',
    created_at            TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ---------------------------------------------------------------------------
-- Live CIS-style hardening checks reported by the agent.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS compliance_checks (
    id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    node_id          UUID NOT NULL REFERENCES nodes (id) ON DELETE CASCADE,
    check_id         TEXT NOT NULL,
    category         TEXT NOT NULL DEFAULT 'general',
    title            TEXT NOT NULL DEFAULT '',
    status           TEXT NOT NULL DEFAULT 'fail' CHECK (status IN ('pass', 'fail')),
    evidence         TEXT NOT NULL DEFAULT '',
    remediation_hint TEXT NOT NULL DEFAULT '',
    checked_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (node_id, check_id)
);

-- ---------------------------------------------------------------------------
-- Optional AD/LDAP integration. bind_password stays encrypted with
-- AES-256-GCM under OPENPATCH_MASTER_KEY; the plaintext is never stored.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS directory_integrations (
    id                    UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    host                  TEXT NOT NULL,
    port                  INTEGER NOT NULL DEFAULT 636 CHECK (port > 0 AND port <= 65535),
    use_tls               BOOLEAN NOT NULL DEFAULT TRUE,
    bind_dn               TEXT NOT NULL DEFAULT '',
    encrypted_bind_password TEXT NOT NULL DEFAULT '',
    base_dn               TEXT NOT NULL DEFAULT '',
    ou_ring_mappings      JSONB NOT NULL DEFAULT '[]'::jsonb,
    sync_interval_seconds INTEGER NOT NULL DEFAULT 1800 CHECK (sync_interval_seconds >= 60),
    enabled               BOOLEAN NOT NULL DEFAULT FALSE,
    last_sync_at          TIMESTAMPTZ,
    last_error            TEXT NOT NULL DEFAULT '',
    created_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at            TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ---------------------------------------------------------------------------
-- Feed sync bookkeeping. One row per upstream feed.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS feed_sync_state (
    feed            TEXT PRIMARY KEY,
    last_attempt_at TIMESTAMPTZ,
    last_success_at TIMESTAMPTZ,
    status          TEXT NOT NULL DEFAULT 'never' CHECK (status IN ('never', 'syncing', 'ok', 'error')),
    records         INTEGER NOT NULL DEFAULT 0,
    error           TEXT NOT NULL DEFAULT ''
);

INSERT INTO feed_sync_state (feed) VALUES
    ('osv'), ('cisa_kev'), ('epss')
ON CONFLICT (feed) DO NOTHING;

-- ---------------------------------------------------------------------------
-- Issued client certificates. The private key is returned once to the agent
-- and never stored on the server.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS agent_certificates (
    serial      TEXT PRIMARY KEY,
    node_id     UUID NOT NULL REFERENCES nodes (id) ON DELETE CASCADE,
    fingerprint TEXT NOT NULL,
    expires_at  TIMESTAMPTZ NOT NULL,
    revoked_at  TIMESTAMPTZ,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS agent_certificates_node_idx ON agent_certificates (node_id);

-- ---------------------------------------------------------------------------
-- Agent task ledger. A task is created when a patch moves to approved/cached;
-- the agent claims it through its outbound poll and posts the outcome back.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS agent_tasks (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    node_id       UUID NOT NULL REFERENCES nodes (id) ON DELETE CASCADE,
    patch_id      UUID REFERENCES available_patches (id) ON DELETE CASCADE,
    kind          TEXT NOT NULL CHECK (kind IN ('DOWNLOAD_PATCH', 'INSTALL_PATCH', 'ROLLBACK_PATCH')),
    status        TEXT NOT NULL DEFAULT 'pending'
                  CHECK (status IN ('pending', 'claimed', 'running', 'succeeded', 'failed', 'cancelled')),
    payload       JSONB NOT NULL DEFAULT '{}'::jsonb,
    exit_code     INTEGER,
    output        TEXT NOT NULL DEFAULT '',
    claimed_at    TIMESTAMPTZ,
    finished_at   TIMESTAMPTZ,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS agent_tasks_node_status_idx ON agent_tasks (node_id, status);
CREATE INDEX IF NOT EXISTS agent_tasks_patch_idx ON agent_tasks (patch_id);

-- ---------------------------------------------------------------------------
-- Extend existing tables with inventory context that the agent can report.
-- ---------------------------------------------------------------------------
ALTER TABLE nodes ADD COLUMN IF NOT EXISTS os_ecosystem TEXT;
ALTER TABLE installed_apps ADD COLUMN IF NOT EXISTS ecosystem TEXT;
ALTER TABLE installed_apps ADD COLUMN IF NOT EXISTS cpe_string TEXT;

-- One installed row per package/version/source, so repeated scans replace
-- instead of duplicating the SBOM.
CREATE UNIQUE INDEX IF NOT EXISTS installed_apps_node_pkg_uidx
    ON installed_apps (node_id, lower(name), version, COALESCE(source_manager, ''));

CREATE INDEX IF NOT EXISTS compliance_checks_node_idx ON compliance_checks (node_id, status);
CREATE INDEX IF NOT EXISTS compliance_checks_category_idx ON compliance_checks (category);
CREATE INDEX IF NOT EXISTS agent_certificates_expiry_idx ON agent_certificates (expires_at);

DROP TRIGGER IF EXISTS users_set_updated_at ON users;
CREATE TRIGGER users_set_updated_at
    BEFORE UPDATE ON users
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

DROP TRIGGER IF EXISTS patch_rings_set_updated_at ON patch_rings;
CREATE TRIGGER patch_rings_set_updated_at
    BEFORE UPDATE ON patch_rings
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

DROP TRIGGER IF EXISTS directory_integrations_set_updated_at ON directory_integrations;
CREATE TRIGGER directory_integrations_set_updated_at
    BEFORE UPDATE ON directory_integrations
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

DROP TRIGGER IF EXISTS agent_tasks_set_updated_at ON agent_tasks;
CREATE TRIGGER agent_tasks_set_updated_at
    BEFORE UPDATE ON agent_tasks
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- ---------------------------------------------------------------------------
-- Seed a conservative offline CVE catalog so a fresh air-gapped install has
-- something to match against before its first feed sync. These records are
-- public identifier metadata only, not vendor binaries.
-- ---------------------------------------------------------------------------
INSERT INTO vulnerabilities (cve_id, cvss_v3_score, epss_score, severity, description, affected_cpe, fixed_version, is_cisa_kev, published_at) VALUES
    ('CVE-2024-3400', 10.0, 0.94, 'critical', 'Command injection in the GlobalProtect feature of Palo Alto Networks PAN-OS.', 'cpe:2.3:a:paloaltonetworks:globalprotect:*:*:*:*:*:*:*:*', '11.1.2-h3', TRUE, '2024-04-12'),
    ('CVE-2024-3094', 10.0, 0.62, 'critical', 'Malicious code in xz/liblzma versions 5.6.0 and 5.6.1.', 'cpe:2.3:a:tukaani:xz:*:*:*:*:*:*:*:*', '5.6.2', TRUE, '2024-03-29'),
    ('CVE-2023-44487', 7.5, 0.75, 'high', 'HTTP/2 Rapid Reset denial of service affecting many web servers and proxies.', 'cpe:2.3:a:nginx:nginx:*:*:*:*:*:*:*:*', '1.25.3', TRUE, '2023-10-10'),
    ('CVE-2024-23897', 9.8, 0.93, 'critical', 'Arbitrary file read in Jenkins through the CLI command parser.', 'cpe:2.3:a:jenkins:jenkins:*:*:*:*:*:*:*:*', '2.442', TRUE, '2024-01-24'),
    ('CVE-2023-38545', 8.8, 0.55, 'high', 'Heap buffer overflow in curl SOCKS5 hostname handling.', 'cpe:2.3:a:haxx:curl:*:*:*:*:*:*:*:*', '8.4.0', TRUE, '2023-10-11')
ON CONFLICT (cve_id) DO NOTHING;
