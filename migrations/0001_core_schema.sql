-- OpenPatch core schema.
-- Everything here is required by the first working slice: enrollment, fleet
-- inventory, patch catalog, vulnerability findings and the immutable audit log.

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- ---------------------------------------------------------------------------
-- Enrollment tokens (single-use, hashed at rest). Required by POST /tokens and
-- consumed atomically by POST /agents/register.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS enrollment_tokens (
    id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    token_hash   TEXT        NOT NULL UNIQUE,
    token_prefix TEXT        NOT NULL,
    note         TEXT        NOT NULL DEFAULT '',
    max_uses     INTEGER     NOT NULL DEFAULT 1 CHECK (max_uses > 0),
    uses         INTEGER     NOT NULL DEFAULT 0 CHECK (uses >= 0),
    revoked      BOOLEAN     NOT NULL DEFAULT FALSE,
    expires_at   TIMESTAMPTZ NOT NULL,
    used_at      TIMESTAMPTZ,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (uses <= max_uses)
);

-- ---------------------------------------------------------------------------
-- Managed endpoints.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS nodes (
    id                 UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    hostname           TEXT        NOT NULL UNIQUE,
    fqdn               TEXT,
    ad_ou              TEXT,
    os_type            TEXT        NOT NULL DEFAULT 'unknown'
                       CHECK (os_type IN ('windows', 'linux', 'macos', 'unknown')),
    os_version         TEXT,
    os_build           TEXT,
    kernel_version     TEXT,
    arch               TEXT,
    ip_address         TEXT,
    mac_address        TEXT,
    agent_version      TEXT,
    network_mode       TEXT        NOT NULL DEFAULT 'online'
                       CHECK (network_mode IN ('online', 'offline_lan')),
    ring_id            TEXT,
    status             TEXT        NOT NULL DEFAULT 'offline'
                       CHECK (status IN ('online', 'offline', 'patching', 'reboot_required')),
    pending_reboot     BOOLEAN     NOT NULL DEFAULT FALSE,
    last_seen          TIMESTAMPTZ,
    tags               JSONB       NOT NULL DEFAULT '[]'::jsonb,
    agent_secret_hash  TEXT,
    enrollment_token_id UUID REFERENCES enrollment_tokens (id) ON DELETE SET NULL,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ---------------------------------------------------------------------------
-- Installed software (SBOM) reported by the agent.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS installed_apps (
    id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    node_id        UUID NOT NULL REFERENCES nodes (id) ON DELETE CASCADE,
    name           TEXT NOT NULL,
    version        TEXT NOT NULL DEFAULT '',
    publisher      TEXT,
    source_manager TEXT,
    cpe_string     TEXT,
    install_date   DATE,
    last_scanned   TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ---------------------------------------------------------------------------
-- Local binary cache (MinIO object metadata + integrity hash).
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS patch_cache (
    id                 UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    os_type            TEXT        NOT NULL
                       CHECK (os_type IN ('windows', 'linux', 'macos', 'any')),
    package_name       TEXT        NOT NULL,
    version            TEXT        NOT NULL,
    advisory_or_kb_id  TEXT,
    minio_object_key   TEXT        NOT NULL,
    sha256_hash        TEXT        NOT NULL,
    file_size_bytes    BIGINT      NOT NULL DEFAULT 0 CHECK (file_size_bytes >= 0),
    download_status    TEXT        NOT NULL DEFAULT 'queued'
                       CHECK (download_status IN ('queued', 'downloading', 'cached', 'failed')),
    last_accessed_at   TIMESTAMPTZ,
    cached_at          TIMESTAMPTZ,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (os_type, package_name, version, advisory_or_kb_id)
);

-- ---------------------------------------------------------------------------
-- Patches offered to a specific node, with rollout/install state.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS available_patches (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    node_id         UUID NOT NULL REFERENCES nodes (id) ON DELETE CASCADE,
    patch_cache_id  UUID REFERENCES patch_cache (id) ON DELETE SET NULL,
    package_name    TEXT NOT NULL,
    current_version TEXT,
    target_version  TEXT,
    severity        TEXT NOT NULL DEFAULT 'medium'
                    CHECK (severity IN ('critical', 'high', 'medium', 'low')),
    advisory_id     TEXT,
    is_security     BOOLEAN NOT NULL DEFAULT TRUE,
    status          TEXT NOT NULL DEFAULT 'pending'
                    CHECK (status IN ('pending', 'approved', 'caching', 'cached_ready',
                                      'scheduled', 'installing', 'installed', 'failed',
                                      'rolled_back')),
    exit_code       INTEGER,
    error_log       TEXT,
    installed_at    TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ---------------------------------------------------------------------------
-- Vulnerability catalog (CVE/OSV/CISA KEV/EPSS context).
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS vulnerabilities (
    cve_id         TEXT PRIMARY KEY,
    cvss_v3_score  NUMERIC(3, 1) CHECK (cvss_v3_score >= 0 AND cvss_v3_score <= 10),
    epss_score     NUMERIC(6, 5) CHECK (epss_score >= 0 AND epss_score <= 1),
    severity       TEXT NOT NULL DEFAULT 'medium'
                   CHECK (severity IN ('critical', 'high', 'medium', 'low')),
    description    TEXT,
    affected_cpe   TEXT,
    fixed_version  TEXT,
    is_cisa_kev    BOOLEAN NOT NULL DEFAULT FALSE,
    published_at   TIMESTAMPTZ,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ---------------------------------------------------------------------------
-- Per-node findings. A finding may point at the exact installed app.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS node_vulnerabilities (
    id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    node_id          UUID NOT NULL REFERENCES nodes (id) ON DELETE CASCADE,
    cve_id           TEXT NOT NULL REFERENCES vulnerabilities (cve_id) ON DELETE CASCADE,
    installed_app_id UUID REFERENCES installed_apps (id) ON DELETE SET NULL,
    status           TEXT NOT NULL DEFAULT 'open'
                     CHECK (status IN ('open', 'remediated', 'accepted_risk')),
    detected_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    remediated_at    TIMESTAMPTZ
);

-- ---------------------------------------------------------------------------
-- Append-only audit trail.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS audit_logs (
    id          BIGSERIAL PRIMARY KEY,
    actor_id    TEXT,
    actor_type  TEXT NOT NULL DEFAULT 'system'
                CHECK (actor_type IN ('user', 'system', 'llm')),
    action      TEXT NOT NULL,
    target_type TEXT,
    target_id   TEXT,
    metadata    JSONB NOT NULL DEFAULT '{}'::jsonb,
    ip_address  TEXT,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
