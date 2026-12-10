-- Indexes that keep the fleet, patch and vulnerability queries fast, plus the
-- guards that make audit rows and timestamps behave correctly.

-- Fleet lookups.
CREATE INDEX IF NOT EXISTS nodes_status_idx        ON nodes (status);
CREATE INDEX IF NOT EXISTS nodes_last_seen_idx     ON nodes (last_seen DESC);
CREATE INDEX IF NOT EXISTS nodes_os_type_idx       ON nodes (os_type);
CREATE INDEX IF NOT EXISTS nodes_ring_id_idx       ON nodes (ring_id);
CREATE INDEX IF NOT EXISTS nodes_hostname_lower_idx ON nodes (lower(hostname));
CREATE INDEX IF NOT EXISTS nodes_tags_gin_idx      ON nodes USING GIN (tags);

-- Installed software.
CREATE INDEX IF NOT EXISTS installed_apps_node_idx ON installed_apps (node_id);
CREATE INDEX IF NOT EXISTS installed_apps_name_lower_idx ON installed_apps (lower(name));

-- Patch cache.
CREATE INDEX IF NOT EXISTS patch_cache_status_idx ON patch_cache (download_status);
CREATE INDEX IF NOT EXISTS patch_cache_lru_idx    ON patch_cache (last_accessed_at);

-- Patches.
CREATE INDEX IF NOT EXISTS available_patches_node_idx ON available_patches (node_id);
CREATE INDEX IF NOT EXISTS available_patches_status_idx ON available_patches (node_id, status);
CREATE INDEX IF NOT EXISTS available_patches_severity_idx ON available_patches (severity);

-- Vulnerabilities.
CREATE INDEX IF NOT EXISTS vulnerabilities_severity_idx ON vulnerabilities (severity);
CREATE INDEX IF NOT EXISTS vulnerabilities_kev_idx ON vulnerabilities (is_cisa_kev) WHERE is_cisa_kev;
CREATE INDEX IF NOT EXISTS node_vulnerabilities_node_idx ON node_vulnerabilities (node_id, status);
CREATE INDEX IF NOT EXISTS node_vulnerabilities_cve_idx ON node_vulnerabilities (cve_id);

-- Audit trail reads always walk backwards in time.
CREATE INDEX IF NOT EXISTS audit_logs_created_at_idx ON audit_logs (created_at DESC);
CREATE INDEX IF NOT EXISTS audit_logs_action_idx ON audit_logs (action);

-- Keep updated_at honest without relying on the application.
CREATE OR REPLACE FUNCTION set_updated_at()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = now();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS nodes_set_updated_at ON nodes;
CREATE TRIGGER nodes_set_updated_at
    BEFORE UPDATE ON nodes
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

DROP TRIGGER IF EXISTS available_patches_set_updated_at ON available_patches;
CREATE TRIGGER available_patches_set_updated_at
    BEFORE UPDATE ON available_patches
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

DROP TRIGGER IF EXISTS vulnerabilities_set_updated_at ON vulnerabilities;
CREATE TRIGGER vulnerabilities_set_updated_at
    BEFORE UPDATE ON vulnerabilities
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- Audit rows are append-only: corrections are new rows, never edits.
CREATE OR REPLACE FUNCTION audit_logs_immutable()
RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'audit_logs is append-only; insert a corrective entry instead';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS audit_logs_no_update ON audit_logs;
CREATE TRIGGER audit_logs_no_update
    BEFORE UPDATE ON audit_logs
    FOR EACH ROW EXECUTE FUNCTION audit_logs_immutable();

DROP TRIGGER IF EXISTS audit_logs_no_delete ON audit_logs;
CREATE TRIGGER audit_logs_no_delete
    BEFORE DELETE ON audit_logs
    FOR EACH ROW EXECUTE FUNCTION audit_logs_immutable();
