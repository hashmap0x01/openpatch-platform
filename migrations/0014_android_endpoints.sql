-- Android endpoints are managed by the native Android agent. Extend the
-- platform check constraints without rewriting any applied migration.

ALTER TABLE nodes DROP CONSTRAINT IF EXISTS nodes_os_type_check;
ALTER TABLE nodes ADD CONSTRAINT nodes_os_type_check
    CHECK (os_type IN ('windows', 'linux', 'macos', 'android', 'unknown'));

ALTER TABLE patch_cache DROP CONSTRAINT IF EXISTS patch_cache_os_type_check;
ALTER TABLE patch_cache ADD CONSTRAINT patch_cache_os_type_check
    CHECK (os_type IN ('windows', 'linux', 'macos', 'android', 'any'));

ALTER TABLE custom_apps DROP CONSTRAINT IF EXISTS custom_apps_os_type_check;
ALTER TABLE custom_apps ADD CONSTRAINT custom_apps_os_type_check
    CHECK (os_type IN ('windows', 'linux', 'macos', 'android', 'any'));

COMMENT ON COLUMN nodes.os_type IS
    'windows, linux, macos or android. Android nodes are enrolled by the native app agent.';
