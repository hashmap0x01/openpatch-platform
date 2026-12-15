-- Host power adapters (P1.1): Proxmox VE v1.
--
-- Credentials live only on the server, sealed with OPENPATCH_MASTER_KEY; the
-- agent never receives hypervisor credentials. node_hypervisor_links maps an
-- enrolled endpoint to a Proxmox guest by its reported MAC address.
CREATE TABLE IF NOT EXISTS hypervisor_connections (
    id                     UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    provider               TEXT NOT NULL UNIQUE,
    base_url               TEXT NOT NULL DEFAULT '',
    token_id               TEXT NOT NULL DEFAULT '',
    encrypted_token_secret TEXT NOT NULL DEFAULT '',
    tls_ca_pem             TEXT NOT NULL DEFAULT '',
    tls_insecure           BOOLEAN NOT NULL DEFAULT FALSE,
    enabled                BOOLEAN NOT NULL DEFAULT FALSE,
    last_tested_at         TIMESTAMPTZ,
    last_test_ok           BOOLEAN,
    last_test_error        TEXT NOT NULL DEFAULT '',
    updated_by             TEXT NOT NULL DEFAULT 'system',
    created_at             TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at             TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS node_hypervisor_links (
    node_id      UUID PRIMARY KEY REFERENCES nodes (id) ON DELETE CASCADE,
    provider     TEXT NOT NULL,
    host_node    TEXT NOT NULL,
    guest_type   TEXT NOT NULL CHECK (guest_type IN ('lxc', 'qemu')),
    vmid         INTEGER NOT NULL CHECK (vmid > 0),
    guest_name   TEXT NOT NULL DEFAULT '',
    matched_by   TEXT NOT NULL DEFAULT 'mac',
    mac_address  TEXT NOT NULL DEFAULT '',
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (provider, guest_type, vmid)
);

CREATE INDEX IF NOT EXISTS node_hypervisor_links_provider_idx
    ON node_hypervisor_links (provider, host_node, vmid);

-- Host power adapters are configured by patch operators and visible to
-- auditors. super_admin already holds the '*' wildcard.
UPDATE roles
SET permissions = permissions || '["integrations:read"]'::jsonb
WHERE NOT permissions ? 'integrations:read';

UPDATE roles
SET permissions = permissions || '["integrations:write"]'::jsonb
WHERE name IN ('super_admin', 'patch_operator')
  AND NOT permissions ? 'integrations:write';
