-- Optional development seed. It is safe to run more than once and is never
-- applied by the migration runner: production data arrives from agents,
-- upstream feeds and the patch pipeline.
--
--   psql "$DATABASE_URL" -f scripts/seed_demo.sql

INSERT INTO patch_cache (os_type, package_name, version, advisory_or_kb_id, minio_object_key, sha256_hash, file_size_bytes, download_status, cached_at)
VALUES
    ('windows', 'KB5044284', '10.0.22631.4460', 'KB5044284', 'windows/KB5044284.msu',
     'c1f9d2a7e1b1b1c3a9f0b7d2c4e5f60718293a4b5c6d7e8f9011223344556677', 348127232, 'cached', now()),
    ('linux', 'openssl', '3.0.13-1ubuntu1.3', 'USN-7050-1', 'linux/openssl_3.0.13-1ubuntu1.3_amd64.deb',
     '9f2c1d3e4a5b6c7d8e9f00112233445566778899aabbccddeeff001122334455', 3121152, 'cached', now()),
    ('macos', 'Safari', '17.6', 'HT6361', 'macos/Safari17.6.dmg',
     '77aa66bb55cc44dd33ee22ff110099887766554433221100ffeeddccbbaa9988', 118111600, 'queued', NULL)
ON CONFLICT (os_type, package_name, version, advisory_or_kb_id) DO NOTHING;

INSERT INTO vulnerabilities (cve_id, cvss_v3_score, epss_score, severity, description, affected_cpe, fixed_version, is_cisa_kev, published_at)
VALUES
    ('CVE-2024-38063', 9.8, 0.94210, 'critical',
     'Windows TCP/IP remote code execution vulnerability reachable through crafted IPv6 packets.',
     'cpe:2.3:o:microsoft:windows_11:*:*:*:*:*:*:*:*', 'KB5044284', TRUE, now() - interval '90 days'),
    ('CVE-2024-6387', 8.1, 0.87340, 'high',
     'A signal handler race condition in OpenSSH server allows unauthenticated remote code execution.',
     'cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*', '9.8p1', TRUE, now() - interval '150 days'),
    ('CVE-2024-3094', 10.0, 0.40120, 'critical',
     'Malicious code in xz/liblzma 5.6.0 and 5.6.1 enables SSH authentication bypass.',
     'cpe:2.3:a:tukaani:xz:*:*:*:*:*:*:*:*', '5.6.2', FALSE, now() - interval '240 days')
ON CONFLICT (cve_id) DO NOTHING;

INSERT INTO installed_apps (node_id, name, version, publisher, source_manager, cpe_string)
SELECT n.id, app.name, app.version, app.publisher, app.source_manager, app.cpe
FROM nodes n
CROSS JOIN (VALUES
    ('OpenSSH', '9.6p1', 'OpenBSD', 'apt', 'cpe:2.3:a:openbsd:openssh:9.6p1:*:*:*:*:*:*:*'),
    ('curl', '8.5.0', 'Daniel Stenberg', 'apt', 'cpe:2.3:a:haxx:curl:8.5.0:*:*:*:*:*:*:*')
) AS app(name, version, publisher, source_manager, cpe)
WHERE NOT EXISTS (
    SELECT 1 FROM installed_apps ia
    WHERE ia.node_id = n.id AND ia.name = app.name AND ia.version = app.version
);

INSERT INTO available_patches (node_id, patch_cache_id, package_name, current_version, target_version, severity, advisory_id, is_security, status)
SELECT n.id, pc.id, 'openssl', '3.0.13-1ubuntu1.2', '3.0.13-1ubuntu1.3', 'high', 'USN-7050-1', TRUE, 'pending'
FROM nodes n
JOIN patch_cache pc ON pc.package_name = 'openssl' AND pc.version = '3.0.13-1ubuntu1.3'
WHERE NOT EXISTS (
    SELECT 1 FROM available_patches p
    WHERE p.node_id = n.id AND p.package_name = 'openssl' AND p.target_version = '3.0.13-1ubuntu1.3'
);

INSERT INTO available_patches (node_id, package_name, current_version, target_version, severity, advisory_id, is_security, status)
SELECT n.id, 'libxml2', '2.9.14', '2.9.14+dfsg-1.3ubuntu0.1', 'medium', 'USN-7049-1', TRUE, 'approved'
FROM nodes n
WHERE NOT EXISTS (
    SELECT 1 FROM available_patches p
    WHERE p.node_id = n.id AND p.package_name = 'libxml2' AND p.target_version = '2.9.14+dfsg-1.3ubuntu0.1'
);

INSERT INTO node_vulnerabilities (node_id, cve_id, installed_app_id, status)
SELECT n.id, 'CVE-2024-6387', ia.id, 'open'
FROM nodes n
JOIN installed_apps ia ON ia.node_id = n.id AND ia.name = 'OpenSSH'
WHERE NOT EXISTS (
    SELECT 1 FROM node_vulnerabilities nv
    WHERE nv.node_id = n.id AND nv.cve_id = 'CVE-2024-6387'
);

INSERT INTO node_vulnerabilities (node_id, cve_id, status)
SELECT n.id, 'CVE-2024-3094', 'open'
FROM nodes n
WHERE NOT EXISTS (
    SELECT 1 FROM node_vulnerabilities nv
    WHERE nv.node_id = n.id AND nv.cve_id = 'CVE-2024-3094'
);
