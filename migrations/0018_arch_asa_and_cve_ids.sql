-- Canonicalise Debian OSV ids (DEBIAN-CVE-YYYY-NNNN) to CVE-YYYY-NNNN so the
-- KEV and EPSS enrichment, both keyed by CVE id, join those catalog rows, and
-- register the Arch Linux security advisory feed.

INSERT INTO vulnerabilities (cve_id, cvss_v3_score, epss_score, severity, description,
                             affected_cpe, fixed_version, is_cisa_kev, published_at, source)
SELECT 'CVE-' || substring(v.cve_id FROM 12), v.cvss_v3_score, v.epss_score, v.severity,
       v.description, v.affected_cpe, v.fixed_version, v.is_cisa_kev, v.published_at, v.source
  FROM vulnerabilities v
 WHERE v.cve_id LIKE 'DEBIAN-CVE-%'
   AND NOT EXISTS (
       SELECT 1 FROM vulnerabilities x WHERE x.cve_id = 'CVE-' || substring(v.cve_id FROM 12)
   );

-- Drop findings that would duplicate an existing canonical finding.
DELETE FROM node_vulnerabilities nv
 USING node_vulnerabilities keep
 WHERE nv.cve_id LIKE 'DEBIAN-CVE-%'
   AND keep.cve_id = 'CVE-' || substring(nv.cve_id FROM 12)
   AND keep.node_id = nv.node_id
   AND COALESCE(keep.installed_app_id::text, '') = COALESCE(nv.installed_app_id::text, '');

UPDATE node_vulnerabilities
   SET cve_id = 'CVE-' || substring(cve_id FROM 12)
 WHERE cve_id LIKE 'DEBIAN-CVE-%';

DELETE FROM vulnerabilities WHERE cve_id LIKE 'DEBIAN-CVE-%';

INSERT INTO feed_sync_state (feed) VALUES ('arch_asa') ON CONFLICT (feed) DO NOTHING;
