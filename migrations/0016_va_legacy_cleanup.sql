-- Legacy vulnerability cleanup.
--
-- Findings written before provenance existed were produced by a substring CPE
-- matcher and then relabelled 'osv-version' by the 0015 backfill. OSV only
-- queries packages that carry an OSV ecosystem, so a finding on a package
-- with no ecosystem (for example an Arch package, which OSV does not index)
-- can never be re-verified or reconciled by the OSV syncer. Close those rows
-- so the console stops showing matches the tool cannot stand behind.
UPDATE node_vulnerabilities nv
   SET status = 'remediated', remediated_at = now()
  FROM installed_apps ia
 WHERE nv.installed_app_id = ia.id
   AND nv.status = 'open'
   AND nv.match_source = 'osv-version'
   AND COALESCE(ia.ecosystem, '') = '';
