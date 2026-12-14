-- Re-enrich OSV catalog rows once.
--
-- The syncer used to pick the first fixed event in an OSV record, which can
-- belong to a different Debian release than the installed package (perl on
-- Debian 13 was told to upgrade to a Debian 12 version). Clearing the
-- enrichment columns makes the next sync re-fetch each detail document and
-- recompute fixed_version with the release-aware logic.
UPDATE vulnerabilities
   SET description = NULL, cvss_v3_score = NULL, fixed_version = NULL
 WHERE source = 'osv';
