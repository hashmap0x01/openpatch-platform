package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/openpatch/server/internal/model"
	"github.com/openpatch/server/internal/orchestrator"
)

// ---------------------------------------------------------------------------
// Feed state
// ---------------------------------------------------------------------------

func (s *Store) SetFeedState(ctx context.Context, feed, status string, records int, message string) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE feed_sync_state SET
			last_attempt_at = now(),
			last_success_at = CASE WHEN $2 = 'ok' THEN now() ELSE last_success_at END,
			status = $2, records = $3, error = $4
		WHERE feed = $1`, feed, status, records, truncate(message, 800))
	return err
}

func (s *Store) ListFeedStates(ctx context.Context) ([]model.FeedState, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT feed, status, records, error, last_attempt_at, last_success_at
		FROM feed_sync_state ORDER BY feed`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.FeedState{}
	for rows.Next() {
		var item model.FeedState
		if err := rows.Scan(&item.Feed, &item.Status, &item.Records, &item.Error,
			&item.LastAttemptAt, &item.LastSuccessAt); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// UpsertVulnerability keeps the local feed catalog current without deleting
// the operator's own findings or the seeded offline baseline.
func (s *Store) UpsertVulnerability(ctx context.Context, v model.Vulnerability) error {
	source := strings.TrimSpace(v.Source)
	if source == "" {
		source = "imported"
	}
	_, err := s.pool.Exec(ctx, `
		INSERT INTO vulnerabilities (cve_id, cvss_v3_score, epss_score, severity, description,
		                             affected_cpe, fixed_version, is_cisa_kev, published_at, source)
		VALUES ($1, NULLIF($2,0), NULLIF($3,0), $4, $5, NULLIF($6,''), NULLIF($7,''), $8, $9, $10)
		ON CONFLICT (cve_id) DO UPDATE SET
			cvss_v3_score = COALESCE(EXCLUDED.cvss_v3_score, vulnerabilities.cvss_v3_score),
			epss_score = COALESCE(EXCLUDED.epss_score, vulnerabilities.epss_score),
			severity = CASE WHEN EXCLUDED.severity = '' THEN vulnerabilities.severity ELSE EXCLUDED.severity END,
			description = CASE WHEN EXCLUDED.description = '' THEN vulnerabilities.description ELSE EXCLUDED.description END,
			affected_cpe = COALESCE(EXCLUDED.affected_cpe, vulnerabilities.affected_cpe),
			fixed_version = COALESCE(EXCLUDED.fixed_version, vulnerabilities.fixed_version),
			is_cisa_kev = vulnerabilities.is_cisa_kev OR EXCLUDED.is_cisa_kev,
			published_at = COALESCE(EXCLUDED.published_at, vulnerabilities.published_at),
			source = CASE
				WHEN vulnerabilities.source = 'osv' OR EXCLUDED.source = 'osv' THEN 'osv'
				WHEN vulnerabilities.source = 'cisa_kev' OR EXCLUDED.source = 'cisa_kev' THEN 'cisa_kev'
				ELSE 'imported'
			END,
			updated_at = now()`,
		v.CVEID, v.CVSSV3Score, v.EPSSScore, v.Severity, v.Description, v.AffectedCPE,
		v.FixedVersion, v.IsCisaKEV, v.PublishedAt, source)
	return err
}

// InventoryByManager returns installed apps whose package manager matches the
// supplied source_manager, for feeds that index a single package ecosystem.
func (s *Store) InventoryByManager(ctx context.Context, manager string) ([]model.InstalledApp, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT ia.id::text, ia.node_id::text, ia.name, ia.version, COALESCE(ia.publisher,''),
		       COALESCE(ia.source_manager,''), COALESCE(ia.cpe_string,''), COALESCE(ia.ecosystem,''),
		       ia.install_date, ia.last_scanned
		FROM installed_apps ia
		WHERE COALESCE(ia.source_manager,'') = $1 AND ia.version <> ''
		ORDER BY ia.name
		LIMIT 10000`, manager)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	apps := []model.InstalledApp{}
	for rows.Next() {
		var app model.InstalledApp
		if err := rows.Scan(&app.ID, &app.NodeID, &app.Name, &app.Version, &app.Publisher,
			&app.SourceManager, &app.CPE, &app.Ecosystem, &app.InstallDate, &app.LastScanned); err != nil {
			return nil, err
		}
		apps = append(apps, app)
	}
	return apps, rows.Err()
}

// EnrichedVulnerabilityIDs reports which of the given CVE ids already carry
// fetched OSV detail (a description, a CVSS score or a fixed version). Rows
// recorded from a bare querybatch answer have none of those, so the next sync
// downloads their detail document.
func (s *Store) EnrichedVulnerabilityIDs(ctx context.Context, cves []string) (map[string]bool, error) {
	out := map[string]bool{}
	if len(cves) == 0 {
		return out, nil
	}
	rows, err := s.pool.Query(ctx, `
		SELECT cve_id FROM vulnerabilities
		WHERE cve_id = ANY($1::text[])
		  AND (COALESCE(description,'') <> '' OR cvss_v3_score IS NOT NULL OR COALESCE(fixed_version,'') <> '')`, cves)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var cve string
		if err := rows.Scan(&cve); err != nil {
			return nil, err
		}
		out[cve] = true
	}
	return out, rows.Err()
}

func (s *Store) ApplyEPSS(ctx context.Context, cve string, score float64) error {
	_, err := s.pool.Exec(ctx, `UPDATE vulnerabilities SET epss_score = $2, updated_at = now() WHERE cve_id = $1`, cve, score)
	return err
}

// ApplyEPSSBatch updates only CVEs already in the local catalog. The feed is
// large and contains hundreds of thousands of identifiers; adding rows nobody
// can match would bloat the database for no benefit.
func (s *Store) ApplyEPSSBatch(ctx context.Context, cves []string, scores []float64) (int, error) {
	if len(cves) == 0 {
		return 0, nil
	}
	tag, err := s.pool.Exec(ctx, `
		UPDATE vulnerabilities v
		SET epss_score = feed.score, updated_at = now()
		FROM (
			SELECT cve, score
			FROM unnest($1::text[], $2::float8[]) AS u(cve, score)
		) feed
		WHERE v.cve_id = feed.cve`, cves, scores)
	if err != nil {
		return 0, err
	}
	return int(tag.RowsAffected()), nil
}

// RecordFeedFinding upserts a finding confirmed by a version-aware feed for an
// exact installed app (OSV package@version, Arch security advisory). Re-finding
// a previously remediated pair reopens it.
func (s *Store) RecordFeedFinding(ctx context.Context, nodeID, cveID, appID, matchSource string) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE node_vulnerabilities
		   SET status = 'open', remediated_at = NULL,
		       installed_app_id = COALESCE(NULLIF($3,'')::uuid, installed_app_id),
		       match_source = $4
		 WHERE node_id = $1::uuid AND cve_id = $2`, nodeID, cveID, appID, matchSource)
	if err != nil {
		return err
	}
	_, err = s.pool.Exec(ctx, `
		INSERT INTO node_vulnerabilities (node_id, cve_id, installed_app_id, status, match_source)
		SELECT $1::uuid, $2, NULLIF($3,'')::uuid, 'open', $4
		WHERE NOT EXISTS (
			SELECT 1 FROM node_vulnerabilities WHERE node_id = $1::uuid AND cve_id = $2
		)`, nodeID, cveID, appID, matchSource)
	return err
}

// ReconcileFeedFindings closes findings for one installed app that a feed no
// longer reports for its current version, without touching rows owned by other
// match paths.
func (s *Store) ReconcileFeedFindings(ctx context.Context, nodeID, appID, matchSource string, keepCVEs []string) error {
	if keepCVEs == nil {
		keepCVEs = []string{}
	}
	_, err := s.pool.Exec(ctx, `
		UPDATE node_vulnerabilities
		   SET status = 'remediated', remediated_at = now()
		 WHERE node_id = $1::uuid AND installed_app_id = $2::uuid
		   AND status = 'open' AND match_source = $4
		   AND NOT (cve_id = ANY($3::text[]))`, nodeID, appID, keepCVEs, matchSource)
	return err
}

// RecordOSVFinding and ReconcileOSVFindings are the OSV-owned wrappers used by
// the feed syncer.
func (s *Store) RecordOSVFinding(ctx context.Context, nodeID, cveID, appID string) error {
	return s.RecordFeedFinding(ctx, nodeID, cveID, appID, "osv-version")
}

func (s *Store) ReconcileOSVFindings(ctx context.Context, nodeID, appID string, keepCVEs []string) error {
	return s.ReconcileFeedFindings(ctx, nodeID, appID, "osv-version", keepCVEs)
}

func (s *Store) CountVulnerabilities(ctx context.Context) (int, error) {
	var count int
	err := s.pool.QueryRow(ctx, `SELECT count(*)::int FROM vulnerabilities`).Scan(&count)
	return count, err
}

// InventoryForOSV returns only packages with a known OSV ecosystem. This keeps
// the public OSV API calls focused and avoids guessed distro mappings.
func (s *Store) InventoryForOSV(ctx context.Context) ([]model.InstalledApp, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT ia.id::text, ia.node_id::text, ia.name, ia.version, COALESCE(ia.publisher,''),
		       COALESCE(ia.source_manager,''), COALESCE(ia.cpe_string,''), COALESCE(ia.ecosystem,''),
		       ia.install_date, ia.last_scanned
		FROM installed_apps ia
		WHERE COALESCE(ia.ecosystem,'') <> '' AND ia.version <> ''
		ORDER BY ia.name
		LIMIT 5000`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	apps := []model.InstalledApp{}
	for rows.Next() {
		var app model.InstalledApp
		if err := rows.Scan(&app.ID, &app.NodeID, &app.Name, &app.Version, &app.Publisher,
			&app.SourceManager, &app.CPE, &app.Ecosystem, &app.InstallDate, &app.LastScanned); err != nil {
			return nil, err
		}
		apps = append(apps, app)
	}
	return apps, rows.Err()
}

// ---------------------------------------------------------------------------
// Patch rings
// ---------------------------------------------------------------------------

// ApplyRingAction moves a rollout through the orchestrator state machine and
// records the result. Rollback also reverses installed patches for every node
// in the ring; the agent-side uninstall is queued separately when an artifact
// is available.
func (s *Store) ApplyRingAction(ctx context.Context, ringID, action, actor, ip string, runNow bool) (*model.RingActionOutcome, error) {
	var name, state, cron, timezone string
	err := s.pool.QueryRow(ctx, `
		SELECT r.name, COALESCE(ro.state,'scheduled'), r.maintenance_window_cron,
		       COALESCE(r.timezone, 'local')
		FROM patch_rings r
		LEFT JOIN ring_rollouts ro ON ro.ring_id = r.id
		WHERE r.id = $1`, ringID).Scan(&name, &state, &cron, &timezone)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	next, ok := orchestrator.Transition(state, action)
	if !ok {
		return nil, fmt.Errorf("action %q is not valid while the rollout is %s", action, state)
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	pauseReason := ""
	if next == "paused" {
		pauseReason = "paused by operator"
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO ring_rollouts (ring_id, state, pause_reason, started_at, attempt_started_at, failure_baseline_at, finished_at, updated_at)
		VALUES ($1, $2, $3,
		        CASE WHEN $2 = 'in_progress' THEN now() ELSE NULL END,
		        CASE WHEN $2 = 'in_progress' THEN now() ELSE NULL END,
		        CASE WHEN $2 = 'in_progress' THEN now() ELSE NULL END,
		        CASE WHEN $2 IN ('complete','rolled_back') THEN now() ELSE NULL END,
		        now())
		ON CONFLICT (ring_id) DO UPDATE SET
			state = EXCLUDED.state,
			pause_reason = EXCLUDED.pause_reason,
			started_at = CASE WHEN EXCLUDED.state = 'in_progress' THEN COALESCE(ring_rollouts.started_at, now()) ELSE ring_rollouts.started_at END,
			attempt_started_at = CASE
				WHEN EXCLUDED.state = 'in_progress' AND ring_rollouts.state NOT IN ('paused', 'in_progress')
				THEN now()
				ELSE COALESCE(ring_rollouts.attempt_started_at, EXCLUDED.attempt_started_at, now())
			END,
			failure_baseline_at = CASE
				WHEN EXCLUDED.state = 'in_progress' THEN now()
				ELSE COALESCE(ring_rollouts.failure_baseline_at, EXCLUDED.failure_baseline_at, now())
			END,
			finished_at = EXCLUDED.finished_at,
			updated_at = now()`,
		ringID, next, pauseReason); err != nil {
		return nil, err
	}
	updated := 0
	if action == "rollback" {
		if _, err := tx.Exec(ctx, `
			UPDATE agent_tasks SET status = 'cancelled', updated_at = now()
			WHERE status IN ('pending','claimed','running')
			  AND node_id IN (SELECT id FROM nodes WHERE ring_id = $1)`, ringID); err != nil {
			return nil, err
		}
		scheduled, err := tx.Exec(ctx, `
			UPDATE available_patches SET status = 'rolled_back', updated_at = now()
			WHERE status = 'scheduled'
			  AND node_id IN (SELECT id FROM nodes WHERE ring_id = $1)`, ringID)
		if err != nil {
			return nil, err
		}
		rows, err := tx.Query(ctx, `
			UPDATE available_patches SET status = 'installing', updated_at = now()
			WHERE status IN ('installing','installed')
			  AND node_id IN (SELECT id FROM nodes WHERE ring_id = $1)
			RETURNING node_id::text, id::text`, ringID)
		if err != nil {
			return nil, err
		}
		tasks := [][2]string{}
		for rows.Next() {
			var nodeID, patchID string
			if err := rows.Scan(&nodeID, &patchID); err != nil {
				rows.Close()
				return nil, err
			}
			tasks = append(tasks, [2]string{nodeID, patchID})
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
		for _, task := range tasks {
			if _, err := tx.Exec(ctx, `
				INSERT INTO agent_tasks (node_id, patch_id, kind, available_at)
				VALUES ($1::uuid, $2::uuid, 'ROLLBACK_PATCH', now())`, task[0], task[1]); err != nil {
				return nil, err
			}
		}
		updated = int(scheduled.RowsAffected()) + len(tasks)
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	reason := ""
	if next == "paused" {
		reason = "rollout paused by operator"
	}
	if action == "rollback" {
		reason = "rollback tasks queued; each agent reports the wusa or package-manager result"
	}
	// Resume/retry is the moment queued work becomes live again. Re-time it
	// against the ring's current window instead of leaving an old opening
	// timestamp that the operator already changed.
	if action == "resume" || action == "retry" || action == "start" {
		now := time.Now().UTC()
		var rescheduled int
		var err error
		if runNow {
			rescheduled, err = s.ReleasePendingRingTasks(ctx, ringID, now)
		} else {
			rescheduled, err = s.ReschedulePendingRingTasks(ctx, ringID, now)
		}
		if err != nil {
			return nil, fmt.Errorf("re-time queued rollout tasks: %w", err)
		}
		updated += rescheduled
		loc, _ := orchestrator.ResolveLocation(timezone)
		gate := orchestrator.EvaluatePushIn(next, cron, now, loc)
		switch {
		case runNow && rescheduled > 0:
			reason = fmt.Sprintf("rollout resumed; %d queued task(s) released immediately (maintenance window overridden)", rescheduled)
		case runNow:
			reason = "rollout resumed; no queued install tasks were waiting"
		case gate.WithinWindow && rescheduled > 0:
			reason = fmt.Sprintf("rollout resumed; %d queued task(s) released to agents", rescheduled)
		case !gate.WithinWindow && !gate.NextOpening.IsZero():
			reason = "rollout resumed; queued tasks wait for " + gate.NextOpening.Format("Mon 15:04 MST")
		case rescheduled > 0:
			reason = fmt.Sprintf("rollout resumed; %d queued task(s) released", rescheduled)
		default:
			reason = "rollout resumed; no queued install tasks were waiting"
		}
	}
	_ = s.RecordAudit(ctx, actor, "user", "rings."+action, "patch_ring", ringID, ip,
		map[string]any{"action": action, "state": next, "updated": updated})
	return &model.RingActionOutcome{
		RingID: ringID, Name: name, Action: action, State: next,
		Updated: updated, Reason: reason,
	}, nil
}

// ---------------------------------------------------------------------------
// Directory integration
// ---------------------------------------------------------------------------

func (s *Store) GetDirectoryIntegration(ctx context.Context) (*model.DirectoryIntegration, error) {
	var item model.DirectoryIntegration
	var mappings, groupMappings []byte
	var caPEM string
	err := s.pool.QueryRow(ctx, `
		SELECT id::text, host, port, use_tls, bind_dn, base_dn, ou_ring_mappings,
		       group_role_mappings, user_filter, computer_filter, username_attribute,
		       sync_interval_seconds, enabled, (encrypted_bind_password <> ''),
		       COALESCE(tls_ca_pem,''), last_sync_at, last_error
		FROM directory_integrations ORDER BY created_at LIMIT 1`).Scan(
		&item.ID, &item.Host, &item.Port, &item.UseTLS, &item.BindDN, &item.BaseDN, &mappings,
		&groupMappings, &item.UserFilter, &item.ComputerFilter, &item.UsernameAttribute,
		&item.SyncInterval, &item.Enabled, &item.SecretSet, &caPEM, &item.LastSyncAt, &item.LastError)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	item.OURingMappings = jsonOrEmpty(mappings)
	item.GroupRoleMappings = jsonOrEmpty(groupMappings)
	item.TLSCAPEM = caPEM
	item.TLSVerify = strings.TrimSpace(caPEM) == ""
	return &item, nil
}

func (s *Store) SaveDirectoryIntegration(ctx context.Context, update model.DirectoryUpdate, encryptedPassword string) (*model.DirectoryIntegration, error) {
	// Partial updates (for example the console's enabled toggle) must not
	// erase advanced fields that the caller did not send.
	existing, existingErr := s.GetDirectoryIntegration(ctx)
	if existingErr == nil {
		if len(update.GroupRoleMappings) == 0 {
			update.GroupRoleMappings = existing.GroupRoleMappings
		}
		if strings.TrimSpace(update.UserFilter) == "" {
			update.UserFilter = existing.UserFilter
		}
		if strings.TrimSpace(update.ComputerFilter) == "" {
			update.ComputerFilter = existing.ComputerFilter
		}
		if strings.TrimSpace(update.UsernameAttribute) == "" {
			update.UsernameAttribute = existing.UsernameAttribute
		}
		if strings.TrimSpace(update.TLSCAPEM) == "" {
			update.TLSCAPEM = existing.TLSCAPEM
		}
	}
	mappings := update.OURingMappings
	if len(mappings) == 0 {
		mappings = json.RawMessage(`[]`)
	}
	groupMappings := update.GroupRoleMappings
	if len(groupMappings) == 0 {
		groupMappings = json.RawMessage(`[]`)
	}
	if update.SyncInterval < 60 {
		update.SyncInterval = 1800
	}
	if update.Port == 0 {
		if update.UseTLS {
			update.Port = 636
		} else {
			update.Port = 389
		}
	}
	if strings.TrimSpace(update.UserFilter) == "" {
		update.UserFilter = "(sAMAccountName=*)"
	}
	if strings.TrimSpace(update.ComputerFilter) == "" {
		update.ComputerFilter = "(objectCategory=computer)"
	}
	if strings.TrimSpace(update.UsernameAttribute) == "" {
		update.UsernameAttribute = "sAMAccountName"
	}
	var id string
	err := s.pool.QueryRow(ctx, `
		SELECT id::text FROM directory_integrations ORDER BY created_at LIMIT 1`).Scan(&id)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		err = s.pool.QueryRow(ctx, `
			INSERT INTO directory_integrations (host, port, use_tls, bind_dn, encrypted_bind_password,
			                                    base_dn, ou_ring_mappings, group_role_mappings,
			                                    user_filter, computer_filter, username_attribute,
			                                    sync_interval_seconds, enabled, tls_ca_pem)
			VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, $8::jsonb, $9, $10, $11, $12, $13, $14)
			RETURNING id::text`,
			update.Host, update.Port, update.UseTLS, update.BindDN, encryptedPassword,
			update.BaseDN, string(mappings), string(groupMappings), update.UserFilter,
			update.ComputerFilter, update.UsernameAttribute, update.SyncInterval, update.Enabled,
			update.TLSCAPEM).Scan(&id)
	case err != nil:
		return nil, err
	default:
		_, err = s.pool.Exec(ctx, `
			UPDATE directory_integrations SET
				host = $2, port = $3, use_tls = $4, bind_dn = $5,
				encrypted_bind_password = CASE WHEN $6 = '' THEN encrypted_bind_password ELSE $6 END,
				base_dn = $7, ou_ring_mappings = $8::jsonb, group_role_mappings = $9::jsonb,
				user_filter = $10, computer_filter = $11, username_attribute = $12,
				sync_interval_seconds = $13, enabled = $14, tls_ca_pem = $15, last_error = ''
			WHERE id = $1::uuid`,
			id, update.Host, update.Port, update.UseTLS, update.BindDN, encryptedPassword,
			update.BaseDN, string(mappings), string(groupMappings), update.UserFilter,
			update.ComputerFilter, update.UsernameAttribute, update.SyncInterval, update.Enabled,
			update.TLSCAPEM)
	}
	if err != nil {
		return nil, err
	}
	item, err := s.GetDirectoryIntegration(ctx)
	if err != nil {
		return nil, err
	}
	return item, nil
}

// ---------------------------------------------------------------------------
// Dashboard totals
// ---------------------------------------------------------------------------

func (s *Store) Totals(ctx context.Context, cacheBytes int64) (model.DistributionTotals, error) {
	var out model.DistributionTotals
	out.CacheBytes = cacheBytes
	err := s.pool.QueryRow(ctx, `
		SELECT
			(SELECT count(*)::int FROM nodes),
			(SELECT count(*)::int FROM nodes WHERE status <> 'offline'
			   AND last_seen > now() - $1::interval),
			(SELECT count(*)::int FROM node_vulnerabilities WHERE status = 'open'),
			(SELECT count(*)::int FROM node_vulnerabilities nv JOIN vulnerabilities v ON v.cve_id = nv.cve_id
			   WHERE nv.status = 'open' AND v.is_cisa_kev),
			(SELECT count(*)::int FROM nodes
			   WHERE agent_secret_hash IS NOT NULL AND created_at > now() - interval '24 hours')`,
		time.Duration(s.staleAfter).String()).Scan(&out.Nodes, &out.Online, &out.OpenVulns, &out.KEVVulns, &out.Enrolled24h)
	return out, err
}
