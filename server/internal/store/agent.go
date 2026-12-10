package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/openpatch/server/internal/model"
	"github.com/openpatch/server/internal/orchestrator"
)

// NodeForSecret resolves the node that owns an agent credential. Agent
// endpoints never accept a caller-supplied node id as the source of truth.
func (s *Store) NodeForSecret(ctx context.Context, secret string) (*model.Node, error) {
	if strings.TrimSpace(secret) == "" {
		return nil, ErrUnauthorized
	}
	hash := hashSecret(secret)
	var id, hostname string
	err := s.pool.QueryRow(ctx, `
		SELECT id::text, hostname FROM nodes WHERE agent_secret_hash = $1`, hash).Scan(&id, &hostname)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrUnauthorized
	}
	if err != nil {
		return nil, err
	}
	return &model.Node{ID: id, Hostname: hostname}, nil
}

// SaveInventory replaces the SBOM and hardening snapshot for one enrolled
// node, then recomputes its CVE findings against the local feed catalog.
func (s *Store) SaveInventory(ctx context.Context, secret string, req model.InventoryRequest) (int, int, error) {
	node, err := s.NodeForSecret(ctx, secret)
	if err != nil {
		return 0, 0, err
	}
	if req.NodeID != "" && req.NodeID != node.ID {
		return 0, 0, ErrUnauthorized
	}
	if len(req.Apps) > 5000 {
		return 0, 0, fmt.Errorf("inventory is limited to 5000 packages")
	}
	if len(req.Checks) > 300 {
		return 0, 0, fmt.Errorf("inventory is limited to 300 checks")
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, 0, err
	}
	defer tx.Rollback(ctx)

	if host := req.OS; host != nil {
		status := ""
		if host.PendingReboot {
			status = "reboot_required"
		}
		if _, err := tx.Exec(ctx, `
			UPDATE nodes SET
				fqdn = COALESCE(NULLIF($2,''), fqdn),
				ad_ou = COALESCE(NULLIF($3,''), ad_ou),
				os_type = CASE WHEN $4 = '' THEN os_type ELSE $4 END,
				os_version = COALESCE(NULLIF($5,''), os_version),
				os_build = COALESCE(NULLIF($6,''), os_build),
				os_ecosystem = COALESCE(NULLIF($7,''), os_ecosystem),
				kernel_version = COALESCE(NULLIF($8,''), kernel_version),
				arch = COALESCE(NULLIF($9,''), arch),
				ip_address = COALESCE(NULLIF($10,''), ip_address),
				mac_address = COALESCE(NULLIF($11,''), mac_address),
				agent_version = COALESCE(NULLIF($12,''), agent_version),
				network_mode = CASE WHEN $13 = '' THEN network_mode ELSE $13 END,
				pending_reboot = $14,
				status = CASE WHEN $15 = '' THEN 'online' ELSE $15 END,
				last_seen = now(), updated_at = now()
			WHERE id = $1::uuid`,
			node.ID, host.FQDN, host.ADOU, normaliseOSType(host.OSType), host.OSVersion,
			host.OSBuild, host.OSEcosystem, host.KernelVersion, host.Arch, host.IPAddress,
			host.MACAddress, host.AgentVersion, normaliseNetworkMode(host.NetworkMode),
			host.PendingReboot, status); err != nil {
			return 0, 0, err
		}
	}

	insertedApps := 0
	seen := map[string]struct{}{}
	appKeys := []string{}
	for _, app := range req.Apps {
		name := strings.TrimSpace(app.Name)
		if name == "" || len(name) > 300 {
			continue
		}
		version := strings.TrimSpace(app.Version)
		if len(version) > 120 {
			version = version[:120]
		}
		key := strings.ToLower(name) + "\x1f" + version + "\x1f" + strings.ToLower(app.SourceManager)
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		appKeys = append(appKeys, key)
		cpe := strings.TrimSpace(app.CPE)
		if len(cpe) > 512 {
			cpe = cpe[:512]
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO installed_apps (node_id, name, version, publisher, source_manager, cpe_string, ecosystem, install_date, last_scanned)
			VALUES ($1::uuid, $2, $3, NULLIF($4,''), NULLIF($5,''), NULLIF($6,''), NULLIF($7,''), $8, now())
			ON CONFLICT (node_id, lower(name), version, COALESCE(source_manager, '')) DO UPDATE SET
				publisher = EXCLUDED.publisher,
				cpe_string = EXCLUDED.cpe_string,
				ecosystem = EXCLUDED.ecosystem,
				last_scanned = now()`,
			node.ID, name, version, app.Publisher, app.SourceManager, cpe, app.Ecosystem, app.InstallDate); err != nil {
			return 0, 0, err
		}
		insertedApps++
	}
	// Remove packages that disappeared from the latest inventory without
	// deleting and recreating the ones that remain. Keeping the row ids lets
	// open vulnerability findings stay linked to their installed app.
	// Findings on a package that is being removed (typically an upgrade to a
	// new version) are closed first; the matcher reopens one if the new
	// version is still affected.
	if _, err := tx.Exec(ctx, `
		UPDATE node_vulnerabilities nv
		SET status = 'remediated', remediated_at = now()
		WHERE nv.node_id = $1::uuid AND nv.status = 'open' AND nv.installed_app_id IS NOT NULL
		  AND NOT EXISTS (
		    SELECT 1 FROM installed_apps ia
		    WHERE ia.id = nv.installed_app_id
		      AND (lower(ia.name) || chr(31) || ia.version || chr(31) || lower(COALESCE(ia.source_manager,'')))
		          = ANY($2::text[])
		  )`, node.ID, appKeys); err != nil {
		return 0, 0, err
	}
	if _, err := tx.Exec(ctx, `
		DELETE FROM installed_apps
		WHERE node_id = $1::uuid
		  AND (lower(name) || chr(31) || version || chr(31) || lower(COALESCE(source_manager,'')))
		      <> ALL($2::text[])`, node.ID, appKeys); err != nil {
		return 0, 0, err
	}

	if _, err := tx.Exec(ctx, `DELETE FROM compliance_checks WHERE node_id = $1::uuid`, node.ID); err != nil {
		return 0, 0, err
	}
	insertedChecks := 0
	for _, check := range req.Checks {
		id := strings.TrimSpace(check.CheckID)
		if id == "" || len(id) > 120 {
			continue
		}
		status := "fail"
		if check.Status == "pass" {
			status = "pass"
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO compliance_checks (node_id, check_id, category, title, status, evidence, remediation_hint, checked_at)
			VALUES ($1::uuid, $2, $3, $4, $5, $6, $7, now())
			ON CONFLICT (node_id, check_id) DO UPDATE SET
				category = EXCLUDED.category,
				title = EXCLUDED.title,
				status = EXCLUDED.status,
				evidence = EXCLUDED.evidence,
				remediation_hint = EXCLUDED.remediation_hint,
				checked_at = now()`,
			node.ID, id, defaultString(check.Category, "general"), truncate(check.Title, 300),
			status, truncate(check.Evidence, 1200), truncate(check.RemediationHint, 700)); err != nil {
			return 0, 0, err
		}
		insertedChecks++
	}

	if err := tx.Commit(ctx); err != nil {
		return 0, 0, err
	}
	_ = s.RecordAudit(ctx, node.ID, "system", "agent.inventory_updated", "node", node.ID, "", map[string]any{
		"apps": insertedApps, "checks": insertedChecks,
	})
	matched, err := s.MatchVulnerabilities(ctx, node.ID)
	if err != nil {
		return insertedApps, insertedChecks, nil
	}
	return insertedApps + matched*0, insertedChecks, nil
}

// MatchVulnerabilities compares the installed SBOM with the local CVE catalog.
// CPE product tokens are intentionally used instead of fuzzy description text:
// a wrong match is worse than a missed one in a patch console.
func (s *Store) MatchVulnerabilities(ctx context.Context, nodeID string) (int, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx)

	if _, err := tx.Exec(ctx, `
		DELETE FROM node_vulnerabilities nv
		WHERE nv.node_id = $1::uuid AND nv.status = 'open' AND nv.installed_app_id IS NOT NULL
		  AND NOT EXISTS (SELECT 1 FROM installed_apps ia WHERE ia.id = nv.installed_app_id)`, nodeID); err != nil {
		return 0, err
	}

	rows, err := tx.Query(ctx, `
		SELECT ia.id::text, ia.name, ia.version, COALESCE(ia.cpe_string,''),
		       v.cve_id, COALESCE(v.affected_cpe,''), COALESCE(v.fixed_version,'')
		FROM installed_apps ia
		CROSS JOIN vulnerabilities v
		WHERE ia.node_id = $1::uuid AND COALESCE(v.affected_cpe,'') <> ''`, nodeID)
	if err != nil {
		return 0, err
	}
	type hit struct {
		appID string
		cve   string
	}
	var hits []hit
	hitSet := map[string]bool{}
	for rows.Next() {
		var appID, name, version, appCPE, cve, vulnCPE, fixed string
		if err := rows.Scan(&appID, &name, &version, &appCPE, &cve, &vulnCPE, &fixed); err != nil {
			rows.Close()
			return 0, err
		}
		if !cpeProductMatches(name, appCPE, vulnCPE) {
			continue
		}
		if fixed != "" && versionAtLeast(version, fixed) {
			continue
		}
		hits = append(hits, hit{appID: appID, cve: cve})
		hitSet[appID+"\x00"+cve] = true
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}

	// Reconcile findings that were open for an app but no longer match, for
	// example after the package was upgraded past the fixed version.
	openRows, err := tx.Query(ctx, `
		SELECT cve_id, COALESCE(installed_app_id::text,'')
		FROM node_vulnerabilities
		WHERE node_id = $1::uuid AND status = 'open' AND installed_app_id IS NOT NULL`, nodeID)
	if err != nil {
		return 0, err
	}
	stale := [][2]string{}
	for openRows.Next() {
		var cve, appID string
		if err := openRows.Scan(&cve, &appID); err != nil {
			openRows.Close()
			return 0, err
		}
		if !hitSet[appID+"\x00"+cve] {
			stale = append(stale, [2]string{cve, appID})
		}
	}
	openRows.Close()
	if err := openRows.Err(); err != nil {
		return 0, err
	}
	for _, item := range stale {
		if _, err := tx.Exec(ctx, `
			UPDATE node_vulnerabilities SET status = 'remediated', remediated_at = now()
			WHERE node_id = $1::uuid AND cve_id = $2 AND installed_app_id = $3::uuid AND status = 'open'`,
			nodeID, item[0], item[1]); err != nil {
			return 0, err
		}
	}

	inserted := 0
	for _, h := range hits {
		// Older inventory writes could leave a finding without its app link.
		// Attach it now so a later upgrade can remediate the finding.
		if _, err := tx.Exec(ctx, `
			UPDATE node_vulnerabilities SET installed_app_id = $3::uuid, status = 'open', remediated_at = NULL,
			       detected_at = CASE WHEN status = 'remediated' THEN now() ELSE detected_at END
			WHERE node_id = $1::uuid AND cve_id = $2
			  AND (status = 'remediated' OR (status = 'open' AND installed_app_id IS NULL))`,
			nodeID, h.cve, h.appID); err != nil {
			return inserted, err
		}
		tag, err := tx.Exec(ctx, `
			INSERT INTO node_vulnerabilities (node_id, cve_id, installed_app_id, status)
			SELECT $1::uuid, $2, $3::uuid, 'open'
			WHERE NOT EXISTS (
				SELECT 1 FROM node_vulnerabilities
				WHERE node_id = $1::uuid AND cve_id = $2 AND status = 'open'
			)`, nodeID, h.cve, h.appID)
		if err != nil {
			return inserted, err
		}
		inserted += int(tag.RowsAffected())
	}
	if err := tx.Commit(ctx); err != nil {
		return inserted, err
	}
	return inserted, nil
}

func cpeProduct(cpe string) string {
	parts := strings.Split(cpe, ":")
	if len(parts) < 5 {
		return ""
	}
	return normaliseName(parts[4])
}

// versionAtLeast is a conservative numeric comparison used only to stop
// re-flagging an app that is already at or beyond the advisory's fixed
// version. It is not a full distro version comparator.
func versionAtLeast(installed, fixed string) bool {
	left := versionNumbers(installed)
	right := versionNumbers(fixed)
	if len(left) == 0 || len(right) == 0 {
		return false
	}
	length := len(left)
	if len(right) > length {
		length = len(right)
	}
	for i := 0; i < length; i++ {
		l, r := 0, 0
		if i < len(left) {
			l = left[i]
		}
		if i < len(right) {
			r = right[i]
		}
		if l > r {
			return true
		}
		if l < r {
			return false
		}
	}
	return true
}

func versionNumbers(value string) []int {
	value = strings.TrimSpace(value)
	if idx := strings.Index(value, ":"); idx > 0 && idx < 4 {
		allDigits := true
		for _, r := range value[:idx] {
			if r < '0' || r > '9' {
				allDigits = false
				break
			}
		}
		if allDigits {
			value = value[idx+1:]
		}
	}
	out := []int{}
	current := strings.Builder{}
	flush := func() {
		if current.Len() == 0 {
			return
		}
		n, _ := strconv.Atoi(current.String())
		out = append(out, n)
		current.Reset()
	}
	for _, r := range value {
		if r >= '0' && r <= '9' {
			current.WriteRune(r)
			continue
		}
		flush()
	}
	flush()
	return out
}

// MatchAllVulnerabilities recomputes findings for every enrolled node. Feed
// syncs arrive after inventory in a normal deployment, so without this pass a
// newly downloaded CVE catalog would not reach nodes until their next
// six-hourly inventory report.
func (s *Store) MatchAllVulnerabilities(ctx context.Context) (int, int, error) {
	rows, err := s.pool.Query(ctx, `SELECT id::text FROM nodes ORDER BY hostname`)
	if err != nil {
		return 0, 0, err
	}
	ids := []string{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return 0, 0, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, 0, err
	}
	total := 0
	for _, id := range ids {
		matched, err := s.MatchVulnerabilities(ctx, id)
		if err != nil {
			return total, len(ids), err
		}
		total += matched
	}
	return total, len(ids), nil
}

func cpeProductMatches(appName, appCPE, vulnCPE string) bool {
	appProduct := cpeProduct(appCPE)
	if appProduct == "" {
		appProduct = normaliseName(appName)
	}
	vulnProduct := cpeProduct(vulnCPE)
	if len(appProduct) < 3 || len(vulnProduct) < 3 {
		return false
	}
	return appProduct == vulnProduct ||
		strings.Contains(appProduct, vulnProduct) ||
		strings.Contains(vulnProduct, appProduct)
}

func normaliseName(value string) string {
	value = strings.ToLower(value)
	var b strings.Builder
	for _, r := range value {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func defaultString(value, fallback string) string {
	if strings.TrimSpace(value) == "" {
		return fallback
	}
	return value
}

func truncate(value string, max int) string {
	if len(value) <= max {
		return value
	}
	return value[:max]
}

// RecordCertificate stores the public metadata of an issued client cert. The
// private key is never persisted server-side.
func (s *Store) RecordCertificate(ctx context.Context, nodeID, serial, fingerprint string, expires time.Time) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO agent_certificates (serial, node_id, fingerprint, expires_at)
		VALUES ($1, $2::uuid, $3, $4)
		ON CONFLICT (serial) DO NOTHING`, serial, nodeID, fingerprint, expires)
	return err
}

// ---------------------------------------------------------------------------
// Agent task ledger
// ---------------------------------------------------------------------------

func (s *Store) ensureTasks(ctx context.Context, nodeID string, now time.Time) error {
	var ringID, cron, state string
	err := s.pool.QueryRow(ctx, `
		SELECT COALESCE(n.ring_id,''), COALESCE(r.maintenance_window_cron,''),
		       COALESCE(ro.state,'scheduled')
		FROM nodes n
		LEFT JOIN patch_rings r ON r.id = n.ring_id
		LEFT JOIN ring_rollouts ro ON ro.ring_id = n.ring_id
		WHERE n.id = $1::uuid`, nodeID).Scan(&ringID, &cron, &state)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	gate := orchestrator.EvaluatePush(state, cron, now)
	installAt := now
	allowInstall := true
	switch {
	case !gate.Allowed:
		allowInstall = false
	case !gate.WithinWindow:
		installAt = gate.NextOpening
	}
	if ringID == "" {
		allowInstall = true
	}
	_, err = s.pool.Exec(ctx, `
		INSERT INTO agent_tasks (node_id, patch_id, kind, payload, available_at)
		SELECT p.node_id, p.id,
		       CASE WHEN p.status = 'scheduled' THEN 'INSTALL_PATCH' ELSE 'DOWNLOAD_PATCH' END,
		       jsonb_build_object('package', p.package_name, 'version', COALESCE(p.target_version,'')),
		       CASE WHEN p.status = 'scheduled' THEN $2::timestamptz ELSE now() END
		FROM available_patches p
		JOIN patch_cache c ON c.id = p.patch_cache_id
		WHERE p.node_id = $1::uuid
		  AND c.download_status = 'cached'
		  AND p.status IN ('approved', 'cached_ready', 'scheduled')
		  AND ($3::boolean OR p.status <> 'scheduled')
		  AND NOT EXISTS (
		      SELECT 1 FROM agent_tasks t
		      WHERE t.patch_id = p.id AND t.status IN ('pending','claimed','running','succeeded')
		  )`, nodeID, installAt, allowInstall)
	return err
}

func (s *Store) ListAgentTasks(ctx context.Context, secret, publicURL string, heartbeat time.Duration) ([]model.AgentTask, error) {
	node, err := s.NodeForSecret(ctx, secret)
	if err != nil {
		return nil, err
	}
	if err := s.ensureTasks(ctx, node.ID, time.Now().UTC()); err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `
		WITH claimed AS (
			UPDATE agent_tasks SET status = 'running', claimed_at = now()
			WHERE id IN (
				SELECT id FROM agent_tasks
				WHERE node_id = $1::uuid AND status = 'pending' AND available_at <= now()
				ORDER BY created_at
				LIMIT 5
				FOR UPDATE SKIP LOCKED
			)
			RETURNING *
		)
		SELECT t.id::text, COALESCE(t.patch_id::text,''), t.kind, t.status,
		       COALESCE(p.package_name,''), COALESCE(p.current_version,''),
		       COALESCE(p.target_version,''), COALESCE(p.advisory_id,''),
		       COALESCE(c.id::text,''), COALESCE(c.sha256_hash,''), COALESCE(c.file_size_bytes,0),
		       t.created_at, t.claimed_at
		FROM claimed t
		LEFT JOIN available_patches p ON p.id = t.patch_id
		LEFT JOIN patch_cache c ON c.id = p.patch_cache_id
		ORDER BY t.created_at`, node.ID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	tasks := []model.AgentTask{}
	for rows.Next() {
		var task model.AgentTask
		if err := rows.Scan(&task.ID, &task.PatchID, &task.Kind, &task.Status, &task.PackageName,
			&task.CurrentVersion, &task.TargetVersion, &task.AdvisoryID, &task.CacheID, &task.SHA256, &task.FileSize,
			&task.CreatedAt, &task.ClaimedAt); err != nil {
			return nil, err
		}
		if task.CacheID != "" {
			task.DownloadURL = strings.TrimRight(publicURL, "/") + "/api/v1/agents/patches/" + task.CacheID
		}
		tasks = append(tasks, task)
	}
	return tasks, rows.Err()
}

func (s *Store) CompleteTask(ctx context.Context, secret, taskID string, result model.TaskResultRequest) error {
	node, err := s.NodeForSecret(ctx, secret)
	if err != nil {
		return err
	}
	status := "succeeded"
	if result.Status != "succeeded" && result.Status != "downloaded" && result.Status != "installed" {
		status = "failed"
	}
	output := truncate(result.Output, 8000)
	var patchID, kind string
	err = s.pool.QueryRow(ctx, `
		UPDATE agent_tasks SET status = $3, exit_code = $4, output = $5, finished_at = now()
		WHERE id = $1::uuid AND node_id = $2::uuid
		RETURNING COALESCE(patch_id::text,''), kind`,
		taskID, node.ID, status, result.ExitCode, output).Scan(&patchID, &kind)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if patchID != "" {
		patchStatus := "failed"
		switch {
		case status == "failed":
			patchStatus = "failed"
		case kind == "DOWNLOAD_PATCH":
			patchStatus = "cached_ready"
		case kind == "INSTALL_PATCH":
			patchStatus = "installed"
		case kind == "ROLLBACK_PATCH":
			patchStatus = "rolled_back"
		}
		_, err = s.pool.Exec(ctx, `
			UPDATE available_patches SET status = $2, exit_code = $3, error_log = $4,
			       installed_at = CASE WHEN $2 = 'installed' THEN now() ELSE installed_at END,
			       updated_at = now()
			WHERE id = $1::uuid`, patchID, patchStatus, result.ExitCode, output)
		if err != nil {
			return err
		}
	}
	_ = s.RecordAudit(ctx, node.ID, "system", "agent.task_"+status, "agent_task", taskID, "", map[string]any{
		"kind": kind, "exit_code": result.ExitCode,
	})
	if status == "failed" {
		s.evaluateFailureBudget(ctx, node.ID)
	}
	return nil
}

// evaluateFailureBudget pauses a ring when its failure rate exceeds the
// configured maximum. The check runs after a failed task so the rollout stops
// before the next batch is dispatched.
func (s *Store) evaluateFailureBudget(ctx context.Context, nodeID string) {
	var ringID string
	if err := s.pool.QueryRow(ctx, `
		SELECT COALESCE(ring_id,'') FROM nodes WHERE id = $1::uuid`, nodeID).Scan(&ringID); err != nil || ringID == "" {
		return
	}
	var threshold float64
	var state string
	if err := s.pool.QueryRow(ctx, `
		SELECT COALESCE(ro.state,'scheduled'), r.max_failure_percent_threshold::float8
		FROM patch_rings r LEFT JOIN ring_rollouts ro ON ro.ring_id = r.id
		WHERE r.id = $1`, ringID).Scan(&state, &threshold); err != nil || state != "in_progress" {
		return
	}
	var total, failures int
	if err := s.pool.QueryRow(ctx, `
		SELECT count(*)::int, count(*) FILTER (WHERE ap.status = 'failed')::int
		FROM available_patches ap JOIN nodes n ON n.id = ap.node_id
		WHERE n.ring_id = $1 AND ap.status IN ('scheduled','installing','installed','failed')`,
		ringID).Scan(&total, &failures); err != nil {
		return
	}
	if !orchestrator.ShouldPause(threshold, failures, total) {
		return
	}
	reason := fmt.Sprintf("automatic pause: %d of %d tasks failed (budget %.1f%%)", failures, total, threshold)
	if _, err := s.pool.Exec(ctx, `
		UPDATE ring_rollouts SET state = 'paused', pause_reason = $2, updated_at = now()
		WHERE ring_id = $1 AND state = 'in_progress'`, ringID, reason); err != nil {
		return
	}
	_ = s.RecordAudit(ctx, "system", "system", "rings.auto_paused", "patch_ring", ringID, "",
		map[string]any{"failures": failures, "total": total, "threshold": threshold, "reason": reason})
}

// ---------------------------------------------------------------------------
// Patch actions and cache attachments
// ---------------------------------------------------------------------------

type PatchAction string

const (
	ActionApprove  PatchAction = "approve"
	ActionCache    PatchAction = "cache"
	ActionPush     PatchAction = "push"
	ActionRollback PatchAction = "rollback"
)

func (s *Store) ApplyPatchAction(ctx context.Context, nodeID string, action PatchAction, actor, ip string) (*model.PatchActionOutcome, error) {
	now := time.Now().UTC()
	outcome := &model.PatchActionOutcome{
		Action: string(action), NodeID: nodeID, WithinWindow: true,
	}
	var ringID, cron, state string
	err := s.pool.QueryRow(ctx, `
		SELECT COALESCE(n.ring_id,''), COALESCE(r.maintenance_window_cron,''),
		       COALESCE(ro.state,'scheduled')
		FROM nodes n
		LEFT JOIN patch_rings r ON r.id = n.ring_id
		LEFT JOIN ring_rollouts ro ON ro.ring_id = n.ring_id
		WHERE n.id = $1::uuid`, nodeID).Scan(&ringID, &cron, &state)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	var query string
	switch action {
	case ActionApprove:
		query = `UPDATE available_patches SET status = 'approved', updated_at = now()
		         WHERE node_id = $1::uuid AND status = 'pending'`
		outcome.Reason = "approved; cache the artifact before dispatch"
	case ActionCache:
		updated, err := s.AttachCachedArtifacts(ctx, nodeID)
		if err != nil {
			return nil, err
		}
		outcome.Updated = updated
		if updated == 0 {
			var ready int
			_ = s.pool.QueryRow(ctx, `
				SELECT count(*)::int FROM available_patches
				WHERE node_id = $1::uuid AND status = 'cached_ready'`, nodeID).Scan(&ready)
			if ready > 0 {
				outcome.Reason = fmt.Sprintf("%d patch(es) are already cached and ready to push", ready)
			} else {
				outcome.Reason = "no cached artifact matched these approved patches; upload the package and version under Local patch cache first"
			}
		} else {
			outcome.Reason = "cached artifact attached; the patch is ready to push"
		}
	case ActionPush:
		gate := orchestrator.EvaluatePush(state, cron, now)
		outcome.WithinWindow = gate.WithinWindow
		if !gate.WithinWindow && !gate.NextOpening.IsZero() {
			next := gate.NextOpening
			outcome.NextWindow = &next
			outcome.Queued = true
		}
		if !gate.Allowed {
			outcome.Blocked = true
			outcome.Reason = gate.Reason
			return outcome, nil
		}
		query = `UPDATE available_patches p SET status = 'scheduled', updated_at = now()
		         WHERE p.node_id = $1::uuid AND p.status IN ('approved','cached_ready')
		           AND p.patch_cache_id IS NOT NULL
		           AND EXISTS (SELECT 1 FROM patch_cache c
		                       WHERE c.id = p.patch_cache_id AND c.download_status = 'cached')`
		if outcome.Queued {
			outcome.Reason = gate.Reason
		} else {
			outcome.Reason = "install tasks released to the agent"
		}
	case ActionRollback:
		updated, err := s.queueRollback(ctx, nodeID)
		if err != nil {
			return nil, err
		}
		outcome.Updated = updated
		if updated == 0 {
			outcome.Reason = "no installed or scheduled patches were available to roll back"
		} else {
			outcome.Reason = "rollback tasks queued; each agent reports the package manager or wusa result"
		}
	default:
		return nil, fmt.Errorf("unknown patch action %q", action)
	}
	if action == ActionApprove || action == ActionPush {
		tag, err := s.pool.Exec(ctx, query, nodeID)
		if err != nil {
			return nil, err
		}
		outcome.Updated = int(tag.RowsAffected())
		if action == ActionPush && outcome.Updated == 0 {
			outcome.Reason = "cache each approved patch before dispatching it"
		}
	}
	if outcome.Updated > 0 {
		if action == ActionPush && !outcome.Blocked {
			if err := s.ensureTasks(ctx, nodeID, now); err != nil {
				return nil, err
			}
		}
		if err := s.RecordAudit(ctx, actor, "user", "patches."+string(action), "node", nodeID, ip,
			map[string]any{"updated": outcome.Updated, "queued": outcome.Queued,
				"within_window": outcome.WithinWindow, "reason": outcome.Reason}); err != nil {
			return nil, err
		}
	}
	return outcome, nil
}

// AttachCachedArtifacts matches approved patches with a local cache object by
// advisory id or exact package/version. An uploaded artifact therefore becomes
// pushable without a manual database edit, and a missing artifact leaves the
// patch approved instead of silently parking it in "caching" forever.
func (s *Store) AttachCachedArtifacts(ctx context.Context, nodeID string) (int, error) {
	tag, err := s.pool.Exec(ctx, `
		UPDATE available_patches p
		SET patch_cache_id = match.cache_id, status = 'cached_ready', updated_at = now()
		FROM (
			SELECT p.id AS patch_id,
			       (SELECT c.id FROM patch_cache c
			        WHERE c.download_status = 'cached'
			          AND (
			            (COALESCE(c.advisory_or_kb_id,'') <> ''
			             AND c.advisory_or_kb_id = p.advisory_id)
			            OR (lower(c.package_name) = lower(p.package_name)
			                AND c.version = p.target_version)
			          )
			        ORDER BY (c.advisory_or_kb_id = p.advisory_id) DESC NULLS LAST,
			                 c.cached_at DESC NULLS LAST
			        LIMIT 1) AS cache_id
			FROM available_patches p
			WHERE p.node_id = $1::uuid
			  AND p.status IN ('approved','caching')
		) AS match
		WHERE p.id = match.patch_id AND match.cache_id IS NOT NULL`, nodeID)
	if err != nil {
		return 0, err
	}
	return int(tag.RowsAffected()), nil
}

// AttachUploadedCache links a verified cache object to matching patch requests.
// An explicit patch_id wins; otherwise exact advisory or package/version matches
// are attached across nodes with the same OS family.
func (s *Store) AttachUploadedCache(ctx context.Context, cacheID, patchID, osType, packageName, version, advisory string) (int, error) {
	if strings.TrimSpace(patchID) != "" {
		tag, err := s.pool.Exec(ctx, `
			UPDATE available_patches SET patch_cache_id = $2::uuid,
			       status = CASE WHEN status = 'pending' THEN status ELSE 'cached_ready' END,
			       updated_at = now()
			WHERE id = $1::uuid AND status IN ('pending','approved','caching')`,
			patchID, cacheID)
		if err != nil {
			return 0, err
		}
		return int(tag.RowsAffected()), nil
	}
	tag, err := s.pool.Exec(ctx, `
		UPDATE available_patches p
		SET patch_cache_id = $1::uuid,
		    status = CASE WHEN p.status = 'pending' THEN p.status ELSE 'cached_ready' END,
		    updated_at = now()
		WHERE p.status IN ('pending','approved','caching')
		  AND (
		    (COALESCE($5,'') <> '' AND p.advisory_id = $5)
		    OR (lower(p.package_name) = lower($3) AND p.target_version = $4)
		  )
		  AND EXISTS (
		    SELECT 1 FROM nodes n
		    WHERE n.id = p.node_id AND ($2 = 'any' OR n.os_type = $2)
		  )`, cacheID, osType, packageName, version, advisory)
	if err != nil {
		return 0, err
	}
	return int(tag.RowsAffected()), nil
}

// queueRollback cancels queued installs, reverses schedules immediately and
// creates one ROLLBACK_PATCH task per installed package. The patch is marked
// rolled_back only when the agent reports success.
func (s *Store) queueRollback(ctx context.Context, nodeID string) (int, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx)

	if _, err := tx.Exec(ctx, `
		UPDATE agent_tasks SET status = 'cancelled', updated_at = now()
		WHERE node_id = $1::uuid AND status IN ('pending','running')
		  AND patch_id IN (SELECT id FROM available_patches
		                   WHERE node_id = $1::uuid AND status IN ('installed','scheduled'))`,
		nodeID); err != nil {
		return 0, err
	}
	scheduled, err := tx.Exec(ctx, `
		UPDATE available_patches SET status = 'rolled_back', updated_at = now()
		WHERE node_id = $1::uuid AND status = 'scheduled'`, nodeID)
	if err != nil {
		return 0, err
	}
	rows, err := tx.Query(ctx, `
		UPDATE available_patches SET status = 'installing', updated_at = now()
		WHERE node_id = $1::uuid AND status = 'installed'
		RETURNING id::text`, nodeID)
	if err != nil {
		return 0, err
	}
	ids := []string{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return 0, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	for _, id := range ids {
		if _, err := tx.Exec(ctx, `
			INSERT INTO agent_tasks (node_id, patch_id, kind, available_at)
			VALUES ($1::uuid, $2::uuid, 'ROLLBACK_PATCH', now())`, nodeID, id); err != nil {
			return 0, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, err
	}
	return int(scheduled.RowsAffected()) + len(ids), nil
}

func (s *Store) UpsertCachedPatch(ctx context.Context, item model.PatchCache) (string, error) {
	var id string
	err := s.pool.QueryRow(ctx, `
		INSERT INTO patch_cache (os_type, package_name, version, advisory_or_kb_id, minio_object_key,
		                         sha256_hash, file_size_bytes, download_status, cached_at, last_accessed_at)
		VALUES ($1, $2, $3, NULLIF($4,''), $5, $6, $7, 'cached', now(), now())
		ON CONFLICT (os_type, package_name, version, advisory_or_kb_id) DO UPDATE SET
			minio_object_key = EXCLUDED.minio_object_key,
			sha256_hash = EXCLUDED.sha256_hash,
			file_size_bytes = EXCLUDED.file_size_bytes,
			download_status = 'cached',
			cached_at = now()
		RETURNING id::text`,
		item.OSType, item.PackageName, item.Version, item.AdvisoryOrKBID, item.MinioObjectKey,
		item.SHA256Hash, item.FileSizeBytes).Scan(&id)
	if err != nil {
		return "", err
	}
	if item.ID != "" {
		_, _ = s.pool.Exec(ctx, `UPDATE available_patches SET patch_cache_id = $2::uuid, updated_at = now() WHERE id = $1::uuid`, item.ID, id)
	}
	return id, nil
}

func (s *Store) PatchCacheForDownload(ctx context.Context, cacheID string, nodeID string) (*model.PatchCache, error) {
	var item model.PatchCache
	err := s.pool.QueryRow(ctx, `
		SELECT c.id::text, c.os_type, c.package_name, c.version, COALESCE(c.advisory_or_kb_id,''),
		       c.minio_object_key, c.sha256_hash, c.file_size_bytes, c.download_status,
		       c.last_accessed_at, c.cached_at, c.created_at
		FROM patch_cache c
		WHERE c.id = $1::uuid AND c.download_status = 'cached'
		  AND EXISTS (SELECT 1 FROM available_patches p WHERE p.patch_cache_id = c.id AND p.node_id = $2::uuid)`,
		cacheID, nodeID).Scan(&item.ID, &item.OSType, &item.PackageName, &item.Version,
		&item.AdvisoryOrKBID, &item.MinioObjectKey, &item.SHA256Hash, &item.FileSizeBytes,
		&item.DownloadStatus, &item.LastAccessedAt, &item.CachedAt, &item.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	_, _ = s.pool.Exec(ctx, `UPDATE patch_cache SET last_accessed_at = now() WHERE id = $1::uuid`, cacheID)
	return &item, nil
}

// NodeSecretHash is used by tests and diagnostics without exposing the secret.
func NodeSecretHash(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

func jsonOrEmpty(raw []byte) json.RawMessage {
	if len(raw) == 0 {
		return json.RawMessage(`[]`)
	}
	return json.RawMessage(raw)
}
