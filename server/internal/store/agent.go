package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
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

type rebootEvidence struct {
	previousBootID  string
	bootID          string
	previousKernel  string
	kernel          string
	previousPending bool
	pending         bool
}

// SaveInventory replaces the SBOM and hardening snapshot for one enrolled
// node, then recomputes its CVE findings against the local feed catalog.
func (s *Store) SaveInventory(ctx context.Context, secret string, req model.InventoryRequest) (int, int, int, error) {
	node, err := s.NodeForSecret(ctx, secret)
	if err != nil {
		return 0, 0, 0, err
	}
	if req.NodeID != "" && req.NodeID != node.ID {
		return 0, 0, 0, ErrUnauthorized
	}
	if len(req.Apps) > 5000 {
		return 0, 0, 0, fmt.Errorf("inventory is limited to 5000 packages")
	}
	if len(req.Checks) > 300 {
		return 0, 0, 0, fmt.Errorf("inventory is limited to 300 checks")
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, 0, 0, err
	}
	defer tx.Rollback(ctx)

	var bootEvent *rebootEvidence
	if host := req.OS; host != nil {
		status := ""
		if host.PendingReboot {
			status = "reboot_required"
		}
		var prevBootID, prevKernel string
		var prevPending bool
		if err := tx.QueryRow(ctx, `SELECT COALESCE(boot_id,''), COALESCE(kernel_version,''), pending_reboot
			FROM nodes WHERE id = $1::uuid FOR UPDATE`, node.ID).Scan(&prevBootID, &prevKernel, &prevPending); err != nil {
			return 0, 0, 0, err
		}
		newBootID := strings.TrimSpace(host.BootID)
		if newBootID != "" && prevBootID != "" && newBootID != prevBootID {
			bootEvent = &rebootEvidence{
				previousBootID: prevBootID, bootID: newBootID,
				previousKernel: prevKernel, kernel: host.KernelVersion,
				previousPending: prevPending, pending: host.PendingReboot,
			}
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
				agent_privilege = COALESCE(NULLIF($16,''), agent_privilege),
				virtualization = COALESCE(NULLIF($17,''), virtualization),
				snapshot_providers = $19::text[],
				kernel_before = CASE WHEN $18 <> '' AND boot_id <> '' AND boot_id <> $18 THEN kernel_version ELSE kernel_before END,
				rebooted_at = CASE WHEN $18 <> '' AND boot_id <> '' AND boot_id <> $18 THEN now() ELSE rebooted_at END,
				boot_id = CASE WHEN $18 <> '' THEN $18 ELSE boot_id END,
				network_mode = CASE WHEN $13 = '' THEN network_mode ELSE $13 END,
				pending_reboot = $14,
				pending_reboot_since = CASE WHEN $14 AND NOT pending_reboot THEN now()
				                             WHEN $14 THEN pending_reboot_since ELSE NULL END,
				reboot_deferrals = CASE WHEN $14 THEN reboot_deferrals ELSE 0 END,
				reboot_deferred_until = CASE WHEN $14 THEN reboot_deferred_until ELSE NULL END,
				reboot_overdue_notified_at = CASE WHEN $14 THEN reboot_overdue_notified_at ELSE NULL END,
				status = CASE WHEN $15 = '' THEN 'online' ELSE $15 END,
				last_seen = now(), updated_at = now()
			WHERE id = $1::uuid`,
			node.ID, host.FQDN, host.ADOU, normaliseOSType(host.OSType), host.OSVersion,
			host.OSBuild, host.OSEcosystem, host.KernelVersion, host.Arch, host.IPAddress,
			host.MACAddress, host.AgentVersion, normaliseNetworkMode(host.NetworkMode),
			host.PendingReboot, status, host.AgentPrivilege, strings.ToLower(strings.TrimSpace(host.Virtualization)),
			newBootID, normaliseSnapshotProviders(host.SnapshotProviders)); err != nil {
			return 0, 0, 0, err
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
			return 0, 0, 0, err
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
		return 0, 0, 0, err
	}
	if _, err := tx.Exec(ctx, `
		DELETE FROM installed_apps
		WHERE node_id = $1::uuid
		  AND (lower(name) || chr(31) || version || chr(31) || lower(COALESCE(source_manager,'')))
		      <> ALL($2::text[])`, node.ID, appKeys); err != nil {
		return 0, 0, 0, err
	}

	if _, err := tx.Exec(ctx, `DELETE FROM compliance_checks WHERE node_id = $1::uuid`, node.ID); err != nil {
		return 0, 0, 0, err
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
			return 0, 0, 0, err
		}
		insertedChecks++
	}

	// Older agents only exposed the package-manager output inside the
	// pending_updates hardening check. Parse that evidence too, so an endpoint
	// running an older binary still shows real updates after the server upgrade.
	updates := append([]model.InventoryUpdate{}, req.Updates...)
	if req.UpdatesComplete == nil {
		// Legacy agents did not distinguish "no updates" from "update query
		// failed"; keep parsing their hardening evidence as before.
		updates = append(updates, updatesFromChecks(req.Checks)...)
	} else if *req.UpdatesComplete {
		if len(updates) == 0 {
			updates = append(updates, updatesFromChecks(req.Checks)...)
		}
	} else {
		// Package manager failed this scan; do not reconcile stale rows from
		// an incomplete empty list.
		updates = nil
	}
	allowCleanup := req.UpdatesComplete == nil || *req.UpdatesComplete
	allowScheduledCleanup := req.UpdatesComplete != nil && *req.UpdatesComplete
	insertedUpdates, err := s.syncAvailableUpdates(ctx, tx, node.ID, updates, allowCleanup, allowScheduledCleanup)
	if err != nil {
		return 0, 0, 0, err
	}

	if err := tx.Commit(ctx); err != nil {
		return 0, 0, 0, err
	}
	_ = s.RecordAudit(ctx, node.ID, "system", "agent.inventory_updated", "node", node.ID, "", map[string]any{
		"apps": insertedApps, "checks": insertedChecks, "updates": insertedUpdates,
	})
	if bootEvent != nil {
		_ = s.RecordAudit(ctx, node.ID, "system", "node.reboot_completed", "node", node.ID, "", map[string]any{
			"hostname": node.Hostname, "previous_boot_id": bootEvent.previousBootID,
			"boot_id": bootEvent.bootID, "kernel_before": bootEvent.previousKernel,
			"kernel_version": bootEvent.kernel, "kernel_changed": bootEvent.previousKernel != bootEvent.kernel,
			"previous_pending_reboot": bootEvent.previousPending, "pending_reboot": bootEvent.pending,
			"rebooted_at": time.Now().UTC(),
		})
	}
	matched, err := s.MatchVulnerabilities(ctx, node.ID)
	if err != nil {
		return insertedApps, insertedChecks, insertedUpdates, nil
	}
	// Refresh third-party catalogue patches from the new installed-apps snapshot.
	_, _ = s.SyncAppPatchesForNode(ctx, node.ID)
	return insertedApps + matched*0, insertedChecks, insertedUpdates, nil
}

var pendingUpdateEvidenceLine = regexp.MustCompile(`^(\S+)\s+(\S+)\s+->\s+(\S+)$`)

// updatesFromChecks recovers pacman/checkupdates upgrades from the evidence
// string an older agent already sends. It is a compatibility path, not the
// primary source: new agents send a structured updates array.
func updatesFromChecks(checks []model.ComplianceCheck) []model.InventoryUpdate {
	updates := []model.InventoryUpdate{}
	for _, check := range checks {
		if check.CheckID != "pending_updates" || check.Status == "pass" {
			continue
		}
		for _, line := range strings.Split(check.Evidence, "\n") {
			match := pendingUpdateEvidenceLine.FindStringSubmatch(strings.TrimSpace(line))
			if match == nil {
				continue
			}
			updates = append(updates, model.InventoryUpdate{
				PackageName: match[1], CurrentVersion: match[2], TargetVersion: match[3],
				Severity: "medium", AdvisoryID: "OS-UPDATE:pacman", IsSecurity: false,
				SourceManager: "pacman",
			})
		}
	}
	return updates
}

// BackfillSystemUpdates populates missing patches from the pending_updates
// evidence already stored for endpoints whose agent predates the structured
// update payload. It runs once at server start so an operator does not have to
// wait for the next six-hour inventory after upgrading the server.
func (s *Store) BackfillSystemUpdates(ctx context.Context) (int, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT node_id::text, check_id, category, title, status, evidence,
		       COALESCE(remediation_hint,'')
		FROM compliance_checks
		WHERE check_id = 'pending_updates' AND status = 'fail'`)
	if err != nil {
		return 0, err
	}
	byNode := map[string][]model.ComplianceCheck{}
	for rows.Next() {
		var nodeID string
		var check model.ComplianceCheck
		if err := rows.Scan(&nodeID, &check.CheckID, &check.Category, &check.Title,
			&check.Status, &check.Evidence, &check.RemediationHint); err != nil {
			rows.Close()
			return 0, err
		}
		byNode[nodeID] = append(byNode[nodeID], check)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	if len(byNode) == 0 {
		return 0, nil
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx)
	total := 0
	for nodeID, checks := range byNode {
		inserted, err := s.syncAvailableUpdates(ctx, tx, nodeID, updatesFromChecks(checks), true, false)
		if err != nil {
			return 0, err
		}
		total += inserted
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, err
	}
	if total > 0 {
		_ = s.RecordAudit(ctx, "system", "system", "patches.backfilled", "fleet", "", "",
			map[string]any{"inserted": total, "nodes": len(byNode)})
	}
	return total, nil
}

// normaliseVersion mirrors the agent's comparison clean-up: trim epoch markers
// that package managers add to otherwise identical versions.
func normaliseVersion(value string) string {
	value = strings.TrimSpace(value)
	value = strings.TrimPrefix(value, "(none):")
	value = strings.TrimPrefix(value, "0:")
	return value
}

func normaliseUpdateAdvisory(update model.InventoryUpdate) string {
	advisory := strings.TrimSpace(update.AdvisoryID)
	if strings.HasPrefix(strings.ToUpper(advisory), "OS-UPDATE") {
		return truncate(advisory, 120)
	}
	source := strings.TrimSpace(update.SourceManager)
	if source == "" {
		source = "os"
	}
	return truncate("OS-UPDATE:"+source, 120)
}

func normaliseUpdateSeverity(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "critical", "high", "low":
		return strings.ToLower(strings.TrimSpace(value))
	default:
		return "medium"
	}
}

// syncAvailableUpdates reconciles the endpoint's current update list with its
// pending patch rows. A row that was installed or rolled back stays as history;
// a pending row for an update that no longer exists (for example after a manual
// upgrade) is removed. Scheduled or running work is never deleted.
func (s *Store) syncAvailableUpdates(ctx context.Context, tx pgx.Tx, nodeID string, updates []model.InventoryUpdate, allowCleanup, allowScheduledCleanup bool) (int, error) {
	if len(updates) > 500 {
		updates = updates[:500]
	}
	// Versions currently installed on the endpoint (already saved above).
	// An update whose target version is already installed is not missing and
	// must never be tracked as pending, even if an older agent still reports it.
	installedVersions := map[string]map[string]struct{}{}
	if rows, err := tx.Query(ctx, `SELECT lower(name), version FROM installed_apps WHERE node_id = $1::uuid`, nodeID); err == nil {
		for rows.Next() {
			var name, version string
			if rows.Scan(&name, &version) == nil {
				if installedVersions[name] == nil {
					installedVersions[name] = map[string]struct{}{}
				}
				installedVersions[name][normaliseVersion(version)] = struct{}{}
			}
		}
		rows.Close()
	}
	seen := map[string]struct{}{}
	keys := []string{}
	inserted := 0
	for _, update := range updates {
		name := strings.TrimSpace(update.PackageName)
		target := strings.TrimSpace(update.TargetVersion)
		if name == "" || target == "" || len(name) > 300 || len(target) > 120 {
			continue
		}
		if versions, ok := installedVersions[strings.ToLower(name)]; ok {
			if _, already := versions[normaliseVersion(target)]; already {
				// The package is already at (or reports) this exact target;
				// omit it from keys so any stale pending/scheduled row for this
				// package+target is cleaned up below instead of recreated.
				continue
			}
		}
		key := strings.ToLower(name) + "\x1f" + target
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		keys = append(keys, key)
		advisory := normaliseUpdateAdvisory(update)
		severity := normaliseUpdateSeverity(update.Severity)
		current := strings.TrimSpace(update.CurrentVersion)
		if len(current) > 120 {
			current = current[:120]
		}
		if _, err := tx.Exec(ctx, `
			UPDATE available_patches
			SET severity = $5, is_security = $6,
			    current_version = COALESCE(NULLIF($4,''), current_version), updated_at = now()
			WHERE node_id = $1::uuid AND lower(package_name) = lower($2)
			  AND COALESCE(target_version,'') = $3 AND advisory_id = $7
			  AND status IN ('pending','approved','caching')`,
			nodeID, name, target, current, severity, update.IsSecurity, advisory); err != nil {
			return 0, err
		}
		tag, err := tx.Exec(ctx, `
			INSERT INTO available_patches (
				node_id, package_name, current_version, target_version, severity,
				advisory_id, is_security, status
			)
			SELECT $1::uuid, $2, NULLIF($4,''), $3, $5, $7, $6, 'pending'
			WHERE NOT EXISTS (
				SELECT 1 FROM available_patches p
				WHERE p.node_id = $1::uuid AND lower(p.package_name) = lower($2)
				  AND COALESCE(p.target_version,'') = $3 AND p.advisory_id = $7
			)`, nodeID, name, target, current, severity, update.IsSecurity, advisory)
		if err != nil {
			return 0, err
		}
		inserted += int(tag.RowsAffected())
	}
	if keys == nil {
		keys = []string{}
	}
	if allowCleanup {
		if allowScheduledCleanup {
			// A queued OS update that is no longer offered by the endpoint's own
			// package manager has been upgraded already (often as a dependency
			// of a previous task) or superseded by a newer target. Cancel its
			// pending task so agents never run a no-op install. Patches with a
			// running/claimed task are left alone.
			if _, err := tx.Exec(ctx, `
				UPDATE agent_tasks t
				SET status = 'cancelled', finished_at = now(), updated_at = now(),
				    output = CASE WHEN COALESCE(t.output, '') = ''
				        THEN 'Cancelled: latest inventory shows this update is already installed or superseded.'
				        ELSE t.output END
				WHERE t.status = 'pending'
				  AND t.patch_id IN (
				    SELECT p.id FROM available_patches p
				    WHERE p.node_id = $1::uuid
				      AND upper(COALESCE(p.advisory_id,'')) LIKE 'OS-UPDATE:%'
				      AND p.status = 'scheduled'
				      AND NOT ((lower(p.package_name) || chr(31) || COALESCE(p.target_version,'')) = ANY($2::text[]))
				      AND NOT EXISTS (
				        SELECT 1 FROM agent_tasks running
				        WHERE running.patch_id = p.id AND running.status IN ('running','claimed')
				      )
				  )`, nodeID, keys); err != nil {
				return 0, err
			}
		}
		deleteStatuses := "('pending','approved','caching','cached_ready')"
		if allowScheduledCleanup {
			deleteStatuses = "('pending','approved','caching','cached_ready','scheduled')"
		}
		if _, err := tx.Exec(ctx, `
			DELETE FROM available_patches p
			WHERE p.node_id = $1::uuid
			  AND upper(COALESCE(p.advisory_id,'')) LIKE 'OS-UPDATE:%'
			  AND p.status IN `+deleteStatuses+`
			  AND NOT ((lower(p.package_name) || chr(31) || COALESCE(p.target_version,'')) = ANY($2::text[]))
			  AND NOT EXISTS (
			    SELECT 1 FROM agent_tasks t
			    WHERE t.patch_id = p.id AND t.status IN ('pending','running','claimed')
			  )`, nodeID, keys); err != nil {
			return 0, err
		}
	}
	// The ring's auto-approve threshold is a real policy, not just a label:
	// as fresh inventory arrives, updates at or above the threshold are marked
	// approved. Approval is still not installation — the operator must cache
	// and push, and the ring's maintenance window still gates the task.
	if _, err := tx.Exec(ctx, `
		UPDATE available_patches p
		SET status = 'approved', updated_at = now()
		FROM nodes n
		JOIN patch_rings r ON r.id = n.ring_id
		WHERE p.node_id = $1::uuid
		  AND n.id = p.node_id
		  AND p.status = 'pending'
		  AND r.auto_approve_severity <> 'none'
		  AND CASE lower(p.severity)
		        WHEN 'critical' THEN 4 WHEN 'high' THEN 3
		        WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0
		      END >= CASE r.auto_approve_severity
		        WHEN 'critical' THEN 4 WHEN 'high' THEN 3
		        WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 5
		      END`, nodeID); err != nil {
		return 0, err
	}
	return inserted, nil
}

// MatchVulnerabilities compares the installed SBOM with the local CVE catalog.
// Only rows that actually carry version data may create a finding: 'imported'
// advisories with a fixed_version, matched on an exact CPE vendor+product and
// a real version comparison. KEV rows are exploitation context with no version
// data, so they never generate a finding here; OSV rows are recorded straight
// from an exact package@version query in the feed syncer.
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
		WHERE ia.node_id = $1::uuid
		  AND COALESCE(v.affected_cpe,'') <> ''
		  AND COALESCE(v.fixed_version,'') <> ''
		  AND v.source = 'imported'`, nodeID)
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
		WHERE node_id = $1::uuid AND status = 'open'
		  AND installed_app_id IS NOT NULL AND match_source = 'cpe-exact'`, nodeID)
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
			WHERE node_id = $1::uuid AND cve_id = $2 AND installed_app_id = $3::uuid AND status = 'open'
			  AND match_source = 'cpe-exact'`,
			nodeID, item[0], item[1]); err != nil {
			return 0, err
		}
	}

	inserted := 0
	for _, h := range hits {
		// Older inventory writes could leave a finding without its app link.
		// Attach it now so a later upgrade can remediate the finding. OSV
		// findings are owned by the feed syncer and must not be rewritten here.
		if _, err := tx.Exec(ctx, `
			UPDATE node_vulnerabilities SET installed_app_id = $3::uuid, status = 'open', remediated_at = NULL,
			       detected_at = CASE WHEN status = 'remediated' THEN now() ELSE detected_at END,
			       match_source = 'cpe-exact'
			WHERE node_id = $1::uuid AND cve_id = $2
			  AND match_source <> 'osv-version'
			  AND (status = 'remediated' OR (status = 'open' AND installed_app_id IS NULL))`,
			nodeID, h.cve, h.appID); err != nil {
			return inserted, err
		}
		tag, err := tx.Exec(ctx, `
			INSERT INTO node_vulnerabilities (node_id, cve_id, installed_app_id, status, match_source)
			SELECT $1::uuid, $2, $3::uuid, 'open', 'cpe-exact'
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

// cpeProductMatches reports whether an installed app is the exact product a
// CPE entry names. Substring matching is deliberately not used: "openssl"
// contains "nss", "kwindowsystem" contains "windows" and "tftp_hpa" contains
// "php", and each of those substring rules produced hundreds of false
// findings. The vendor must agree too, unless the advisory is vendor-less.
func cpeProductMatches(appName, appCPE, vulnCPE string) bool {
	appProduct := cpeProduct(appCPE)
	if appProduct == "" {
		name := appName
		if idx := strings.Index(name, ":"); idx > 0 {
			// A Debian-style "name:amd64" qualifier is not part of the product.
			name = name[:idx]
		}
		appProduct = normaliseName(name)
	}
	vulnProduct := cpeProduct(vulnCPE)
	if len(appProduct) < 3 || len(vulnProduct) < 3 {
		return false
	}
	if appProduct != vulnProduct {
		return false
	}
	vulnVendor := cpeVendor(vulnCPE)
	if vulnVendor == "" || vulnVendor == "*" {
		return true
	}
	// The agent synthesises a package's CPE as <name>:<name>, so a vendor that
	// equals the product is not real vendor evidence. Only a distinct vendor is
	// compared against the advisory's.
	appVendor := cpeVendor(appCPE)
	if appVendor == "" || appVendor == appProduct {
		return true
	}
	return appVendor == vulnVendor
}

func cpeVendor(cpe string) string {
	parts := strings.Split(cpe, ":")
	if len(parts) < 5 {
		return ""
	}
	return normaliseName(parts[3])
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

func (s *Store) ensureTasks(ctx context.Context, nodeID string, now time.Time, patchID string, runNow bool, windowJitter time.Duration) error {
	// Most polls have nothing to schedule. A cheap indexed EXISTS avoids the
	// ring lookup and INSERT...SELECT entirely for idle endpoints.
	var hasWork bool
	if err := s.pool.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM available_patches p
			LEFT JOIN patch_cache c ON c.id = p.patch_cache_id
			WHERE p.node_id = $1::uuid
			  AND p.status IN ('approved', 'cached_ready', 'scheduled')
			  AND ($2 = '' OR p.id = $2::uuid)
			  AND (
			    c.download_status = 'cached'
			    OR (p.status = 'scheduled'
			        AND upper(COALESCE(p.advisory_id,'')) LIKE 'OS-UPDATE:%')
			  )
		)`, nodeID, patchID).Scan(&hasWork); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return err
	}
	if !hasWork {
		return nil
	}
	var ringID, cron, state, timezone string
	err := s.pool.QueryRow(ctx, `
		SELECT COALESCE(n.ring_id,''), COALESCE(r.maintenance_window_cron,''),
		       COALESCE(ro.state,'scheduled'), COALESCE(r.timezone, 'local')
		FROM nodes n
		LEFT JOIN patch_rings r ON r.id = n.ring_id
		LEFT JOIN ring_rollouts ro ON ro.ring_id = n.ring_id
		WHERE n.id = $1::uuid`, nodeID).Scan(&ringID, &cron, &state, &timezone)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	loc, _ := orchestrator.ResolveLocation(timezone)
	gate := orchestrator.EvaluatePushIn(state, cron, now, loc)
	if runNow && gate.Allowed {
		gate.WithinWindow = true
		gate.NextOpening = time.Time{}
	}
	installAt := now
	allowInstall := true
	windowOffsetSeconds := int64(0)
	switch {
	case !gate.Allowed:
		allowInstall = false
	case !gate.WithinWindow:
		installAt = gate.NextOpening
		if windowJitter > 0 {
			windowOffsetSeconds = int64(windowJitter.Seconds())
		}
	}
	if ringID == "" {
		allowInstall = true
	}
	_, err = s.pool.Exec(ctx, `
		INSERT INTO agent_tasks (node_id, patch_id, kind, payload, available_at)
		SELECT p.node_id, p.id,
		       CASE WHEN p.status = 'scheduled' THEN 'INSTALL_PATCH' ELSE 'DOWNLOAD_PATCH' END,
		       (CASE WHEN COALESCE(p.recipe, '{}'::jsonb) <> '{}'::jsonb
		            THEN p.recipe || jsonb_build_object('package', p.package_name, 'version', COALESCE(p.target_version,''))
		            ELSE jsonb_build_object('package', p.package_name, 'version', COALESCE(p.target_version,'')) END)
		       || CASE WHEN p.status = 'scheduled' AND $6::text <> '' THEN
		            jsonb_build_object('probes', COALESCE((
		              SELECT jsonb_agg(jsonb_build_object(
		                'name', hp.name, 'kind', hp.kind, 'target', hp.target,
		                'expected', hp.expected, 'timeout_seconds', hp.timeout_s,
		                'retries', hp.retries)
		                ORDER BY hp.created_at, hp.name)
		              FROM health_probes hp
		              WHERE hp.ring_id = $6::text AND hp.enabled
		            ), '[]'::jsonb))
		          ELSE '{}'::jsonb END,
		       CASE WHEN p.status = 'scheduled' THEN
		            $2::timestamptz + make_interval(secs => CASE WHEN $5::bigint > 0
		              THEN MOD(ABS(hashtext($1::text)::bigint), $5::bigint) ELSE 0 END)
		            ELSE now() END
		FROM available_patches p
		LEFT JOIN patch_cache c ON c.id = p.patch_cache_id
		WHERE p.node_id = $1::uuid
		  AND p.status IN ('approved', 'cached_ready', 'scheduled')
		  AND ($3::boolean OR p.status <> 'scheduled')
		  AND ($4 = '' OR p.id = $4::uuid)
		  AND (
		    c.download_status = 'cached'
		    OR (p.status = 'scheduled'
		        AND upper(COALESCE(p.advisory_id,'')) LIKE 'OS-UPDATE:%')
		  )
		  AND NOT EXISTS (
		      SELECT 1 FROM agent_tasks t
		      WHERE t.patch_id = p.id AND t.status IN ('pending','claimed','running','succeeded')
		  )`, nodeID, installAt, allowInstall, patchID, windowOffsetSeconds, ringID)
	return err
}

func (s *Store) ListAgentTasks(ctx context.Context, secret, publicURL string, heartbeat, windowJitter time.Duration) ([]model.AgentTask, error) {
	node, err := s.NodeForSecret(ctx, secret)
	if err != nil {
		return nil, err
	}
	if err := s.ensureTasks(ctx, node.ID, time.Now().UTC(), "", false, windowJitter); err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `
		WITH claimed AS (
			UPDATE agent_tasks SET status = 'running', claimed_at = now()
			WHERE id IN (
				SELECT t.id
				FROM agent_tasks t
				JOIN nodes n ON n.id = t.node_id
				LEFT JOIN ring_rollouts ro ON ro.ring_id = n.ring_id
				LEFT JOIN patch_rings r ON r.id = n.ring_id
				WHERE t.node_id = $1::uuid AND t.status = 'pending' AND t.available_at <= now()
				  AND NOT (
				    t.kind IN ('INSTALL_PATCH', 'DOWNLOAD_PATCH')
				    AND COALESCE(ro.state, 'scheduled') IN ('paused', 'rolled_back', 'complete')
				  )
				  AND NOT (t.kind = 'REBOOT' AND COALESCE(r.reboot_policy, '') = 'never')
				ORDER BY t.created_at
				LIMIT 5
				FOR UPDATE OF t SKIP LOCKED
			)
			RETURNING *
		)
		SELECT t.id::text, COALESCE(t.patch_id::text,''), t.kind, t.status,
		       COALESCE(p.package_name,''), COALESCE(p.current_version,''),
		       COALESCE(p.target_version,''), COALESCE(p.advisory_id,''),
		       COALESCE(c.id::text,''), COALESCE(c.sha256_hash,''), COALESCE(c.file_size_bytes,0),
		       COALESCE(c.minio_object_key,''),
		       CASE WHEN t.payload = '{}'::jsonb THEN '' ELSE t.payload::text END,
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
		var objectKey, payload string
		if err := rows.Scan(&task.ID, &task.PatchID, &task.Kind, &task.Status, &task.PackageName,
			&task.CurrentVersion, &task.TargetVersion, &task.AdvisoryID, &task.CacheID, &task.SHA256, &task.FileSize,
			&objectKey, &payload, &task.CreatedAt, &task.ClaimedAt); err != nil {
			return nil, err
		}
		if payload != "" {
			task.Payload = json.RawMessage(payload)
		}
		if task.CacheID != "" {
			task.DownloadURL = strings.TrimRight(publicURL, "/") + "/api/v1/agents/patches/" + task.CacheID
			if idx := strings.LastIndex(objectKey, "/"); idx >= 0 {
				task.FileName = objectKey[idx+1:]
			} else {
				task.FileName = objectKey
			}
		}
		tasks = append(tasks, task)
	}
	return tasks, rows.Err()
}

// EnqueueAgentUpdate creates an UPDATE_AGENT task carrying one signed release
// manifest entry. If an update task for the node is already pending or running
// it returns that task id with alreadyQueued=true instead of duplicating it.
func (s *Store) EnqueueAgentUpdate(ctx context.Context, nodeID string, payload []byte, version, actor, ip string) (string, bool, error) {
	var existing string
	err := s.pool.QueryRow(ctx, `
		SELECT id::text FROM agent_tasks
		WHERE node_id = $1::uuid AND kind = 'UPDATE_AGENT'
		  AND status IN ('pending', 'claimed', 'running')
		ORDER BY created_at DESC LIMIT 1`, nodeID).Scan(&existing)
	if err == nil {
		return existing, true, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return "", false, err
	}
	var taskID string
	err = s.pool.QueryRow(ctx, `
		INSERT INTO agent_tasks (node_id, kind, payload, available_at)
		SELECT $1::uuid, 'UPDATE_AGENT', $2::jsonb, now()
		WHERE EXISTS (SELECT 1 FROM nodes WHERE id = $1::uuid)
		RETURNING id::text`, nodeID, string(payload)).Scan(&taskID)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", false, ErrNotFound
	}
	if err != nil {
		return "", false, err
	}
	_ = s.RecordAudit(ctx, nodeID, actor, "agent.update_queued", "agent_task", taskID, ip,
		map[string]any{"version": version})
	return taskID, false, nil
}

func (s *Store) CompleteTask(ctx context.Context, secret, taskID string, result model.TaskResultRequest) error {
	node, err := s.NodeForSecret(ctx, secret)
	if err != nil {
		return err
	}
	return s.completeTaskForNode(ctx, node, taskID, result)
}

// CompleteTaskForNode is CompleteTask for callers that already resolved the
// node id (the v2 sync result worker and the Redis secret cache).
func (s *Store) CompleteTaskForNode(ctx context.Context, nodeID, taskID string, result model.TaskResultRequest) error {
	var hostname string
	err := s.pool.QueryRow(ctx, `SELECT hostname FROM nodes WHERE id = $1::uuid`, nodeID).Scan(&hostname)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	return s.completeTaskForNode(ctx, &model.Node{ID: nodeID, Hostname: hostname}, taskID, result)
}

func (s *Store) completeTaskForNode(ctx context.Context, node *model.Node, taskID string, result model.TaskResultRequest) error {
	status := "succeeded"
	if result.Status != "succeeded" && result.Status != "downloaded" && result.Status != "installed" {
		status = "failed"
	}
	output := truncate(result.Output, 8000)
	var patchID, kind string
	err := s.pool.QueryRow(ctx, `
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
		s.emitAlert("patch.failed", "Patch failed on "+node.Hostname, map[string]any{
			"node_id": node.ID, "hostname": node.Hostname, "task_id": taskID,
			"kind": kind, "patch_id": patchID, "exit_code": result.ExitCode,
			"output": truncate(output, 400),
		})
		// Only patch rollout tasks count toward a ring's failure budget. A
		// failed reboot or agent update must never pause a rollout.
		if kind == "INSTALL_PATCH" || kind == "ROLLBACK_PATCH" || kind == "DOWNLOAD_PATCH" {
			s.evaluateFailureBudget(ctx, node.ID)
		}
	} else if kind == "INSTALL_PATCH" {
		s.maybeCompleteRing(ctx, node.ID)
	}
	return nil
}

// evaluateFailureBudget pauses a ring when its failure rate exceeds the
// configured maximum. The check runs after a failed patch task so the rollout
// stops before the next batch is dispatched. Failures are scoped to the
// current attempt (since the operator last resumed) and only count patches in
// the active rollout, not historical failures or unapproved pending updates.
func (s *Store) evaluateFailureBudget(ctx context.Context, nodeID string) {
	var ringID string
	if err := s.pool.QueryRow(ctx, `
		SELECT COALESCE(ring_id,'') FROM nodes WHERE id = $1::uuid`, nodeID).Scan(&ringID); err != nil || ringID == "" {
		return
	}
	var threshold float64
	var state, ringName string
	var attemptStart, failureBaseline time.Time
	if err := s.pool.QueryRow(ctx, `
		SELECT COALESCE(ro.state,'scheduled'), r.max_failure_percent_threshold::float8, r.name,
		       COALESCE(ro.attempt_started_at, ro.started_at, now()),
		       COALESCE(ro.failure_baseline_at, ro.started_at, now())
		FROM patch_rings r LEFT JOIN ring_rollouts ro ON ro.ring_id = r.id
		WHERE r.id = $1`, ringID).Scan(&state, &threshold, &ringName, &attemptStart, &failureBaseline); err != nil || state != "in_progress" {
		return
	}
	var total, failures int
	if err := s.pool.QueryRow(ctx, `
		SELECT count(*)::int,
		       count(*) FILTER (
		         WHERE p.status = 'failed' AND EXISTS (
		           SELECT 1 FROM agent_tasks t
		           WHERE t.patch_id = p.id
		             AND t.kind IN ('INSTALL_PATCH', 'ROLLBACK_PATCH', 'DOWNLOAD_PATCH')
		             AND t.status = 'failed'
		             AND t.finished_at >= $3
		         )
		       )::int
		FROM available_patches p JOIN nodes n ON n.id = p.node_id
		WHERE n.ring_id = $1 AND p.advisory_id <> 'OPENPATCH-SELFTEST'
		  AND p.status IN ('scheduled', 'installing', 'installed', 'failed')
		  AND (p.status IN ('scheduled', 'installing') OR p.updated_at >= $2)`,
		ringID, attemptStart, failureBaseline).Scan(&total, &failures); err != nil {
		return
	}
	if !orchestrator.ShouldPause(threshold, failures, total) {
		return
	}
	reason := fmt.Sprintf("automatic pause: %d of %d rollout patches failed (budget %.1f%%)", failures, total, threshold)
	tag, err := s.pool.Exec(ctx, `
		UPDATE ring_rollouts SET state = 'paused', pause_reason = $2, updated_at = now()
		WHERE ring_id = $1 AND state = 'in_progress'`, ringID, reason)
	if err != nil || tag.RowsAffected() == 0 {
		return
	}
	_ = s.RecordAudit(ctx, "system", "system", "rings.auto_paused", "patch_ring", ringID, "",
		map[string]any{"failures": failures, "total": total, "threshold": threshold, "reason": reason})
	s.emitAlert("rollout.paused", "Rollout paused: "+ringName, map[string]any{
		"ring_id": ringID, "ring": ringName, "failures": failures, "total": total,
		"failure_budget_percent": threshold, "reason": reason,
	})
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
	ActionIgnore   PatchAction = "ignore"
)

// ApplyPatchAction applies one operator action to a node. patchID limits the
// action to a single patch; runNow overrides the maintenance window for an
// explicitly confirmed immediate dispatch.
func (s *Store) ApplyPatchAction(ctx context.Context, nodeID string, action PatchAction, patchID string, runNow bool, windowJitter time.Duration, actor, ip string) (*model.PatchActionOutcome, error) {
	now := time.Now().UTC()
	outcome := &model.PatchActionOutcome{
		Action: string(action), NodeID: nodeID, WithinWindow: true,
	}
	var ringID, cron, state, timezone string
	err := s.pool.QueryRow(ctx, `
		SELECT COALESCE(n.ring_id,''), COALESCE(r.maintenance_window_cron,''),
		       COALESCE(ro.state,'scheduled'), COALESCE(r.timezone, 'local')
		FROM nodes n
		LEFT JOIN patch_rings r ON r.id = n.ring_id
		LEFT JOIN ring_rollouts ro ON ro.ring_id = n.ring_id
		WHERE n.id = $1::uuid`, nodeID).Scan(&ringID, &cron, &state, &timezone)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	loc, _ := orchestrator.ResolveLocation(timezone)
	var query string
	switch action {
	case ActionApprove:
		query = `UPDATE available_patches SET status = 'approved', updated_at = now()
		         WHERE node_id = $1::uuid AND status = 'pending'
		           AND ($2 = '' OR id = $2::uuid)`
		outcome.Reason = "approved; cache the artifact before dispatch"
	case ActionCache:
		updated, err := s.AttachCachedArtifacts(ctx, nodeID, patchID)
		if err != nil {
			return nil, err
		}
		outcome.Updated = updated
		if updated == 0 {
			var ready int
			_ = s.pool.QueryRow(ctx, `
				SELECT count(*)::int FROM available_patches
				WHERE node_id = $1::uuid AND status = 'cached_ready'
				  AND ($2 = '' OR id = $2::uuid)`, nodeID, patchID).Scan(&ready)
			if ready > 0 {
				outcome.Reason = fmt.Sprintf("%d patch(es) are already cached and ready to push", ready)
			} else {
				outcome.Reason = "no cached artifact matched these approved patches; upload the package and version under Local patch cache first"
			}
		} else {
			outcome.Reason = "cached artifact attached; the patch is ready to push"
		}
	case ActionPush:
		gate := orchestrator.EvaluatePushIn(state, cron, now, loc)
		if runNow && gate.Allowed {
			gate.WithinWindow = true
			gate.NextOpening = time.Time{}
			gate.Reason = "maintenance window overridden by the operator for an immediate dispatch"
		}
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
		// Installer-backed patches need a verified cache object before they can
		// be dispatched. System updates are different: the endpoint's own
		// package manager fetches them, so a selected update can be pushed with
		// no uploaded artifact.
		query = `UPDATE available_patches p SET status = 'scheduled', updated_at = now()
		         WHERE p.node_id = $1::uuid
		           AND ($2 = '' OR p.id = $2::uuid)
		           AND (
		             (p.status IN ('approved','cached_ready','failed')
		              AND p.patch_cache_id IS NOT NULL
		              AND EXISTS (SELECT 1 FROM patch_cache c
		                          WHERE c.id = p.patch_cache_id AND c.download_status = 'cached'))
		             OR (p.status IN ('pending','approved','failed')
		                 AND upper(COALESCE(p.advisory_id,'')) LIKE 'OS-UPDATE:%')
		           )`
		if outcome.Queued {
			outcome.Reason = gate.Reason
		} else if runNow {
			outcome.Reason = gate.Reason
		} else {
			outcome.Reason = "install tasks released to the agent"
		}
	case ActionRollback:
		updated, err := s.queueRollback(ctx, nodeID, patchID)
		if err != nil {
			return nil, err
		}
		outcome.Updated = updated
		if updated == 0 {
			outcome.Reason = "no installed or scheduled patches were available to roll back"
		} else {
			outcome.Reason = "rollback tasks queued; each agent reports the package manager or wusa result"
		}
	case ActionIgnore:
		query = `UPDATE available_patches SET status = 'ignored', error_log = COALESCE(error_log,''), updated_at = now()
		         WHERE node_id = $1::uuid AND status = 'failed'
		           AND ($2 = '' OR id = $2::uuid)`
		outcome.Reason = "failed patch marked as ignored (kept for audit, removed from failed rollout stats)"
	default:
		return nil, fmt.Errorf("unknown patch action %q", action)
	}
	if action == ActionApprove || action == ActionPush || action == ActionIgnore {
		tag, err := s.pool.Exec(ctx, query, nodeID, patchID)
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
			if err := s.ensureTasks(ctx, nodeID, now, patchID, runNow, windowJitter); err != nil {
				return nil, err
			}
			// A push is the start of a live rollout. Without this transition a
			// ring with work queued still looked "scheduled" in the console.
			if err := s.startRingRollout(ctx, ringID); err != nil {
				return nil, err
			}
		}
		if err := s.RecordAudit(ctx, actor, "user", "patches."+string(action), "node", nodeID, ip,
			map[string]any{"updated": outcome.Updated, "queued": outcome.Queued,
				"within_window": outcome.WithinWindow, "reason": outcome.Reason,
				"patch_id": patchID, "run_now": runNow}); err != nil {
			return nil, err
		}
	}
	return outcome, nil
}

// AttachCachedArtifacts matches approved patches with a local cache object by
// advisory id or exact package/version. An uploaded artifact therefore becomes
// pushable without a manual database edit, and a missing artifact leaves the
// patch approved instead of silently parking it in "caching" forever.
func (s *Store) AttachCachedArtifacts(ctx context.Context, nodeID, patchID string) (int, error) {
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
			  AND ($2 = '' OR p.id = $2::uuid)
		) AS match
		WHERE p.id = match.patch_id AND match.cache_id IS NOT NULL`, nodeID, patchID)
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
func (s *Store) queueRollback(ctx context.Context, nodeID, patchID string) (int, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx)

	if _, err := tx.Exec(ctx, `
		UPDATE agent_tasks SET status = 'cancelled', updated_at = now()
		WHERE node_id = $1::uuid AND status IN ('pending','running')
		  AND patch_id IN (SELECT id FROM available_patches
		                   WHERE node_id = $1::uuid AND status IN ('installed','scheduled')
		                     AND ($2 = '' OR id = $2::uuid))`,
		nodeID, patchID); err != nil {
		return 0, err
	}
	scheduled, err := tx.Exec(ctx, `
		UPDATE available_patches SET status = 'rolled_back', updated_at = now()
		WHERE node_id = $1::uuid AND status = 'scheduled'
		  AND ($2 = '' OR id = $2::uuid)`, nodeID, patchID)
	if err != nil {
		return 0, err
	}
	rows, err := tx.Query(ctx, `
		UPDATE available_patches SET status = 'installing', updated_at = now()
		WHERE node_id = $1::uuid AND status = 'installed'
		  AND ($2 = '' OR id = $2::uuid)
		RETURNING id::text`, nodeID, patchID)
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
			INSERT INTO agent_tasks (node_id, patch_id, kind, payload, available_at)
			SELECT $1::uuid, p.id, 'ROLLBACK_PATCH',
			       CASE WHEN COALESCE(p.recipe, '{}'::jsonb) <> '{}'::jsonb
			            THEN p.recipe || jsonb_build_object('package', p.package_name, 'version', COALESCE(p.target_version,''))
			            ELSE '{}'::jsonb END,
			       now()
			FROM available_patches p WHERE p.id = $2::uuid`, nodeID, id); err != nil {
			return 0, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, err
	}
	return int(scheduled.RowsAffected()) + len(ids), nil
}

const (
	PipelineTestPackage  = "openpatch-pipeline-test"
	PipelineTestAdvisory = "OPENPATCH-SELFTEST"
)

// CreatePipelineTestPatch records a harmless self-test package for one node.
// The artifact is already in the local cache, so the operator can exercise the
// real approve/cache/push/download/execute/report path without touching a
// system package. It is deliberately marked as a non-security test.
func (s *Store) CreatePipelineTestPatch(ctx context.Context, nodeID, version, cacheID, sha256 string, size int64) (string, error) {
	var id string
	err := s.pool.QueryRow(ctx, `
		INSERT INTO available_patches (
			node_id, patch_cache_id, package_name, current_version, target_version,
			severity, advisory_id, is_security, status
		) VALUES ($1::uuid, $2::uuid, $3, 'not installed', $4, 'low', $5, false, 'cached_ready')
		RETURNING id::text`,
		nodeID, cacheID, PipelineTestPackage, version, PipelineTestAdvisory).Scan(&id)
	return id, err
}

// LatestInstalledPipelineTest returns the newest successful self-test patch so
// a rollback request can target exactly that artifact.
func (s *Store) LatestInstalledPipelineTest(ctx context.Context, nodeID string) (string, error) {
	var id string
	err := s.pool.QueryRow(ctx, `
		SELECT id::text FROM available_patches
		WHERE node_id = $1::uuid AND advisory_id = $2 AND status = 'installed'
		ORDER BY installed_at DESC NULLS LAST, created_at DESC
		LIMIT 1`, nodeID, PipelineTestAdvisory).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrNotFound
	}
	return id, err
}

// PipelineTestPrune is the result of one retention sweep over self-test data.
type PipelineTestPrune struct {
	PatchesRemoved      int64
	CacheEntriesRemoved int64
	CacheKeys           []string
}

// PrunePipelineTests removes pipeline self-test rows and orphaned self-test
// cache entries older than olderThan. The newest self-test row per endpoint and
// the newest installed self-test per endpoint are always kept (so the rollback
// test still has a target and the UI can show the last result), as are rows
// with a pending or running task. A non-positive duration falls back to 7 days.
func (s *Store) PrunePipelineTests(ctx context.Context, olderThan time.Duration) (PipelineTestPrune, error) {
	var out PipelineTestPrune
	if olderThan <= 0 {
		olderThan = 7 * 24 * time.Hour
	}
	interval := fmt.Sprintf("%d seconds", int(olderThan.Seconds()))
	if interval == "0 seconds" {
		interval = "1 seconds"
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return out, err
	}
	defer tx.Rollback(ctx)

	tag, err := tx.Exec(ctx, `
		DELETE FROM available_patches p
		WHERE p.advisory_id = $1
		  AND p.created_at < now() - $2::interval
		  AND p.id NOT IN (
		      SELECT DISTINCT ON (node_id) id FROM available_patches
		      WHERE advisory_id = $1
		      ORDER BY node_id, created_at DESC
		  )
		  AND p.id NOT IN (
		      SELECT DISTINCT ON (node_id) id FROM available_patches
		      WHERE advisory_id = $1 AND status = 'installed'
		      ORDER BY node_id, installed_at DESC NULLS LAST, created_at DESC
		  )
		  AND NOT EXISTS (
		      SELECT 1 FROM agent_tasks t
		      WHERE t.patch_id = p.id AND t.status IN ('pending', 'claimed', 'running')
		  )`, PipelineTestAdvisory, interval)
	if err != nil {
		return out, err
	}
	out.PatchesRemoved = tag.RowsAffected()

	rows, err := tx.Query(ctx, `
		DELETE FROM patch_cache pc
		WHERE pc.advisory_or_kb_id = $1
		  AND pc.created_at < now() - $2::interval
		  AND NOT EXISTS (
		      SELECT 1 FROM available_patches p WHERE p.patch_cache_id = pc.id
		  )
		RETURNING pc.minio_object_key`, PipelineTestAdvisory, interval)
	if err != nil {
		return out, err
	}
	keys := []string{}
	for rows.Next() {
		var key string
		if err := rows.Scan(&key); err != nil {
			rows.Close()
			return out, err
		}
		keys = append(keys, key)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return out, err
	}
	rows.Close()
	if err := tx.Commit(ctx); err != nil {
		return out, err
	}
	out.CacheEntriesRemoved = int64(len(keys))
	out.CacheKeys = keys
	return out, nil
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

// CreateAndroidAPKPatch creates one pending patch per enrolled Android node for
// an uploaded APK. Android has no package-manager update feed, so an operator
// uploads the APK and the agent installs it through PackageInstaller with the
// device user's confirmation. Nodes that already hold a pending or installed
// row for the same package and version are left alone.
func (s *Store) CreateAndroidAPKPatch(ctx context.Context, cacheID, packageName, version, advisory string) (int, error) {
	packageName = strings.TrimSpace(packageName)
	version = strings.TrimSpace(version)
	if packageName == "" || version == "" {
		return 0, nil
	}
	if strings.TrimSpace(advisory) == "" {
		advisory = "APK:" + packageName
	}
	tag, err := s.pool.Exec(ctx, `
		INSERT INTO available_patches (
			node_id, patch_cache_id, package_name, current_version, target_version,
			severity, advisory_id, is_security, status
		)
		SELECT n.id, $1::uuid, $2,
		       COALESCE((SELECT ia.version FROM installed_apps ia
		                  WHERE ia.node_id = n.id
		                    AND (ia.publisher = $2 OR lower(ia.name) = lower($2))
		                  ORDER BY ia.last_scanned DESC NULLS LAST LIMIT 1), 'not installed'),
		       $3, 'medium', $4, false, 'pending'
		FROM nodes n
		WHERE n.os_type = 'android'
		  AND COALESCE(n.agent_secret_hash, '') <> ''
		  AND NOT EXISTS (
		      SELECT 1 FROM available_patches p
		      WHERE p.node_id = n.id AND p.package_name = $2 AND p.target_version = $3
		        AND p.status IN ('pending','approved','cached_ready','scheduled','installed')
		  )`, cacheID, packageName, version, advisory)
	if err != nil {
		return 0, err
	}
	return int(tag.RowsAffected()), nil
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

// normaliseSnapshotProviders keeps only the known provider kinds, in a stable
// order, so a buggy or hostile agent cannot write arbitrary text into the column.
func normaliseSnapshotProviders(in []string) []string {
	known := map[string]bool{"btrfs": true, "zfs": true, "lvm-thin": true, "apt-checkpoint": true}
	out := []string{}
	seen := map[string]bool{}
	for _, v := range in {
		v = strings.ToLower(strings.TrimSpace(v))
		if known[v] && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	sort.Strings(out)
	return out
}
