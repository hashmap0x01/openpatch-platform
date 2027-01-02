package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/openpatch/server/internal/model"
	"github.com/openpatch/server/internal/orchestrator"
)

const ringSelect = `
	SELECT r.id, r.name, r.priority_order, r.auto_approve_severity,
	       r.maintenance_window_cron, COALESCE(r.timezone, 'local'),
	       r.max_failure_percent_threshold::float8, r.reboot_policy,
	       r.require_second_approval, r.require_change_ticket,
	       COALESCE(r.reboot_window_cron, ''), r.reboot_sla_hours,
	       r.transactional, r.auto_rollback,
	       (SELECT count(*)::int FROM nodes n WHERE n.ring_id = r.id),
	       COALESCE(ro.state, 'scheduled'), COALESCE(ro.pause_reason, ''),
	       ro.started_at, ro.updated_at,
	       COALESCE(p.total, 0), COALESCE(p.completed, 0), COALESCE(p.failures, 0),
	       COALESCE(t.pending, 0), COALESCE(t.running, 0), COALESCE(t.succeeded, 0), COALESCE(t.failed, 0),
	       COALESCE(e.last_error, ''), e.finished_at, t.last_task_at
	FROM patch_rings r
	LEFT JOIN ring_rollouts ro ON ro.ring_id = r.id
	LEFT JOIN LATERAL (
		SELECT count(*)::int AS total,
		       count(*) FILTER (WHERE ap.status = 'installed')::int AS completed,
		       count(*) FILTER (WHERE ap.status = 'failed')::int AS failures
		FROM available_patches ap
		JOIN nodes n ON n.id = ap.node_id
		WHERE n.ring_id = r.id AND ap.advisory_id <> 'OPENPATCH-SELFTEST'
		  AND (
		    ap.status IN ('scheduled', 'installing')
		    OR (ap.status IN ('installed', 'failed')
		        AND ap.updated_at >= COALESCE(ro.attempt_started_at, ro.started_at, now()))
		  )
	) p ON true
	LEFT JOIN LATERAL (
		SELECT count(*) FILTER (WHERE t.status = 'pending')::int AS pending,
		       count(*) FILTER (WHERE t.status = 'running')::int AS running,
		       count(*) FILTER (WHERE t.status = 'succeeded')::int AS succeeded,
		       count(*) FILTER (WHERE t.status = 'failed')::int AS failed,
		       max(t.created_at) AS last_task_at
		FROM agent_tasks t
		JOIN nodes n ON n.id = t.node_id
		LEFT JOIN available_patches p ON p.id = t.patch_id
		WHERE n.ring_id = r.id
		  AND t.kind IN ('INSTALL_PATCH', 'ROLLBACK_PATCH', 'DOWNLOAD_PATCH')
		  AND COALESCE(p.advisory_id, '') <> 'OPENPATCH-SELFTEST'
	) t ON true
	LEFT JOIN LATERAL (
		SELECT left(COALESCE(t.output, ''), 1200) AS last_error, t.finished_at
		FROM agent_tasks t
		JOIN nodes n ON n.id = t.node_id
		LEFT JOIN available_patches p ON p.id = t.patch_id
		WHERE n.ring_id = r.id AND t.status = 'failed' AND COALESCE(t.output, '') <> ''
		  AND COALESCE(p.advisory_id, '') <> 'OPENPATCH-SELFTEST'
		ORDER BY t.finished_at DESC NULLS LAST, t.created_at DESC
		LIMIT 1
	) e ON true`

// applyRingWindow fills the fields the console derives from the ring's
// timezone: the effective IANA label, whether the window is open now and the
// next opening. The stored cron stays exactly as the operator wrote it.
func applyRingWindow(ring *model.Ring, now time.Time) {
	loc, label := orchestrator.ResolveLocation(ring.Timezone)
	ring.Timezone = label
	gate := orchestrator.EvaluatePushIn(ring.State, ring.MaintenanceWindowCron, now, loc)
	ring.WithinWindow = gate.WithinWindow
	ring.NextWindow = nil
	if !gate.WithinWindow && !gate.NextOpening.IsZero() {
		next := gate.NextOpening
		ring.NextWindow = &next
	}
}

func scanRing(row pgx.Row) (*model.Ring, error) {
	var ring model.Ring
	err := row.Scan(&ring.ID, &ring.Name, &ring.PriorityOrder, &ring.AutoApproveSeverity,
		&ring.MaintenanceWindowCron, &ring.Timezone, &ring.MaxFailurePercent, &ring.RebootPolicy,
		&ring.RequireSecondApproval, &ring.RequireChangeTicket,
		&ring.RebootWindowCron, &ring.RebootSLAHours,
		&ring.Transactional, &ring.AutoRollback,
		&ring.NodeCount, &ring.State, &ring.PauseReason, &ring.StartedAt, &ring.UpdatedAt,
		&ring.Total, &ring.Completed, &ring.Failures,
		&ring.PendingTasks, &ring.RunningTasks, &ring.SucceededTasks, &ring.FailedTasks,
		&ring.LastError, &ring.LastErrorAt, &ring.LastTaskAt)
	if err != nil {
		return nil, err
	}
	if ring.Total > 0 {
		ring.Progress = float64(ring.Completed) / float64(ring.Total) * 100
	}
	applyRingWindow(&ring, time.Now())
	return &ring, nil
}

func (s *Store) ListRings(ctx context.Context) ([]model.Ring, error) {
	rows, err := s.pool.Query(ctx, ringSelect+` ORDER BY r.priority_order, r.name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.Ring{}
	now := time.Now()
	for rows.Next() {
		var r model.Ring
		if err := rows.Scan(&r.ID, &r.Name, &r.PriorityOrder, &r.AutoApproveSeverity,
			&r.MaintenanceWindowCron, &r.Timezone, &r.MaxFailurePercent, &r.RebootPolicy,
			&r.RequireSecondApproval, &r.RequireChangeTicket,
			&r.RebootWindowCron, &r.RebootSLAHours,
			&r.Transactional, &r.AutoRollback,
			&r.NodeCount, &r.State, &r.PauseReason, &r.StartedAt, &r.UpdatedAt,
			&r.Total, &r.Completed, &r.Failures,
			&r.PendingTasks, &r.RunningTasks, &r.SucceededTasks, &r.FailedTasks,
			&r.LastError, &r.LastErrorAt, &r.LastTaskAt); err != nil {
			return nil, err
		}
		if r.Total > 0 {
			r.Progress = float64(r.Completed) / float64(r.Total) * 100
		}
		applyRingWindow(&r, now)
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) GetRing(ctx context.Context, id string) (*model.Ring, error) {
	ring, err := scanRing(s.pool.QueryRow(ctx, ringSelect+` WHERE r.id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return ring, nil
}

// ListRingActivity returns the newest agent tasks across every ring together
// with fleet-wide counts. The console polls this while a rollout is open, so
// running, queued and failed work is visible instead of only a percentage.
func (s *Store) ListRingActivity(ctx context.Context, limit int) ([]model.RingActivity, model.RolloutCounts, error) {
	if limit <= 0 || limit > 200 {
		limit = 60
	}
	counts := model.RolloutCounts{ServerTime: time.Now().UTC()}
	if err := s.pool.QueryRow(ctx, `
		SELECT count(*) FILTER (WHERE status = 'pending')::int,
		       count(*) FILTER (WHERE status = 'running')::int,
		       count(*) FILTER (WHERE status = 'succeeded')::int,
		       count(*) FILTER (WHERE status = 'failed')::int,
		       max(created_at)
		FROM agent_tasks`).Scan(&counts.Pending, &counts.Running, &counts.Succeeded,
		&counts.Failed, &counts.LastTaskAt); err != nil {
		return nil, counts, err
	}
	rows, err := s.pool.Query(ctx, `
		SELECT t.id::text, COALESCE(t.patch_id::text,''), COALESCE(n.ring_id, ''), COALESCE(r.name, 'Unassigned'),
		       n.id::text, n.hostname, COALESCE(n.os_type, 'unknown'),
		       COALESCE(p.package_name, ''), COALESCE(p.current_version, ''),
		       COALESCE(p.target_version, ''), COALESCE(p.advisory_id, ''), COALESCE(p.severity, ''),
		       t.kind, t.status, t.exit_code, left(COALESCE(t.output, ''), 4000),
		       t.available_at, t.created_at, t.claimed_at, t.finished_at
		FROM agent_tasks t
		JOIN nodes n ON n.id = t.node_id
		LEFT JOIN patch_rings r ON r.id = n.ring_id
		LEFT JOIN available_patches p ON p.id = t.patch_id
		ORDER BY t.created_at DESC, t.id DESC
		LIMIT $1`, limit)
	if err != nil {
		return nil, counts, err
	}
	defer rows.Close()
	out := []model.RingActivity{}
	for rows.Next() {
		var item model.RingActivity
		if err := rows.Scan(&item.ID, &item.PatchID, &item.RingID, &item.RingName, &item.NodeID,
			&item.Hostname, &item.OSType, &item.PackageName, &item.CurrentVersion,
			&item.TargetVersion, &item.AdvisoryID, &item.Severity, &item.Kind, &item.Status,
			&item.ExitCode, &item.Output, &item.AvailableAt, &item.CreatedAt,
			&item.ClaimedAt, &item.FinishedAt); err != nil {
			return nil, counts, err
		}
		out = append(out, item)
	}
	return out, counts, rows.Err()
}

// ReschedulePendingRingTasks moves queued install/rollback tasks to the ring's
// current window. It is called after an operator edits a ring (time or zone)
// and after a resume, so a previously queued task cannot keep an old opening
// time and silently miss the rollout the operator just configured.
func (s *Store) ReschedulePendingRingTasks(ctx context.Context, ringID string, now time.Time) (int, error) {
	var cron, timezone, state string
	err := s.pool.QueryRow(ctx, `
		SELECT r.maintenance_window_cron, COALESCE(r.timezone, 'local'),
		       COALESCE(ro.state, 'scheduled')
		FROM patch_rings r
		LEFT JOIN ring_rollouts ro ON ro.ring_id = r.id
		WHERE r.id = $1`, ringID).Scan(&cron, &timezone, &state)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, ErrNotFound
	}
	if err != nil {
		return 0, err
	}
	// A paused or rolled-back ring must not have its queued installs released
	// by a reschedule. Resume re-times them explicitly once the operator is
	// ready for the rollout to continue.
	if state == "paused" || state == "rolled_back" || state == "complete" {
		return 0, nil
	}
	loc, _ := orchestrator.ResolveLocation(timezone)
	local := now.In(loc)
	target := now
	if strings.TrimSpace(cron) != "" && !orchestrator.InWindow(cron, local) {
		if next, ok := orchestrator.NextOpening(cron, local); ok {
			target = next
		}
	}
	tag, err := s.pool.Exec(ctx, `
		UPDATE agent_tasks t SET available_at = $2, updated_at = now()
		FROM nodes n
		WHERE t.node_id = n.id
		  AND n.ring_id = $1
		  AND t.status = 'pending'
		  AND t.kind IN ('INSTALL_PATCH', 'ROLLBACK_PATCH')`, ringID, target)
	if err != nil {
		return 0, err
	}
	return int(tag.RowsAffected()), nil
}

// ReleasePendingRingTasks makes queued patch work available immediately. Used
// when an operator explicitly resumes a ring with run_now, overriding the
// maintenance window instead of waiting for the next opening.
func (s *Store) ReleasePendingRingTasks(ctx context.Context, ringID string, now time.Time) (int, error) {
	tag, err := s.pool.Exec(ctx, `
		UPDATE agent_tasks t SET available_at = $2, updated_at = now()
		FROM nodes n
		WHERE t.node_id = n.id
		  AND n.ring_id = $1
		  AND t.status = 'pending'
		  AND t.kind IN ('INSTALL_PATCH', 'ROLLBACK_PATCH')`, ringID, now)
	if err != nil {
		return 0, err
	}
	return int(tag.RowsAffected()), nil
}

// RescheduleAllPendingRingTasks repairs queued work at server start, including
// tasks created before the timezone-aware scheduler. Agents then see them at
// the next poll instead of at a stale opening time.
func (s *Store) RescheduleAllPendingRingTasks(ctx context.Context, now time.Time) (int, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT DISTINCT n.ring_id
		FROM agent_tasks t
		JOIN nodes n ON n.id = t.node_id
		WHERE t.status = 'pending'
		  AND t.kind IN ('INSTALL_PATCH', 'ROLLBACK_PATCH')
		  AND COALESCE(n.ring_id, '') <> ''`)
	if err != nil {
		return 0, err
	}
	ringIDs := []string{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return 0, err
		}
		ringIDs = append(ringIDs, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	total := 0
	for _, id := range ringIDs {
		updated, err := s.ReschedulePendingRingTasks(ctx, id, now)
		if err != nil {
			return total, err
		}
		total += updated
	}
	return total, nil
}

// startRingRollout marks a scheduled ring as in progress when an operator
// pushes work into it. Paused, rolled-back and complete rings are not revived
// by a push; their actions are explicit.
func (s *Store) startRingRollout(ctx context.Context, ringID string) error {
	if strings.TrimSpace(ringID) == "" {
		return nil
	}
	_, err := s.pool.Exec(ctx, `
		INSERT INTO ring_rollouts (ring_id, state, pause_reason, started_at, attempt_started_at, failure_baseline_at, updated_at)
		VALUES ($1, 'in_progress', '', now(), now(), now(), now())
		ON CONFLICT (ring_id) DO UPDATE SET
			state = CASE WHEN ring_rollouts.state IN ('scheduled', 'complete') THEN 'in_progress' ELSE ring_rollouts.state END,
			pause_reason = CASE WHEN ring_rollouts.state IN ('scheduled', 'complete') THEN '' ELSE ring_rollouts.pause_reason END,
			started_at = CASE WHEN ring_rollouts.state IN ('scheduled', 'complete') OR ring_rollouts.started_at IS NULL
			                  THEN now() ELSE ring_rollouts.started_at END,
			attempt_started_at = CASE WHEN ring_rollouts.state IN ('scheduled', 'complete', 'rolled_back')
			                               OR ring_rollouts.attempt_started_at IS NULL
			                          THEN now() ELSE ring_rollouts.attempt_started_at END,
			failure_baseline_at = CASE WHEN ring_rollouts.state IN ('scheduled', 'complete', 'rolled_back')
			                                 OR ring_rollouts.failure_baseline_at IS NULL
			                            THEN now() ELSE ring_rollouts.failure_baseline_at END,
			finished_at = CASE WHEN ring_rollouts.state IN ('scheduled', 'complete') THEN NULL ELSE ring_rollouts.finished_at END,
			updated_at = now()`, ringID)
	return err
}

// maybeCompleteRing closes a rollout once the last patch in the ring has
// finished. It deliberately waits for queued, approved and installing work, so
// one successful package cannot mark a larger batch complete.
func (s *Store) maybeCompleteRing(ctx context.Context, nodeID string) {
	var ringID, state string
	if err := s.pool.QueryRow(ctx, `
		SELECT COALESCE(n.ring_id, ''), COALESCE(ro.state, 'scheduled')
		FROM nodes n LEFT JOIN ring_rollouts ro ON ro.ring_id = n.ring_id
		WHERE n.id = $1::uuid`, nodeID).Scan(&ringID, &state); err != nil || ringID == "" || state != "in_progress" {
		return
	}
	var remaining, tasks int
	if err := s.pool.QueryRow(ctx, `
		SELECT count(*)::int
		FROM available_patches ap JOIN nodes n ON n.id = ap.node_id
		WHERE n.ring_id = $1
		  AND ap.advisory_id <> 'OPENPATCH-SELFTEST'
		  AND ap.status IN ('scheduled','installing')`,
		ringID).Scan(&remaining); err != nil {
		return
	}
	if err := s.pool.QueryRow(ctx, `
		SELECT count(*)::int
		FROM agent_tasks t JOIN nodes n ON n.id = t.node_id
		WHERE n.ring_id = $1 AND t.status IN ('pending','running')
		  AND t.kind IN ('INSTALL_PATCH','ROLLBACK_PATCH','DOWNLOAD_PATCH')`, ringID).Scan(&tasks); err != nil {
		return
	}
	if remaining > 0 || tasks > 0 {
		return
	}
	if _, err := s.pool.Exec(ctx, `
		UPDATE ring_rollouts SET state = 'complete', finished_at = now(), updated_at = now()
		WHERE ring_id = $1 AND state = 'in_progress'`, ringID); err != nil {
		return
	}
	_ = s.RecordAudit(ctx, "system", "system", "rings.completed", "patch_ring", ringID, "",
		map[string]any{"remaining_patches": remaining, "remaining_tasks": tasks})
}

func ringSlug(name string) string {
	var b strings.Builder
	lastDash := false
	for _, r := range strings.ToLower(strings.TrimSpace(name)) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
			lastDash = false
		case !lastDash:
			b.WriteByte('-')
			lastDash = true
		}
	}
	slug := strings.Trim(b.String(), "-")
	if slug == "" {
		slug = "ring"
	}
	if len(slug) > 48 {
		slug = strings.Trim(slug[:48], "-")
	}
	return slug
}

// CreateRing inserts a staged rollout ring. The id is a URL-safe slug derived
// from the display name, with a numeric suffix if that slug is already used.
func (s *Store) CreateRing(ctx context.Context, update model.RingUpdate) (*model.Ring, error) {
	name := strings.TrimSpace(update.Name)
	if name == "" {
		return nil, errors.New("ring name is required")
	}
	base := ringSlug(name)
	id := base
	for attempt := 2; attempt < 100; attempt++ {
		var exists bool
		if err := s.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM patch_rings WHERE id = $1)`, id).Scan(&exists); err != nil {
			return nil, err
		}
		if !exists {
			break
		}
		id = fmt.Sprintf("%s-%d", base, attempt)
	}
	timezone := strings.TrimSpace(update.Timezone)
	if timezone == "" {
		timezone = "local"
	}
	requireSecond := false
	if update.RequireSecondApproval != nil {
		requireSecond = *update.RequireSecondApproval
	}
	requireTicket := false
	if update.RequireChangeTicket != nil {
		requireTicket = *update.RequireChangeTicket
	}
	rebootSLA := update.RebootSLAHours
	if rebootSLA <= 0 {
		rebootSLA = 24
	}
	_, err := s.pool.Exec(ctx, `
		INSERT INTO patch_rings (id, name, priority_order, auto_approve_severity,
			maintenance_window_cron, timezone, max_failure_percent_threshold, reboot_policy,
			require_second_approval, require_change_ticket, reboot_window_cron, reboot_sla_hours,
			transactional, auto_rollback)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)`,
		id, name, update.PriorityOrder, update.AutoApproveSeverity,
		update.MaintenanceWindowCron, timezone, update.MaxFailurePercent, update.RebootPolicy,
		requireSecond, requireTicket, strings.TrimSpace(update.RebootWindowCron), rebootSLA,
		update.Transactional != nil && *update.Transactional, update.AutoRollback != nil && *update.AutoRollback)
	if err != nil {
		return nil, fmt.Errorf("create ring: %w", err)
	}
	return s.GetRing(ctx, id)
}

// UpdateRing edits an existing ring. A blank field keeps the stored value, so
// the console can submit only what the operator changed. When the window or
// timezone changes, queued install tasks are re-timed so the next rollout runs
// at the new opening instead of the old one.
func (s *Store) UpdateRing(ctx context.Context, id string, update model.RingUpdate) (*model.Ring, error) {
	var oldCron, oldTimezone string
	err := s.pool.QueryRow(ctx, `
		SELECT maintenance_window_cron, COALESCE(timezone, 'local')
		FROM patch_rings WHERE id = $1`, id).Scan(&oldCron, &oldTimezone)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	_, err = s.pool.Exec(ctx, `
		UPDATE patch_rings SET
			name = COALESCE(NULLIF($2, ''), name),
			priority_order = CASE WHEN $3 >= 0 THEN $3 ELSE priority_order END,
			auto_approve_severity = COALESCE(NULLIF($4, ''), auto_approve_severity),
			maintenance_window_cron = COALESCE(NULLIF($5, ''), maintenance_window_cron),
			timezone = COALESCE(NULLIF($6, ''), timezone),
			max_failure_percent_threshold = CASE WHEN $7 >= 0 THEN $7 ELSE max_failure_percent_threshold END,
			reboot_policy = COALESCE(NULLIF($8, ''), reboot_policy),
			require_second_approval = COALESCE($9, require_second_approval),
			require_change_ticket = COALESCE($10, require_change_ticket),
			reboot_window_cron = $11,
			reboot_sla_hours = CASE WHEN $12 > 0 THEN $12 ELSE reboot_sla_hours END,
			transactional = COALESCE($13, transactional),
			auto_rollback = COALESCE($14, auto_rollback),
			updated_at = now()
		WHERE id = $1`,
		id, strings.TrimSpace(update.Name), update.PriorityOrder, update.AutoApproveSeverity,
		update.MaintenanceWindowCron, strings.TrimSpace(update.Timezone),
		update.MaxFailurePercent, update.RebootPolicy,
		nilOrBool(update.RequireSecondApproval), nilOrBool(update.RequireChangeTicket),
		strings.TrimSpace(update.RebootWindowCron), update.RebootSLAHours,
		nilOrBool(update.Transactional), nilOrBool(update.AutoRollback))
	if err != nil {
		return nil, fmt.Errorf("update ring: %w", err)
	}
	ring, err := s.GetRing(ctx, id)
	if err != nil {
		return nil, err
	}
	newCron := oldCron
	if value := strings.TrimSpace(update.MaintenanceWindowCron); value != "" {
		newCron = value
	}
	newTimezone := oldTimezone
	if value := strings.TrimSpace(update.Timezone); value != "" {
		newTimezone = value
	}
	if newCron != oldCron || newTimezone != oldTimezone {
		if _, err := s.ReschedulePendingRingTasks(ctx, id, time.Now()); err != nil {
			return nil, fmt.Errorf("re-time queued rollout tasks: %w", err)
		}
	}
	return ring, nil
}

// nilOrBool keeps PATCH semantics: nil leaves the stored flag untouched.
func nilOrBool(value *bool) any {
	if value == nil {
		return nil
	}
	return *value
}
