package store

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/openpatch/server/internal/model"
)

const ringSelect = `
	SELECT r.id, r.name, r.priority_order, r.auto_approve_severity,
	       r.maintenance_window_cron, r.max_failure_percent_threshold::float8,
	       r.reboot_policy, (SELECT count(*)::int FROM nodes n WHERE n.ring_id = r.id),
	       COALESCE(ro.state, 'scheduled'), COALESCE(ro.pause_reason, ''),
	       COALESCE(p.total, 0), COALESCE(p.completed, 0), COALESCE(p.failures, 0)
	FROM patch_rings r
	LEFT JOIN ring_rollouts ro ON ro.ring_id = r.id
	LEFT JOIN LATERAL (
		SELECT count(*)::int AS total,
		       count(*) FILTER (WHERE ap.status = 'installed')::int AS completed,
		       count(*) FILTER (WHERE ap.status = 'failed')::int AS failures
		FROM available_patches ap
		JOIN nodes n ON n.id = ap.node_id
		WHERE n.ring_id = r.id
	) p ON true`

func scanRing(row pgx.Row) (*model.Ring, error) {
	var ring model.Ring
	err := row.Scan(&ring.ID, &ring.Name, &ring.PriorityOrder, &ring.AutoApproveSeverity,
		&ring.MaintenanceWindowCron, &ring.MaxFailurePercent, &ring.RebootPolicy,
		&ring.NodeCount, &ring.State, &ring.PauseReason,
		&ring.Total, &ring.Completed, &ring.Failures)
	if err != nil {
		return nil, err
	}
	if ring.Total > 0 {
		ring.Progress = float64(ring.Completed) / float64(ring.Total) * 100
	}
	return &ring, nil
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
	_, err := s.pool.Exec(ctx, `
		INSERT INTO patch_rings (id, name, priority_order, auto_approve_severity,
			maintenance_window_cron, max_failure_percent_threshold, reboot_policy)
		VALUES ($1, $2, $3, $4, $5, $6, $7)`,
		id, name, update.PriorityOrder, update.AutoApproveSeverity,
		update.MaintenanceWindowCron, update.MaxFailurePercent, update.RebootPolicy)
	if err != nil {
		return nil, fmt.Errorf("create ring: %w", err)
	}
	return s.GetRing(ctx, id)
}

// UpdateRing edits an existing ring. A blank field keeps the stored value, so
// the console can submit only what the operator changed.
func (s *Store) UpdateRing(ctx context.Context, id string, update model.RingUpdate) (*model.Ring, error) {
	_, err := s.pool.Exec(ctx, `
		UPDATE patch_rings SET
			name = COALESCE(NULLIF($2, ''), name),
			priority_order = CASE WHEN $3 >= 0 THEN $3 ELSE priority_order END,
			auto_approve_severity = COALESCE(NULLIF($4, ''), auto_approve_severity),
			maintenance_window_cron = COALESCE(NULLIF($5, ''), maintenance_window_cron),
			max_failure_percent_threshold = CASE WHEN $6 >= 0 THEN $6 ELSE max_failure_percent_threshold END,
			reboot_policy = COALESCE(NULLIF($7, ''), reboot_policy),
			updated_at = now()
		WHERE id = $1`,
		id, strings.TrimSpace(update.Name), update.PriorityOrder, update.AutoApproveSeverity,
		update.MaintenanceWindowCron, update.MaxFailurePercent, update.RebootPolicy)
	if err != nil {
		return nil, fmt.Errorf("update ring: %w", err)
	}
	return s.GetRing(ctx, id)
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
