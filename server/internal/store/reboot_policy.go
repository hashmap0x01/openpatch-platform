package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// ErrRebootNotPending is returned by DeferReboot when the endpoint no longer
// reports pending_reboot.
var ErrRebootNotPending = errors.New("endpoint has not reported a pending reboot")

// DeferReboot records an operator decision to defer the pending reboot. It
// increments the deferral count, sets reboot_deferred_until to now+hours and
// resets the overdue notification marker so the next SLA breach is notified.
func (s *Store) DeferReboot(ctx context.Context, nodeID string, hours int, reason, actor, ip string) (int, *time.Time, error) {
	if hours < 1 || hours > 168 {
		return 0, nil, errors.New("hours must be between 1 and 168")
	}
	reason = strings.TrimSpace(reason)
	if len(reason) > 200 {
		reason = reason[:200]
	}
	var nodeUUID, hostname string
	var deferrals int
	var until time.Time
	err := s.pool.QueryRow(ctx, `
		UPDATE nodes
		SET reboot_deferrals = reboot_deferrals + 1,
		    reboot_deferred_until = now() + make_interval(hours => $2),
		    reboot_overdue_notified_at = NULL,
		    updated_at = now()
		WHERE id::text = $1 AND pending_reboot
		RETURNING id::text, hostname, reboot_deferrals, reboot_deferred_until`,
		nodeID, hours).Scan(&nodeUUID, &hostname, &deferrals, &until)
	if errors.Is(err, pgx.ErrNoRows) {
		var exists bool
		if e := s.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM nodes WHERE id::text = $1)`, nodeID).Scan(&exists); e != nil {
			return 0, nil, e
		}
		if !exists {
			return 0, nil, ErrNotFound
		}
		return 0, nil, ErrRebootNotPending
	}
	if err != nil {
		return 0, nil, err
	}
	_ = s.RecordAudit(ctx, actor, "user", "node.reboot_deferred", "node", nodeUUID, ip, map[string]any{
		"hostname": hostname, "hours": hours, "deferred_until": until, "deferrals": deferrals,
		"reason": reason,
	})
	return deferrals, &until, nil
}

// OverdueReboot is one endpoint whose pending reboot exceeds its ring's
// reboot_sla_hours and is not currently deferred.
type OverdueReboot struct {
	NodeID    string
	Hostname  string
	Since     time.Time
	SLAHours  int
	Deferrals int
	Overdue   time.Duration
}

// ClaimOverdueReboots atomically returns endpoints that crossed the reboot
// SLA, marks them notified, and keeps re-notification to once per 24 hours.
func (s *Store) ClaimOverdueReboots(ctx context.Context, now time.Time) ([]OverdueReboot, error) {
	rows, err := s.pool.Query(ctx, `
		WITH due AS (
			SELECT n.id, n.hostname, n.pending_reboot_since,
			       COALESCE(r.reboot_sla_hours, 24) AS sla_hours, n.reboot_deferrals
			FROM nodes n
			LEFT JOIN patch_rings r ON r.id = n.ring_id
			WHERE n.pending_reboot AND n.pending_reboot_since IS NOT NULL
			  AND n.pending_reboot_since + make_interval(hours => COALESCE(r.reboot_sla_hours, 24)) <= $1
			  AND (n.reboot_deferred_until IS NULL OR n.reboot_deferred_until <= $1)
			  AND (n.reboot_overdue_notified_at IS NULL OR n.reboot_overdue_notified_at <= $1 - interval '24 hours')
		)
		UPDATE nodes n SET reboot_overdue_notified_at = $1, updated_at = now()
		FROM due WHERE n.id = due.id
		RETURNING n.id::text, n.hostname, due.pending_reboot_since, due.sla_hours, n.reboot_deferrals`,
		now.UTC())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []OverdueReboot{}
	for rows.Next() {
		var item OverdueReboot
		var slaHours int
		if err := rows.Scan(&item.NodeID, &item.Hostname, &item.Since, &slaHours, &item.Deferrals); err != nil {
			return nil, err
		}
		item.SLAHours = slaHours
		item.Overdue = now.Sub(item.Since) - time.Duration(slaHours)*time.Hour
		if item.Overdue < 0 {
			item.Overdue = 0
		}
		out = append(out, item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for _, item := range out {
		_ = s.RecordAudit(ctx, "system", "system", "node.reboot_overdue_notified", "node", item.NodeID, "", map[string]any{
			"hostname": item.Hostname, "pending_reboot_since": item.Since,
			"sla_hours": item.SLAHours, "overdue_hours": fmt.Sprintf("%.1f", item.Overdue.Hours()),
			"deferrals": item.Deferrals,
		})
	}
	return out, nil
}
