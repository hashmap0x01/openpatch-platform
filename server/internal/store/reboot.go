package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/openpatch/server/internal/orchestrator"
)

// Reboot request errors mapped to HTTP 409 by the handler.
var (
	ErrRebootNotRequired = errors.New("endpoint has not reported a pending reboot")
	ErrRebootPolicyNever = errors.New("ring reboot policy is never")
	ErrRebootUnsupported = errors.New("endpoint does not support reboot tasks")
	ErrRebootContainer   = errors.New("endpoint runs inside a container; restart it from its host")
	ErrRebootRecent      = errors.New("a reboot was requested for this endpoint recently; wait for it to reconnect")
)

const (
	defaultRebootDelaySeconds = 10
	maxRebootDelaySeconds     = 120
	minRebootDelaySeconds     = 5
	recentRebootGuard         = 10 * time.Minute
)

// RebootOutcome describes the result of an operator reboot request.
type RebootOutcome struct {
	TaskID        string
	AlreadyQueued bool
	WithinWindow  bool
	NextWindow    *time.Time
	ScheduledFor  time.Time
	DelaySeconds  int
	Reason        string
}

// IsContainerVirtualization reports whether a reported virtualization type is
// a Linux container whose lifecycle is owned by the host (Proxmox pct, etc.)
// rather than a VM or bare metal that can restart itself.
func IsContainerVirtualization(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "lxc", "lxc-libvirt", "systemd-nspawn", "nspawn", "docker", "podman", "openvz", "container-other":
		return true
	default:
		return false
	}
}

func clampRebootDelay(seconds int) int {
	if seconds == 0 {
		return defaultRebootDelaySeconds
	}
	if seconds < minRebootDelaySeconds {
		return minRebootDelaySeconds
	}
	if seconds > maxRebootDelaySeconds {
		return maxRebootDelaySeconds
	}
	return seconds
}

// rebootWindowJitter spreads reboots queued for the same window opening by a
// deterministic offset per node, matching how patch tasks are spread.
func rebootWindowJitter(nodeID string, span time.Duration) time.Duration {
	if span <= 0 {
		return 0
	}
	h := fnv.New64a()
	_, _ = h.Write([]byte(nodeID))
	return time.Duration(h.Sum64()%uint64(span/time.Millisecond)) * time.Millisecond
}

// EnqueueReboot validates an operator reboot request, respects the ring's
// reboot policy and maintenance window, and queues one REBOOT task for the
// endpoint. The endpoint must currently report pending_reboot. When runNow is
// false and the ring's maintenance window is closed, the task is scheduled for
// the next opening (with deterministic per-node jitter). The agent reports the
// task result before restarting, and pending_reboot clears on its next check-in.
func (s *Store) EnqueueReboot(ctx context.Context, nodeID string, runNow bool, delaySeconds int, reason string, windowJitter time.Duration, actor, ip string) (*RebootOutcome, error) {
	var nodeUUID, hostname, osType, ringID, virtualization string
	var pendingReboot bool
	err := s.pool.QueryRow(ctx, `
		SELECT id::text, hostname, os_type, pending_reboot, COALESCE(ring_id, ''), COALESCE(virtualization, '')
		FROM nodes WHERE id::text = $1`, nodeID).Scan(&nodeUUID, &hostname, &osType, &pendingReboot, &ringID, &virtualization)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if strings.EqualFold(osType, "android") || strings.EqualFold(osType, "unknown") {
		return nil, ErrRebootUnsupported
	}
	if IsContainerVirtualization(virtualization) {
		return nil, ErrRebootContainer
	}
	if !pendingReboot {
		return nil, ErrRebootNotRequired
	}

	policy, cron, timezone := "", "", "local"
	if ringID != "" {
		err := s.pool.QueryRow(ctx, `
			SELECT COALESCE(reboot_policy, ''),
			       COALESCE(NULLIF(reboot_window_cron, ''), maintenance_window_cron, ''),
			       COALESCE(timezone, 'local')
			FROM patch_rings WHERE id = $1`, ringID).Scan(&policy, &cron, &timezone)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return nil, err
		}
		if errors.Is(err, pgx.ErrNoRows) {
			policy, cron, timezone = "", "", "local"
		}
	}
	if policy == "never" {
		return nil, ErrRebootPolicyNever
	}

	// Reuse an already queued/claimed/running reboot task instead of stacking
	// duplicates. A succeeded task still inside the guard window means the
	// endpoint is about to restart; reject until it reconnects and clears
	// pending_reboot rather than queueing a second reboot right after boot.
	var existing string
	err = s.pool.QueryRow(ctx, `
		SELECT id::text FROM agent_tasks
		WHERE node_id = $1::uuid AND kind = 'REBOOT'
		  AND status IN ('pending', 'claimed', 'running')
		ORDER BY created_at DESC LIMIT 1`, nodeUUID).Scan(&existing)
	if err == nil {
		return &RebootOutcome{TaskID: existing, AlreadyQueued: true, WithinWindow: true, Reason: "a reboot task is already queued for this endpoint"}, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	var recent bool
	if err := s.pool.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM agent_tasks
			WHERE node_id = $1::uuid AND kind = 'REBOOT' AND status = 'succeeded'
			  AND finished_at > now() - make_interval(secs => $2)
		)`, nodeUUID, int(recentRebootGuard.Seconds())).Scan(&recent); err != nil {
		return nil, err
	}
	if recent {
		return nil, ErrRebootRecent
	}

	delay := clampRebootDelay(delaySeconds)
	reason = strings.TrimSpace(reason)
	if len(reason) > 200 {
		reason = reason[:200]
	}
	now := time.Now().UTC()
	loc, _ := orchestrator.ResolveLocation(timezone)
	within := true
	var nextWindow *time.Time
	availableAt := now
	note := ""
	if strings.TrimSpace(cron) != "" {
		localNow := now.In(loc)
		within = orchestrator.InWindow(cron, localNow)
		if !within {
			if runNow {
				within = true
				note = "maintenance window overridden by the operator for an immediate reboot"
			} else if next, ok := orchestrator.NextOpening(cron, localNow); ok {
				at := next.UTC().Add(rebootWindowJitter(nodeUUID, windowJitter))
				availableAt = at
				nextWindow = &at
				note = "outside the maintenance window; queued for " + at.Format(time.RFC3339)
			} else {
				// A cron expression that never fires must not trap the request.
				within = true
			}
		}
	}
	if within && runNow {
		note = "immediate reboot requested by the operator"
	}

	payload, err := json.Marshal(map[string]any{
		"delay_seconds": delay,
		"reason":        reason,
		"run_now":       runNow,
	})
	if err != nil {
		return nil, err
	}
	var taskID string
	err = s.pool.QueryRow(ctx, `
		INSERT INTO agent_tasks (node_id, kind, payload, available_at)
		VALUES ($1::uuid, 'REBOOT', $2::jsonb, $3)
		RETURNING id::text`, nodeUUID, string(payload), availableAt).Scan(&taskID)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			// A concurrent request won the unique active-reboot index.
			var concurrent string
			if lookupErr := s.pool.QueryRow(ctx, `
				SELECT id::text FROM agent_tasks
				WHERE node_id = $1::uuid AND kind = 'REBOOT'
				  AND status IN ('pending', 'claimed', 'running')
				ORDER BY created_at DESC LIMIT 1`, nodeUUID).Scan(&concurrent); lookupErr == nil {
				return &RebootOutcome{TaskID: concurrent, AlreadyQueued: true, WithinWindow: true, Reason: "a reboot task is already queued for this endpoint"}, nil
			}
		}
		return nil, err
	}
	if err := s.RecordAudit(ctx, actor, "user", "node.reboot_requested", "node", nodeUUID, ip, map[string]any{
		"task_id": taskID, "hostname": hostname, "run_now": runNow,
		"within_window": within, "next_window": nextWindow, "delay_seconds": delay,
		"reason": reason, "note": note,
	}); err != nil {
		return nil, fmt.Errorf("record reboot audit: %w", err)
	}
	if note != "" {
		outcomeReason := note
		return &RebootOutcome{
			TaskID: taskID, WithinWindow: within, NextWindow: nextWindow,
			ScheduledFor: availableAt, DelaySeconds: delay, Reason: outcomeReason,
		}, nil
	}
	return &RebootOutcome{
		TaskID: taskID, WithinWindow: within, NextWindow: nextWindow,
		ScheduledFor: availableAt, DelaySeconds: delay,
		Reason: "reboot task queued for the endpoint",
	}, nil
}
