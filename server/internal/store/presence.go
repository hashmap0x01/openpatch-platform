package store

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/openpatch/server/internal/model"
)

// NodeIDForSecret resolves a secret to its node id without fetching the full
// node row. It is the database fallback behind the Redis secret cache.
func (s *Store) NodeIDForSecret(ctx context.Context, secret string) (string, error) {
	if strings.TrimSpace(secret) == "" {
		return "", ErrUnauthorized
	}
	var id string
	err := s.pool.QueryRow(ctx, `
		SELECT id::text FROM nodes WHERE agent_secret_hash = $1`, hashSecret(secret)).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrUnauthorized
	}
	if err != nil {
		return "", err
	}
	return id, nil
}

// NodeHeartbeatState returns the lightweight heartbeat fields a legacy agent
// expects (pending patch count and pending reboot state).
func (s *Store) NodeHeartbeatState(ctx context.Context, nodeID string) (int, bool, error) {
	var pending int
	var reboot bool
	err := s.pool.QueryRow(ctx, `
		SELECT
			(SELECT count(*)::int FROM available_patches
			 WHERE node_id = $1::uuid AND status IN ('pending','approved','caching','cached_ready','scheduled')
			   AND advisory_id <> 'OPENPATCH-SELFTEST'),
			pending_reboot
		FROM nodes WHERE id = $1::uuid`, nodeID).Scan(&pending, &reboot)
	return pending, reboot, err
}

// TouchPresence is the per-call PostgreSQL fallback used when Redis is absent.
func (s *Store) TouchPresence(ctx context.Context, presence model.NodePresence) error {
	status := presence.Status
	if status == "" {
		status = "online"
	}
	_, err := s.pool.Exec(ctx, `
		UPDATE nodes SET
			last_seen = now(),
			status = $2,
			pending_reboot = COALESCE($3, pending_reboot),
			ip_address = COALESCE(NULLIF($4, ''), ip_address),
			os_build = COALESCE(NULLIF($5, ''), os_build),
			agent_version = COALESCE(NULLIF($6, ''), agent_version),
			kernel_version = COALESCE(NULLIF($7, ''), kernel_version),
			agent_privilege = COALESCE(NULLIF($8, ''), agent_privilege),
			network_mode = COALESCE(NULLIF($9, ''), network_mode),
			arch = COALESCE(NULLIF($10, ''), arch),
			os_type = COALESCE(NULLIF($11, ''), os_type),
			updated_at = now()
		WHERE id = $1::uuid`,
		presence.NodeID, status, presence.PendingReboot, presence.IPAddress, presence.OSBuild,
		presence.AgentVersion, presence.KernelVersion, presence.AgentPrivilege, presence.NetworkMode, presence.Arch, presence.OSType)
	return err
}

// BulkTouchPresence applies the Redis presence flush in one statement. All
// nodes in the batch get the flush time as last_seen, which bounds staleness
// to the flush interval instead of a per-heartbeat row write.
func (s *Store) BulkTouchPresence(ctx context.Context, records []model.NodePresence) error {
	if len(records) == 0 {
		return nil
	}
	ids := make([]string, len(records))
	statuses := make([]string, len(records))
	reboots := make([]bool, len(records))
	hasReboot := make([]bool, len(records))
	ips := make([]string, len(records))
	osBuilds := make([]string, len(records))
	versions := make([]string, len(records))
	kernels := make([]string, len(records))
	privileges := make([]string, len(records))
	networkModes := make([]string, len(records))
	arches := make([]string, len(records))
	osTypes := make([]string, len(records))
	for i, record := range records {
		ids[i] = record.NodeID
		statuses[i] = record.Status
		if statuses[i] == "" {
			statuses[i] = "online"
		}
		if record.PendingReboot != nil {
			reboots[i] = *record.PendingReboot
			hasReboot[i] = true
		}
		ips[i] = record.IPAddress
		osBuilds[i] = record.OSBuild
		versions[i] = record.AgentVersion
		kernels[i] = record.KernelVersion
		privileges[i] = record.AgentPrivilege
		networkModes[i] = record.NetworkMode
		arches[i] = record.Arch
		osTypes[i] = record.OSType
	}
	_, err := s.pool.Exec(ctx, `
		UPDATE nodes n SET
			last_seen = now(),
			status = v.status,
			pending_reboot = CASE WHEN v.has_reboot THEN v.reboot ELSE n.pending_reboot END,
			ip_address = COALESCE(NULLIF(v.ip, ''), n.ip_address),
			os_build = COALESCE(NULLIF(v.os_build, ''), n.os_build),
			agent_version = COALESCE(NULLIF(v.agent_version, ''), n.agent_version),
			kernel_version = COALESCE(NULLIF(v.kernel_version, ''), n.kernel_version),
			agent_privilege = COALESCE(NULLIF(v.agent_privilege, ''), n.agent_privilege),
			network_mode = COALESCE(NULLIF(v.network_mode, ''), n.network_mode),
			arch = COALESCE(NULLIF(v.arch, ''), n.arch),
			os_type = COALESCE(NULLIF(v.os_type, ''), n.os_type),
			updated_at = now()
		FROM unnest($1::text[]::uuid[], $2::text[], $3::boolean[], $4::boolean[],
			$5::text[], $6::text[], $7::text[], $8::text[], $9::text[], $10::text[], $11::text[], $12::text[])
			AS v(id, status, reboot, has_reboot, ip, os_build, agent_version, kernel_version, agent_privilege, network_mode, arch, os_type)
		WHERE n.id = v.id`,
		ids, statuses, reboots, hasReboot, ips, osBuilds, versions, kernels, privileges, networkModes, arches, osTypes)
	return err
}

// ListAgentTasksForNode is ListAgentTasks split out for the v2 sync handler,
// which already resolved the node id (through the Redis secret cache) and can
// throttle the ensureTasks pass.
func (s *Store) ListAgentTasksForNode(ctx context.Context, nodeID, publicURL string, heartbeat, windowJitter time.Duration, ensure bool) ([]model.AgentTask, error) {
	if ensure {
		if err := s.ensureTasks(ctx, nodeID, time.Now().UTC(), "", false, windowJitter); err != nil {
			if errors.Is(err, ErrNotFound) {
				return nil, ErrUnauthorized
			}
			return nil, err
		}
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
		ORDER BY t.created_at`, nodeID)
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
