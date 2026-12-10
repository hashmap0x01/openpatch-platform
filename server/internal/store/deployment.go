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
)

const deploymentColumns = `
	id::text, method, ring_id, status, COALESCE(token_id::text,''), token_prefix,
	target_count, targets, artifact_name, created_by, dispatched_at,
	COALESCE(last_error,''), created_at, updated_at`

func scanDeployment(row pgx.Row) (*model.DeploymentJob, error) {
	var job model.DeploymentJob
	var raw []byte
	err := row.Scan(
		&job.ID, &job.Method, &job.RingID, &job.Status, &job.TokenID, &job.TokensPrefix,
		&job.TargetCount, &raw, &job.ArtifactName, &job.CreatedBy, &job.DispatchedAt,
		&job.LastError, &job.CreatedAt, &job.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 {
		raw = []byte("[]")
	}
	if err := json.Unmarshal(raw, &job.Targets); err != nil {
		return nil, fmt.Errorf("decode deployment targets: %w", err)
	}
	if job.Targets == nil {
		job.Targets = []model.DeploymentTarget{}
	}
	if job.TargetCount == 0 {
		job.TargetCount = len(job.Targets)
	}
	job.PendingCount = len(job.Targets)
	return &job, nil
}

func (s *Store) CreateDeploymentJob(
	ctx context.Context,
	method, ring, tokenID, tokenPrefix, artifactName, createdBy string,
	targets []model.DeploymentTarget,
) (*model.DeploymentJob, error) {
	stored := make([]model.DeploymentTarget, 0, len(targets))
	for _, target := range targets {
		// Only static directory fields are persisted. Live enrollment state is
		// recomputed on every read so a job cannot keep a stale "pending" flag.
		stored = append(stored, model.DeploymentTarget{
			Hostname: target.Hostname,
			FQDN:     target.FQDN,
			OU:       target.OU,
			OS:       target.OS,
			Ring:     target.Ring,
		})
	}
	payload, err := json.Marshal(stored)
	if err != nil {
		return nil, err
	}
	row := s.pool.QueryRow(ctx, `
		INSERT INTO deployment_jobs
			(method, ring_id, status, token_id, token_prefix, target_count, targets, artifact_name, created_by)
		VALUES ($1, $2, 'ready', NULLIF($3,'')::uuid, $4, $5, $6::jsonb, $7, $8)
		RETURNING `+deploymentColumns,
		method, ring, tokenID, tokenPrefix, len(stored), string(payload), artifactName, createdBy)
	job, err := scanDeployment(row)
	if err != nil {
		return nil, fmt.Errorf("insert deployment job: %w", err)
	}
	return job, nil
}

func (s *Store) ListDeploymentJobs(ctx context.Context, limit int) ([]model.DeploymentJob, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.pool.Query(ctx, `
		SELECT `+deploymentColumns+`
		FROM deployment_jobs
		ORDER BY created_at DESC
		LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	jobs := []model.DeploymentJob{}
	for rows.Next() {
		job, err := scanDeployment(rows)
		if err != nil {
			return nil, err
		}
		jobs = append(jobs, *job)
	}
	return jobs, rows.Err()
}

func (s *Store) GetDeploymentJob(ctx context.Context, id string) (*model.DeploymentJob, error) {
	job, err := scanDeployment(s.pool.QueryRow(ctx, `
		SELECT `+deploymentColumns+` FROM deployment_jobs WHERE id::text = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return job, err
}

func (s *Store) UpdateDeploymentJobStatus(ctx context.Context, id, status, lastError string) (*model.DeploymentJob, error) {
	allowed := map[string]bool{
		"ready": true, "dispatched": true, "complete": true, "cancelled": true, "failed": true,
	}
	if !allowed[status] {
		return nil, fmt.Errorf("unsupported deployment status %q", status)
	}
	tag, err := s.pool.Exec(ctx, `
		UPDATE deployment_jobs SET
			status = $2,
			last_error = $3,
			dispatched_at = CASE WHEN $2 = 'dispatched' AND dispatched_at IS NULL THEN now() ELSE dispatched_at END,
			updated_at = now()
		WHERE id::text = $1`, id, status, truncate(lastError, 1000))
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		return nil, ErrNotFound
	}
	return s.GetDeploymentJob(ctx, id)
}

// NodeEnrollmentStates returns one row per discovered or enrolled hostname.
// The caller overlays this on AD discovery and deployment targets so operators
// can see "pending enrollment" separately from a real offline heartbeat.
func (s *Store) NodeEnrollmentStates(ctx context.Context, hostnames []string) (map[string]model.NodeEnrollmentState, error) {
	states := map[string]model.NodeEnrollmentState{}
	keys := make([]string, 0, len(hostnames))
	seen := map[string]bool{}
	for _, host := range hostnames {
		host = strings.ToLower(strings.TrimSpace(host))
		if host == "" || seen[host] {
			continue
		}
		seen[host] = true
		keys = append(keys, host)
	}
	if len(keys) == 0 {
		return states, nil
	}
	rows, err := s.pool.Query(ctx, fmt.Sprintf(`
		SELECT n.id::text, n.hostname, COALESCE(n.fqdn,''),
			(n.agent_secret_hash IS NOT NULL OR COALESCE(n.agent_version,'') <> ''),
			CASE WHEN n.status <> 'offline' AND (n.last_seen IS NULL OR n.last_seen < now() - %s)
			     THEN 'offline' ELSE n.status END,
			COALESCE(n.agent_version,''), COALESCE(n.ring_id,''), n.last_seen,
			CASE WHEN n.last_seen IS NULL THEN NULL
			     ELSE GREATEST(0, EXTRACT(EPOCH FROM (now() - n.last_seen))::bigint) END
		FROM nodes n
		WHERE lower(n.hostname) = ANY($1::text[])
		   OR lower(COALESCE(n.fqdn,'')) = ANY($1::text[])`, staleLiteral(s.staleAfter)), keys)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var state model.NodeEnrollmentState
		var fqdn string
		if err := rows.Scan(&state.NodeID, &state.Hostname, &fqdn, &state.Enrolled,
			&state.Status, &state.AgentVersion, &state.RingID, &state.LastSeen, &state.LastSeenAgo); err != nil {
			return nil, err
		}
		states[strings.ToLower(state.Hostname)] = state
		if fqdn != "" {
			states[strings.ToLower(fqdn)] = state
		}
	}
	return states, rows.Err()
}

// DeploymentRevision returns the updated time and token id, used by the API to
// decide whether cancelling a job should also revoke its token.
type DeploymentRevision struct {
	ID        string
	TokenID   string
	Status    string
	UpdatedAt time.Time
}

func (s *Store) DeploymentRevision(ctx context.Context, id string) (*DeploymentRevision, error) {
	var out DeploymentRevision
	err := s.pool.QueryRow(ctx, `
		SELECT id::text, COALESCE(token_id::text,''), status, updated_at
		FROM deployment_jobs WHERE id::text = $1`, id).
		Scan(&out.ID, &out.TokenID, &out.Status, &out.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &out, err
}
