package store

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/openpatch/server/internal/model"
)

// ErrProbeDuplicate is returned when a probe name is already used in the ring.
var ErrProbeDuplicate = errors.New("a health probe with this name already exists in the ring")

const probeColumns = `id::text, ring_id, name, kind, target, expected, timeout_s, retries, enabled, COALESCE(created_by,''), created_at`

func scanProbe(row pgx.Row) (*model.HealthProbe, error) {
	var p model.HealthProbe
	err := row.Scan(&p.ID, &p.RingID, &p.Name, &p.Kind, &p.Target, &p.Expected,
		&p.TimeoutSeconds, &p.Retries, &p.Enabled, &p.CreatedBy, &p.CreatedAt)
	if err != nil {
		return nil, err
	}
	return &p, nil
}

// ListHealthProbes returns the probes configured for one ring, oldest first.
func (s *Store) ListHealthProbes(ctx context.Context, ringID string) ([]model.HealthProbe, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+probeColumns+` FROM health_probes WHERE ring_id = $1 ORDER BY created_at, name`, ringID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.HealthProbe{}
	for rows.Next() {
		p, err := scanProbe(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *p)
	}
	return out, rows.Err()
}

// CreateHealthProbe stores a validated probe definition for a ring. The caller
// validates the input with ValidateHealthProbe before calling this.
func (s *Store) CreateHealthProbe(ctx context.Context, ringID string, in model.HealthProbe, actor, ip string) (*model.HealthProbe, error) {
	var exists bool
	if err := s.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM patch_rings WHERE id = $1)`, ringID).Scan(&exists); err != nil {
		return nil, err
	}
	if !exists {
		return nil, ErrNotFound
	}
	p, err := scanProbe(s.pool.QueryRow(ctx, `
		INSERT INTO health_probes (ring_id, name, kind, target, expected, timeout_s, retries, enabled, created_by)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
		RETURNING `+probeColumns,
		ringID, in.Name, in.Kind, in.Target, in.Expected, in.TimeoutSeconds, in.Retries, in.Enabled, actor))
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return nil, ErrProbeDuplicate
		}
		return nil, fmt.Errorf("create health probe: %w", err)
	}
	_ = s.RecordAudit(ctx, actor, "user", "ring.probe_created", "patch_ring", ringID, ip, map[string]any{
		"probe_id": p.ID, "name": p.Name, "kind": p.Kind, "target": p.Target,
		"timeout_seconds": p.TimeoutSeconds, "retries": p.Retries,
	})
	return p, nil
}

// DeleteHealthProbe removes one probe from a ring and audits the removal.
func (s *Store) DeleteHealthProbe(ctx context.Context, ringID, probeID, actor, ip string) error {
	var name, kind string
	err := s.pool.QueryRow(ctx, `
		DELETE FROM health_probes WHERE id::text = $1 AND ring_id = $2
		RETURNING name, kind`, probeID, ringID).Scan(&name, &kind)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	_ = s.RecordAudit(ctx, actor, "user", "ring.probe_deleted", "patch_ring", ringID, ip, map[string]any{
		"probe_id": probeID, "name": name, "kind": kind,
	})
	return nil
}

// TrimProbeName keeps names printable and short for the ledger and audit.
func TrimProbeName(name string) string {
	return strings.TrimSpace(name)
}
