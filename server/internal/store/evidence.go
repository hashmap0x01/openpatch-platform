package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/openpatch/server/internal/model"
)

func (s *Store) SaveEvidencePack(ctx context.Context, nodeID, scope, framework, generatedBy, note, signerKeyID, sha256, payloadJSON string, generatedAt, expiresAt time.Time) (*model.EvidencePackRecord, error) {
	var record model.EvidencePackRecord
	err := s.pool.QueryRow(ctx, `
		INSERT INTO evidence_packs (
			node_id, scope, framework, generated_by, note, signer_key_id,
			sha256, payload_json, generated_at, expires_at
		) VALUES ($1::uuid, $2, $3, $4, $5, $6, $7, $8, $9, $10)
		RETURNING id::text, node_id::text, scope, framework, generated_by, note,
		          signer_key_id, sha256, generated_at, expires_at`,
		nodeID, scope, framework, generatedBy, note, signerKeyID, sha256,
		payloadJSON, generatedAt, expiresAt).Scan(
		&record.ID, &record.NodeID, &record.Scope, &record.Framework, &record.GeneratedBy,
		&record.Note, &record.SignerKeyID, &record.SHA256, &record.GeneratedAt, &record.ExpiresAt)
	if err != nil {
		return nil, err
	}
	record.PayloadJSON = payloadJSON
	return &record, nil
}

func (s *Store) ListEvidencePacks(ctx context.Context, nodeID string, limit int) ([]model.EvidencePackRecord, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	query := `
		SELECT e.id::text, e.node_id::text, COALESCE(n.hostname, ''), e.scope, e.framework,
		       e.generated_by, e.note, e.signer_key_id, e.sha256, e.generated_at, e.expires_at
		FROM evidence_packs e LEFT JOIN nodes n ON n.id = e.node_id
		WHERE e.expires_at > now()`
	args := []any{}
	if nodeID != "" {
		args = append(args, nodeID)
		query += " AND e.node_id::text = $1"
	}
	args = append(args, limit)
	query += " ORDER BY e.generated_at DESC LIMIT $" + itoa(len(args))
	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.EvidencePackRecord{}
	for rows.Next() {
		var item model.EvidencePackRecord
		if err := rows.Scan(&item.ID, &item.NodeID, &item.NodeHostname, &item.Scope,
			&item.Framework, &item.GeneratedBy, &item.Note, &item.SignerKeyID,
			&item.SHA256, &item.GeneratedAt, &item.ExpiresAt); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (s *Store) GetEvidencePack(ctx context.Context, id string) (*model.EvidencePackRecord, error) {
	var item model.EvidencePackRecord
	err := s.pool.QueryRow(ctx, `
		SELECT e.id::text, e.node_id::text, COALESCE(n.hostname, ''), e.scope, e.framework,
		       e.generated_by, e.note, e.signer_key_id, e.sha256, e.generated_at, e.expires_at,
		       e.payload_json
		FROM evidence_packs e LEFT JOIN nodes n ON n.id = e.node_id
		WHERE e.id::text = $1`, id).Scan(
		&item.ID, &item.NodeID, &item.NodeHostname, &item.Scope, &item.Framework,
		&item.GeneratedBy, &item.Note, &item.SignerKeyID, &item.SHA256,
		&item.GeneratedAt, &item.ExpiresAt, &item.PayloadJSON)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &item, nil
}

func (s *Store) PruneEvidencePacks(ctx context.Context, now time.Time) (int, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM evidence_packs WHERE expires_at <= $1`, now)
	if err != nil {
		return 0, err
	}
	return int(tag.RowsAffected()), nil
}

// ListNodeAuditLogs returns recent audit rows directly or indirectly tied to a
// node (target_id is the node or metadata mentions the node id).
func (s *Store) ListNodeAuditLogs(ctx context.Context, nodeID string, limit int) ([]model.AuditLog, error) {
	if limit <= 0 || limit > 1000 {
		limit = 300
	}
	rows, err := s.pool.Query(ctx, `
		SELECT id, COALESCE(actor_id, ''), actor_type, action, COALESCE(target_type, ''),
		       COALESCE(target_id, ''), metadata, COALESCE(ip_address, ''), created_at
		FROM audit_logs
		WHERE target_id = $1 OR metadata::text ILIKE '%' || $1 || '%'
		ORDER BY created_at DESC
		LIMIT $2`, nodeID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	logs := []model.AuditLog{}
	for rows.Next() {
		var item model.AuditLog
		if err := rows.Scan(&item.ID, &item.ActorID, &item.ActorType, &item.Action,
			&item.TargetType, &item.TargetID, &item.Metadata, &item.IPAddress, &item.CreatedAt); err != nil {
			return nil, err
		}
		logs = append(logs, item)
	}
	return logs, rows.Err()
}
