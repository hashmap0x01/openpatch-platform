// Air-gap transfer ledger queries. The archive bytes live on the bundle
// volume; these rows are the audit-friendly index shown in the console.

package store

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"

	"github.com/openpatch/server/internal/model"
)

func (s *Store) CreateBundleTransfer(ctx context.Context, item model.BundleTransfer) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO bundle_transfers
			(id, filename, direction, size_bytes, sha256, status, file_count,
			 artifact_count, signer_fingerprint, created_by, error)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
		item.ID, item.Filename, item.Direction, item.SizeBytes, item.SHA256, item.Status,
		item.FileCount, item.ArtifactCount, item.SignerFingerprint, item.CreatedBy, item.Error)
	return err
}

func (s *Store) UpdateBundleTransfer(ctx context.Context, id, status, errText string) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE bundle_transfers
		SET status = $2, error = $3, updated_at = now()
		WHERE id = $1`, id, status, errText)
	return err
}

func (s *Store) ListBundleTransfers(ctx context.Context, limit int) ([]model.BundleTransfer, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.pool.Query(ctx, `
		SELECT id, filename, direction, size_bytes, sha256, status, file_count,
		       artifact_count, signer_fingerprint, created_by, error, created_at
		FROM bundle_transfers
		ORDER BY created_at DESC
		LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []model.BundleTransfer{}
	for rows.Next() {
		var item model.BundleTransfer
		if err := rows.Scan(&item.ID, &item.Filename, &item.Direction, &item.SizeBytes,
			&item.SHA256, &item.Status, &item.FileCount, &item.ArtifactCount,
			&item.SignerFingerprint, &item.CreatedBy, &item.Error, &item.CreatedAt); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (s *Store) GetBundleTransfer(ctx context.Context, id string) (*model.BundleTransfer, error) {
	var item model.BundleTransfer
	err := s.pool.QueryRow(ctx, `
		SELECT id, filename, direction, size_bytes, sha256, status, file_count,
		       artifact_count, signer_fingerprint, created_by, error, created_at
		FROM bundle_transfers
		WHERE id = $1`, id).Scan(
		&item.ID, &item.Filename, &item.Direction, &item.SizeBytes, &item.SHA256,
		&item.Status, &item.FileCount, &item.ArtifactCount, &item.SignerFingerprint,
		&item.CreatedBy, &item.Error, &item.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &item, nil
}
