package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/openpatch/server/internal/model"
)

// RecordRotatedCertificate revokes every older active certificate for the
// node (reason "superseded") and stores the newly issued one in one
// transaction. The private key is never written here.
func (s *Store) RecordRotatedCertificate(ctx context.Context, nodeID, serial, fingerprint string, expires time.Time, ip string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx, `
		UPDATE agent_certificates
		SET revoked_at = now(), revoked_reason = 'superseded'
		WHERE node_id = $1::uuid AND serial <> $2 AND revoked_at IS NULL`,
		nodeID, serial); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO agent_certificates (serial, node_id, fingerprint, expires_at, issued_ip)
		VALUES ($1, $2::uuid, $3, $4, NULLIF($5,''))
		ON CONFLICT (serial) DO NOTHING`, serial, nodeID, fingerprint, expires, ip); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *Store) ListCertificates(ctx context.Context, nodeID, state string, limit int) ([]model.CertificateRecord, error) {
	if limit <= 0 || limit > 1000 {
		limit = 300
	}
	rows, err := s.pool.Query(ctx, `
		SELECT c.serial, c.node_id::text, COALESCE(n.hostname,''), c.fingerprint,
		       c.expires_at, c.revoked_at, c.revoked_reason, c.created_at
		FROM agent_certificates c
		LEFT JOIN nodes n ON n.id = c.node_id
		WHERE ($1 = '' OR c.node_id::text = $1)
		  AND ($2 = '' OR ($2 = 'revoked' AND c.revoked_at IS NOT NULL)
		                OR ($2 = 'active' AND c.revoked_at IS NULL AND c.expires_at > now())
		                OR ($2 = 'expired' AND c.revoked_at IS NULL AND c.expires_at <= now()))
		ORDER BY c.created_at DESC
		LIMIT $3`, nodeID, state, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []model.CertificateRecord{}
	for rows.Next() {
		var item model.CertificateRecord
		if err := rows.Scan(&item.Serial, &item.NodeID, &item.Hostname, &item.Fingerprint,
			&item.ExpiresAt, &item.RevokedAt, &item.Reason, &item.CreatedAt); err != nil {
			return nil, err
		}
		switch {
		case item.RevokedAt != nil:
			item.State = "revoked"
		case time.Now().After(item.ExpiresAt):
			item.State = "expired"
		default:
			item.State = "active"
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (s *Store) RevokeCertificate(ctx context.Context, serial, reason, actor string) error {
	if reason == "" {
		reason = "unspecified"
	}
	var nodeID string
	err := s.pool.QueryRow(ctx, `
		UPDATE agent_certificates
		SET revoked_at = now(), revoked_reason = $2
		WHERE serial = $1 AND revoked_at IS NULL
		RETURNING node_id::text`, serial, reason).Scan(&nodeID)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	_ = actor
	return nil
}

// RevokeNodeCertificates removes every active certificate for a node, used
// when a node is decommissioned or reports a suspected key compromise.
func (s *Store) RevokeNodeCertificates(ctx context.Context, nodeID, reason string) (int64, error) {
	if reason == "" {
		reason = "unspecified"
	}
	tag, err := s.pool.Exec(ctx, `
		UPDATE agent_certificates SET revoked_at = now(), revoked_reason = $2
		WHERE node_id::text = $1 AND revoked_at IS NULL`, nodeID, reason)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

type RevokedSerial struct {
	Serial    string
	RevokedAt time.Time
	Reason    string
}

func (s *Store) RevokedSerials(ctx context.Context) ([]RevokedSerial, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT serial, COALESCE(revoked_at, created_at), COALESCE(NULLIF(revoked_reason,''),'unspecified')
		FROM agent_certificates
		WHERE revoked_at IS NOT NULL
		ORDER BY revoked_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RevokedSerial{}
	for rows.Next() {
		var item RevokedSerial
		if err := rows.Scan(&item.Serial, &item.RevokedAt, &item.Reason); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// CertificateIsRevoked is the hot-path check used by the TLS verifier.
func (s *Store) CertificateIsRevoked(ctx context.Context, serial string) (bool, error) {
	var revoked bool
	err := s.pool.QueryRow(ctx, `
		SELECT EXISTS (SELECT 1 FROM agent_certificates WHERE serial = $1 AND revoked_at IS NOT NULL)`,
		serial).Scan(&revoked)
	return revoked, err
}
