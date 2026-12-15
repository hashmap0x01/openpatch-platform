package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/openpatch/server/internal/model"
)

const apiTokenPrefixLen = len("op_api_") + 8

// generateAPIToken returns a new bearer token, the short display prefix and
// the SHA-256 hash that is persisted. The plaintext is never stored.
func generateAPIToken() (token, prefix, hash string, err error) {
	raw := make([]byte, 32)
	if _, err = rand.Read(raw); err != nil {
		return "", "", "", err
	}
	token = "op_api_" + base64.RawURLEncoding.EncodeToString(raw)
	prefix = token[:apiTokenPrefixLen]
	hash = hashAPIToken(token)
	return token, prefix, hash, nil
}

func hashAPIToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// CreateAPIToken issues a scoped API token. expiresAt nil means the token does
// not expire until it is revoked.
func (s *Store) CreateAPIToken(ctx context.Context, name, scope, createdBy string, expiresAt *time.Time) (*model.APITokenIssued, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, errors.New("name is required")
	}
	if len(name) > 120 {
		return nil, errors.New("name must be 120 characters or fewer")
	}
	if _, ok := model.APITokenScopeRole(scope); !ok {
		return nil, fmt.Errorf("scope must be one of %s", strings.Join(model.APITokenScopeNames(), ", "))
	}
	token, prefix, hash, err := generateAPIToken()
	if err != nil {
		return nil, err
	}
	var issued model.APITokenIssued
	err = s.pool.QueryRow(ctx, `
		INSERT INTO api_tokens (name, token_prefix, token_hash, scope, created_by, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6)
		RETURNING id::text, name, token_prefix, scope, created_by, expires_at,
		          revoked_at, revoked_by, last_used_at, COALESCE(last_used_ip,''), created_at`,
		name, prefix, hash, scope, createdBy, expiresAt).
		Scan(&issued.ID, &issued.Name, &issued.TokenPrefix, &issued.Scope, &issued.CreatedBy,
			&issued.ExpiresAt, &issued.RevokedAt, &issued.RevokedBy, &issued.LastUsedAt,
			&issued.LastUsedIP, &issued.CreatedAt)
	if err != nil {
		return nil, err
	}
	issued.Token = token
	issued.ComputeState(time.Now())
	return &issued, nil
}

// ListAPITokens returns token metadata newest first. Hashes and plaintext are
// never selected.
func (s *Store) ListAPITokens(ctx context.Context, limit int) ([]model.APIToken, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.pool.Query(ctx, `
		SELECT id::text, name, token_prefix, scope, created_by, expires_at,
		       revoked_at, revoked_by, last_used_at, COALESCE(last_used_ip,''), created_at
		FROM api_tokens
		ORDER BY created_at DESC
		LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	now := time.Now()
	out := []model.APIToken{}
	for rows.Next() {
		var t model.APIToken
		if err := rows.Scan(&t.ID, &t.Name, &t.TokenPrefix, &t.Scope, &t.CreatedBy,
			&t.ExpiresAt, &t.RevokedAt, &t.RevokedBy, &t.LastUsedAt, &t.LastUsedIP, &t.CreatedAt); err != nil {
			return nil, err
		}
		t.ComputeState(now)
		out = append(out, t)
	}
	return out, rows.Err()
}

// RevokeAPIToken permanently disables a token. Revoking an already revoked
// token is a no-op; an unknown id returns ErrNotFound.
func (s *Store) RevokeAPIToken(ctx context.Context, id, revokedBy string) error {
	tag, err := s.pool.Exec(ctx, `
		UPDATE api_tokens SET revoked_at = now(), revoked_by = $2
		WHERE id::text = $1 AND revoked_at IS NULL`, id, revokedBy)
	if err != nil {
		return err
	}
	if tag.RowsAffected() > 0 {
		return nil
	}
	var exists int
	err = s.pool.QueryRow(ctx, `SELECT 1 FROM api_tokens WHERE id::text = $1`, id).Scan(&exists)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	return err
}

// AuthenticateAPIToken resolves a scoped API bearer token, rejects revoked or
// expired tokens, and records the last-used timestamp and source address.
func (s *Store) AuthenticateAPIToken(ctx context.Context, token, ip string) (*model.APIToken, error) {
	var t model.APIToken
	err := s.pool.QueryRow(ctx, `
		UPDATE api_tokens
		SET last_used_at = now(), last_used_ip = NULLIF($2, '')
		WHERE token_hash = $1
		  AND revoked_at IS NULL
		  AND (expires_at IS NULL OR expires_at > now())
		RETURNING id::text, name, token_prefix, scope, created_by, expires_at,
		          revoked_at, revoked_by, last_used_at, COALESCE(last_used_ip,''), created_at`,
		hashAPIToken(strings.TrimSpace(token)), ip).
		Scan(&t.ID, &t.Name, &t.TokenPrefix, &t.Scope, &t.CreatedBy,
			&t.ExpiresAt, &t.RevokedAt, &t.RevokedBy, &t.LastUsedAt, &t.LastUsedIP, &t.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrInvalidCredentials
	}
	if err != nil {
		return nil, err
	}
	t.ComputeState(time.Now())
	return &t, nil
}
