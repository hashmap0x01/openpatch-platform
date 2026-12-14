package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// MFAState is the operator-facing summary of one account's second factor.
type MFAState struct {
	Enabled                bool       `json:"enabled"`
	Pending                bool       `json:"pending"`
	ConfirmedAt            *time.Time `json:"confirmed_at,omitempty"`
	LastUsedAt             *time.Time `json:"last_used_at,omitempty"`
	RecoveryCodesRemaining int        `json:"recovery_codes_remaining"`
}

// MFAState reads the enrollment without returning the secret.
func (s *Store) MFAState(ctx context.Context, userID string) (*MFAState, error) {
	state := &MFAState{}
	var confirmed *time.Time
	var lastUsed *time.Time
	err := s.pool.QueryRow(ctx, `
		SELECT confirmed_at IS NOT NULL, confirmed_at IS NULL, confirmed_at, last_used_at
		FROM user_mfa WHERE user_id = $1::uuid`, userID).Scan(
		&state.Enabled, &state.Pending, &confirmed, &lastUsed)
	if errors.Is(err, pgx.ErrNoRows) {
		return state, nil
	}
	if err != nil {
		return nil, err
	}
	state.ConfirmedAt = confirmed
	state.LastUsedAt = lastUsed
	if err := s.pool.QueryRow(ctx, `
		SELECT count(*)::int FROM mfa_recovery_codes
		WHERE user_id = $1::uuid AND used_at IS NULL`, userID).Scan(&state.RecoveryCodesRemaining); err != nil {
		return nil, err
	}
	return state, nil
}

// MFASecret returns the sealed secret and whether the enrollment is confirmed.
func (s *Store) MFASecret(ctx context.Context, userID string) (string, bool, error) {
	var cipher string
	var confirmed bool
	err := s.pool.QueryRow(ctx, `
		SELECT secret_ciphertext, confirmed_at IS NOT NULL
		FROM user_mfa WHERE user_id = $1::uuid`, userID).Scan(&cipher, &confirmed)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", false, ErrNotFound
	}
	return cipher, confirmed, err
}

// SaveMFAEnrollment stores a new unconfirmed secret. An already-confirmed
// account must disable first, so a stolen session cannot silently re-enroll.
func (s *Store) SaveMFAEnrollment(ctx context.Context, userID, ciphertext string) error {
	tag, err := s.pool.Exec(ctx, `
		INSERT INTO user_mfa (user_id, secret_ciphertext)
		VALUES ($1::uuid, $2)
		ON CONFLICT (user_id) DO UPDATE
		SET secret_ciphertext = EXCLUDED.secret_ciphertext,
		    confirmed_at = NULL, last_used_at = NULL, created_at = now()
		WHERE user_mfa.confirmed_at IS NULL`, userID, ciphertext)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return errors.New("two-step sign-in is already enabled for this account")
	}
	return nil
}

// ConfirmMFA marks the enrollment active.
func (s *Store) ConfirmMFA(ctx context.Context, userID string) error {
	tag, err := s.pool.Exec(ctx, `
		UPDATE user_mfa SET confirmed_at = now(), last_used_at = now()
		WHERE user_id = $1::uuid AND confirmed_at IS NULL`, userID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// DisableMFA removes the secret and all recovery codes.
func (s *Store) DisableMFA(ctx context.Context, userID string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `DELETE FROM user_mfa WHERE user_id = $1::uuid`, userID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM mfa_recovery_codes WHERE user_id = $1::uuid`, userID); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// ReplaceRecoveryCodes rotates the one-time recovery codes.
func (s *Store) ReplaceRecoveryCodes(ctx context.Context, userID string, hashes []string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `DELETE FROM mfa_recovery_codes WHERE user_id = $1::uuid`, userID); err != nil {
		return err
	}
	for _, hash := range hashes {
		if _, err := tx.Exec(ctx, `
			INSERT INTO mfa_recovery_codes (user_id, code_hash) VALUES ($1::uuid, $2)`,
			userID, hash); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

// ConsumeRecoveryCode burns a matching unused code. It returns false when the
// code is unknown or has already been used.
func (s *Store) ConsumeRecoveryCode(ctx context.Context, userID, hash string) (bool, error) {
	tag, err := s.pool.Exec(ctx, `
		UPDATE mfa_recovery_codes SET used_at = now()
		WHERE user_id = $1::uuid AND code_hash = $2 AND used_at IS NULL`, userID, hash)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}

// TouchMFA records a successful code use.
func (s *Store) TouchMFA(ctx context.Context, userID string) {
	_, _ = s.pool.Exec(ctx, `UPDATE user_mfa SET last_used_at = now() WHERE user_id = $1::uuid`, userID)
}

// CreateMFAChallenge stores a short-lived login challenge between the password
// step and the authenticator-code step.
func (s *Store) CreateMFAChallenge(ctx context.Context, id, userID string, ttl time.Duration) (time.Time, error) {
	var expires time.Time
	err := s.pool.QueryRow(ctx, `
		INSERT INTO mfa_challenges (id, user_id, expires_at)
		VALUES ($1, $2::uuid, now() + $3::interval)
		RETURNING expires_at`, id, userID, ttl.String()).Scan(&expires)
	return expires, err
}

// MFAChallenge reads a challenge's state. ErrNotFound means expired or unknown.
func (s *Store) MFAChallenge(ctx context.Context, id string) (string, time.Time, int, bool, error) {
	var userID string
	var expires time.Time
	var attempts int
	var consumed bool
	err := s.pool.QueryRow(ctx, `
		SELECT user_id::text, expires_at, attempts, consumed_at IS NOT NULL
		FROM mfa_challenges WHERE id = $1 AND expires_at > now()`, id).Scan(
		&userID, &expires, &attempts, &consumed)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", time.Time{}, 0, false, ErrNotFound
	}
	return userID, expires, attempts, consumed, err
}

// FailMFAChallenge counts a wrong code and burns the challenge after five.
func (s *Store) FailMFAChallenge(ctx context.Context, id string) {
	_, _ = s.pool.Exec(ctx, `
		UPDATE mfa_challenges SET attempts = attempts + 1,
		    consumed_at = CASE WHEN attempts + 1 >= 5 THEN now() ELSE consumed_at END
		WHERE id = $1`, id)
}

// ConsumeMFAChallenge marks a challenge used so it cannot be replayed.
func (s *Store) ConsumeMFAChallenge(ctx context.Context, id string) {
	_, _ = s.pool.Exec(ctx, `UPDATE mfa_challenges SET consumed_at = now() WHERE id = $1`, id)
}

// CleanupMFAChallenges removes challenges older than a day.
func (s *Store) CleanupMFAChallenges(ctx context.Context) {
	_, _ = s.pool.Exec(ctx, `DELETE FROM mfa_challenges WHERE created_at < now() - interval '1 day'`)
}
