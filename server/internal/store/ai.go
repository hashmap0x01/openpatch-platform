package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/openpatch/server/internal/model"
)

// AISettingsRecord is the storage shape. APIKeyEncrypted is the only secret;
// callers decrypt it and never return it.
type AISettingsRecord struct {
	Enabled         bool
	BaseURL         string
	Model           string
	APIKeyEncrypted string
	UpdatedBy       string
	UpdatedAt       time.Time
}

func (s *Store) GetAISettings(ctx context.Context) (*AISettingsRecord, error) {
	var record AISettingsRecord
	err := s.pool.QueryRow(ctx, `
		SELECT enabled, base_url, model, api_key_encrypted, updated_by, updated_at
		FROM ai_settings WHERE id = TRUE`).Scan(
		&record.Enabled, &record.BaseURL, &record.Model,
		&record.APIKeyEncrypted, &record.UpdatedBy, &record.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &record, nil
}

func (s *Store) SaveAISettings(ctx context.Context, update model.AIUpdate, encryptedKey, actor string) (*AISettingsRecord, error) {
	baseURL := strings.TrimSpace(update.BaseURL)
	modelName := strings.TrimSpace(update.Model)
	if baseURL == "" {
		return nil, errors.New("base URL is required")
	}
	if modelName == "" {
		return nil, errors.New("model is required")
	}
	var record AISettingsRecord
	err := s.pool.QueryRow(ctx, `
		INSERT INTO ai_settings (id, enabled, base_url, model, api_key_encrypted, updated_by, updated_at)
		VALUES (TRUE, $1, $2, $3, $4, $5, now())
		ON CONFLICT (id) DO UPDATE SET
			enabled = EXCLUDED.enabled,
			base_url = EXCLUDED.base_url,
			model = EXCLUDED.model,
			api_key_encrypted = EXCLUDED.api_key_encrypted,
			updated_by = EXCLUDED.updated_by,
			updated_at = now()
		RETURNING enabled, base_url, model, api_key_encrypted, updated_by, updated_at`,
		update.Enabled, baseURL, modelName, encryptedKey, actor).Scan(
		&record.Enabled, &record.BaseURL, &record.Model,
		&record.APIKeyEncrypted, &record.UpdatedBy, &record.UpdatedAt)
	if err != nil {
		return nil, fmt.Errorf("save AI settings: %w", err)
	}
	return &record, nil
}

// ExposureTrend returns one row per day for the overview chart. It is derived
// from real detection, remediation and install timestamps; days before any
// data simply show zero rather than an invented curve.
func (s *Store) ExposureTrend(ctx context.Context, days int) ([]model.TrendPoint, error) {
	if days < 7 {
		days = 7
	}
	if days > 180 {
		days = 180
	}
	rows, err := s.pool.Query(ctx, `
		WITH span AS (
			SELECT generate_series(
				(current_date - ($1::int - 1) * interval '1 day')::date,
				current_date,
				interval '1 day'
			)::date AS day
		)
		SELECT
			to_char(span.day, 'YYYY-MM-DD'),
			(SELECT count(*)::int FROM node_vulnerabilities nv
			 WHERE nv.detected_at::date <= span.day
			   AND nv.status = 'open'
			   AND (nv.remediated_at IS NULL OR nv.remediated_at::date > span.day)),
			(SELECT count(*)::int FROM available_patches ap
			 WHERE ap.created_at::date <= span.day
			   AND (ap.installed_at IS NULL OR ap.installed_at::date > span.day)
			   AND ap.status NOT IN ('installed', 'rolled_back'))
		FROM span
		ORDER BY span.day`, days)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]model.TrendPoint, 0, days)
	for rows.Next() {
		var point model.TrendPoint
		if err := rows.Scan(&point.Date, &point.Vulnerabilities, &point.Patches); err != nil {
			return nil, err
		}
		out = append(out, point)
	}
	return out, rows.Err()
}
