package store

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/jackc/pgx/v5"

	"github.com/openpatch/server/internal/model"
)

// NotificationTarget pairs a channel with its sealed signing secret. The
// secret never leaves the server and is not part of the JSON API.
type NotificationTarget struct {
	model.NotificationChannel
	SecretCiphertext string
}

const notificationColumns = `
	id::text, name, kind, url, COALESCE(chat_id, ''), events, enabled, secret_ciphertext <> '',
	created_at, updated_at, secret_ciphertext`

func scanNotificationChannel(row pgx.Row) (*model.NotificationChannel, string, error) {
	var channel model.NotificationChannel
	var cipher string
	err := row.Scan(&channel.ID, &channel.Name, &channel.Kind, &channel.URL, &channel.ChatID,
		&channel.Events, &channel.Enabled, &channel.SecretSet, &channel.CreatedAt,
		&channel.UpdatedAt, &cipher)
	if err != nil {
		return nil, "", err
	}
	if channel.Events == nil {
		channel.Events = []string{}
	}
	return &channel, cipher, nil
}

// ListNotificationChannels returns configured webhooks without secrets.
func (s *Store) ListNotificationChannels(ctx context.Context) ([]model.NotificationChannel, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id::text, name, kind, url, COALESCE(chat_id, ''), events, enabled, secret_ciphertext <> '',
		       created_at, updated_at
		FROM notification_channels ORDER BY created_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	channels := []model.NotificationChannel{}
	for rows.Next() {
		var channel model.NotificationChannel
		if err := rows.Scan(&channel.ID, &channel.Name, &channel.Kind, &channel.URL, &channel.ChatID,
			&channel.Events, &channel.Enabled, &channel.SecretSet, &channel.CreatedAt,
			&channel.UpdatedAt); err != nil {
			return nil, err
		}
		if channel.Events == nil {
			channel.Events = []string{}
		}
		channels = append(channels, channel)
	}
	return channels, rows.Err()
}

// NotificationChannel reads one channel and its sealed signing secret.
func (s *Store) NotificationChannel(ctx context.Context, id string) (*NotificationTarget, error) {
	channel, cipher, err := scanNotificationChannel(s.pool.QueryRow(ctx, `
		SELECT `+notificationColumns+` FROM notification_channels WHERE id = $1::uuid`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &NotificationTarget{NotificationChannel: *channel, SecretCiphertext: cipher}, nil
}

// ChannelsForEvent returns every enabled channel subscribed to an event.
func (s *Store) ChannelsForEvent(ctx context.Context, event string) ([]NotificationTarget, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT `+notificationColumns+`
		FROM notification_channels
		WHERE enabled AND $1 = ANY(events)
		ORDER BY created_at`, event)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	targets := []NotificationTarget{}
	for rows.Next() {
		var channel model.NotificationChannel
		var cipher string
		if err := rows.Scan(&channel.ID, &channel.Name, &channel.Kind, &channel.URL, &channel.ChatID,
			&channel.Events, &channel.Enabled, &channel.SecretSet, &channel.CreatedAt,
			&channel.UpdatedAt, &cipher); err != nil {
			return nil, err
		}
		targets = append(targets, NotificationTarget{NotificationChannel: channel, SecretCiphertext: cipher})
	}
	return targets, rows.Err()
}

// CreateNotificationChannel stores a new webhook.
func (s *Store) CreateNotificationChannel(ctx context.Context, input model.NotificationChannelInput, cipher string) (*model.NotificationChannel, error) {
	events := input.Events
	if len(events) == 0 {
		events = []string{"patch.failed", "rollout.paused"}
	}
	enabled := true
	if input.Enabled != nil {
		enabled = *input.Enabled
	}
	channel, _, err := scanNotificationChannel(s.pool.QueryRow(ctx, `
		INSERT INTO notification_channels (name, kind, url, chat_id, secret_ciphertext, events, enabled)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		RETURNING `+notificationColumns, input.Name, input.Kind, input.URL, input.ChatID, cipher, events, enabled))
	return channel, err
}

// UpdateNotificationChannel replaces the editable fields. An empty secret
// keeps the existing one so the UI never has to echo it back.
func (s *Store) UpdateNotificationChannel(ctx context.Context, id string, input model.NotificationChannelInput, cipher string) (*model.NotificationChannel, error) {
	channel, _, err := scanNotificationChannel(s.pool.QueryRow(ctx, `
		UPDATE notification_channels SET
			name = COALESCE(NULLIF($2,''), name),
			kind = COALESCE(NULLIF($3,''), kind),
			url = COALESCE(NULLIF($4,''), url),
			chat_id = COALESCE(NULLIF($5,''), chat_id),
			secret_ciphertext = CASE WHEN $6 <> '' THEN $6 ELSE secret_ciphertext END,
			events = CASE WHEN $7::text[] IS NULL THEN events ELSE $7 END,
			enabled = COALESCE($8, enabled),
			updated_at = now()
		WHERE id = $1::uuid
		RETURNING `+notificationColumns,
		id, input.Name, input.Kind, input.URL, input.ChatID, cipher, nullableEvents(input.Events), input.Enabled))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return channel, err
}

func nullableEvents(events []string) any {
	if len(events) == 0 {
		return nil
	}
	return events
}

// DeleteNotificationChannel removes a webhook and keeps its delivery history
// with the channel name for audit purposes.
func (s *Store) DeleteNotificationChannel(ctx context.Context, id string) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM notification_channels WHERE id = $1::uuid`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// RecordNotificationDelivery stores the outcome of one event delivery.
func (s *Store) RecordNotificationDelivery(ctx context.Context, delivery model.NotificationDelivery) error {
	payload, err := json.Marshal(delivery.Payload)
	if err != nil {
		payload = []byte("{}")
	}
	_, err = s.pool.Exec(ctx, `
		INSERT INTO notification_deliveries
		    (channel_id, channel_name, event, subject, status, attempts, response_code, error, payload, delivered_at)
		VALUES (NULLIF($1,'')::uuid, $2, $3, $4, $5, $6, $7, $8, $9::jsonb, $10)`,
		delivery.ChannelID, delivery.ChannelName, delivery.Event, delivery.Subject,
		delivery.Status, delivery.Attempts, delivery.ResponseCode, delivery.Error,
		string(payload), delivery.DeliveredAt)
	return err
}

// ListNotificationDeliveries returns the newest delivery attempts.
func (s *Store) ListNotificationDeliveries(ctx context.Context, limit int) ([]model.NotificationDelivery, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.pool.Query(ctx, `
		SELECT id, COALESCE(channel_id::text,''), channel_name, event, subject, status,
		       attempts, response_code, error, payload, created_at, delivered_at
		FROM notification_deliveries ORDER BY created_at DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []model.NotificationDelivery{}
	for rows.Next() {
		var item model.NotificationDelivery
		if err := rows.Scan(&item.ID, &item.ChannelID, &item.ChannelName, &item.Event,
			&item.Subject, &item.Status, &item.Attempts, &item.ResponseCode, &item.Error,
			&item.Payload, &item.CreatedAt, &item.DeliveredAt); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}
