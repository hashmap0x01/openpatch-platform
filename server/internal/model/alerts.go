package model

import (
	"encoding/json"
	"time"
)

// NotificationChannel is an outbound webhook. SecretSet reports whether a
// signing secret is stored; the secret itself is never returned.
type NotificationChannel struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Kind      string    `json:"kind"`
	URL       string    `json:"url"`
	ChatID    string    `json:"chat_id,omitempty"`
	Events    []string  `json:"events"`
	Enabled   bool      `json:"enabled"`
	SecretSet bool      `json:"secret_set"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// NotificationChannelInput is the create/update payload.
type NotificationChannelInput struct {
	Name    string   `json:"name"`
	Kind    string   `json:"kind"`
	URL     string   `json:"url"`
	ChatID  string   `json:"chat_id"`
	Secret  string   `json:"secret"`
	Events  []string `json:"events"`
	Enabled *bool    `json:"enabled"`
}

// NotificationDelivery is one recorded webhook attempt.
type NotificationDelivery struct {
	ID           int64           `json:"id"`
	ChannelID    string          `json:"channel_id,omitempty"`
	ChannelName  string          `json:"channel_name"`
	Event        string          `json:"event"`
	Subject      string          `json:"subject"`
	Status       string          `json:"status"`
	Attempts     int             `json:"attempts"`
	ResponseCode *int            `json:"response_code,omitempty"`
	Error        string          `json:"error"`
	Payload      json.RawMessage `json:"payload"`
	CreatedAt    time.Time       `json:"created_at"`
	DeliveredAt  *time.Time      `json:"delivered_at,omitempty"`
}

// NotificationTestResult is returned by the Test button.
type NotificationTestResult struct {
	Delivered  bool   `json:"delivered"`
	StatusCode int    `json:"status_code"`
	Attempts   int    `json:"attempts"`
	DurationMS int64  `json:"duration_ms"`
	Error      string `json:"error,omitempty"`
}
