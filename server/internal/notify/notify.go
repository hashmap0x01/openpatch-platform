// Package notify delivers signed outbound webhooks for fleet events.
//
// Every request body is signed with HMAC-SHA256 using the channel's own secret
// (sealed at rest with the server master key). Receivers verify the
// X-OpenPatch-Signature header over the raw body, then compare it in constant
// time. Delivery is best-effort: a webhook failure never blocks a patch task.
package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/openpatch/server/internal/model"
	"github.com/openpatch/server/internal/secret"
	"github.com/openpatch/server/internal/store"
	"github.com/openpatch/server/internal/version"
)

const (
	// MaxAttempts includes the first try. A 4xx other than 429 is final.
	MaxAttempts = 3
	// DeliveryTimeout bounds one HTTP attempt.
	DeliveryTimeout = 8 * time.Second
)

type Dispatcher struct {
	store  *store.Store
	box    *secret.Box
	log    *slog.Logger
	client *http.Client
}

func New(st *store.Store, box *secret.Box, log *slog.Logger) *Dispatcher {
	return &Dispatcher{
		store: st,
		box:   box,
		log:   log,
		client: &http.Client{
			Timeout: DeliveryTimeout,
			// Never follow a redirect with a signed body: a redirect to another
			// host would leak provider payloads.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

// Event is the JSON body sent to a webhook.
type Event struct {
	Event      string         `json:"event"`
	Subject    string         `json:"subject"`
	OccurredAt time.Time      `json:"occurred_at"`
	Server     string         `json:"server"`
	Version    string         `json:"version"`
	Data       map[string]any `json:"data"`
}

// Notify sends one event to every enabled channel subscribed to it. It is
// called in a goroutine by the API so request latency is unaffected.
func (d *Dispatcher) Notify(ctx context.Context, event, subject string, data map[string]any) {
	targets, err := d.store.ChannelsForEvent(ctx, event)
	if err != nil {
		d.log.Warn("load alert channels", "event", event, "error", err)
		return
	}
	if len(targets) == 0 {
		return
	}
	payload := Event{
		Event:      event,
		Subject:    subject,
		OccurredAt: time.Now().UTC(),
		Server:     "OpenPatch",
		Version:    version.String(),
		Data:       data,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		d.log.Warn("encode alert payload", "event", event, "error", err)
		return
	}
	for _, target := range targets {
		target := target
		go d.deliver(ctx, target, event, subject, body, true)
	}
}

// Test delivers a signed sample event to one channel and reports the result.
func (d *Dispatcher) Test(ctx context.Context, id string) (*model.NotificationTestResult, error) {
	target, err := d.store.NotificationChannel(ctx, id)
	if err != nil {
		return nil, err
	}
	body, err := json.Marshal(Event{
		Event:      "alert.test",
		Subject:    "OpenPatch test alert",
		OccurredAt: time.Now().UTC(),
		Server:     "OpenPatch",
		Version:    version.String(),
		Data:       map[string]any{"channel": target.Name, "message": "Signed delivery path is working."},
	})
	if err != nil {
		return nil, err
	}
	started := time.Now()
	delivery := d.deliver(ctx, *target, "alert.test", "OpenPatch test alert", body, true)
	result := &model.NotificationTestResult{
		Delivered:  delivery.Status == "delivered",
		Attempts:   delivery.Attempts,
		DurationMS: time.Since(started).Milliseconds(),
		Error:      delivery.Error,
	}
	if delivery.ResponseCode != nil {
		result.StatusCode = *delivery.ResponseCode
	}
	return result, nil
}

// Sign returns the header value a receiver should compare.
func Sign(secretValue string, body []byte, timestamp string) string {
	mac := hmac.New(sha256.New, []byte(secretValue))
	mac.Write([]byte(timestamp))
	mac.Write([]byte("."))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

func (d *Dispatcher) deliver(ctx context.Context, target store.NotificationTarget, event, subject string, body []byte, record bool) model.NotificationDelivery {
	delivery := model.NotificationDelivery{
		ChannelID:   target.ID,
		ChannelName: target.Name,
		Event:       event,
		Subject:     subject,
		Payload:     body,
	}
	signingSecret := ""
	if target.SecretCiphertext != "" {
		if d.box == nil {
			delivery.Status = "failed"
			delivery.Error = "channel has a signing secret but OPENPATCH_MASTER_KEY is not configured"
			delivery.Attempts = 0
			if record {
				_ = d.store.RecordNotificationDelivery(context.WithoutCancel(ctx), delivery)
			}
			return delivery
		}
		decrypted, err := d.box.Decrypt(target.SecretCiphertext)
		if err != nil {
			delivery.Status = "failed"
			delivery.Error = "signing secret could not be decrypted"
			if record {
				_ = d.store.RecordNotificationDelivery(context.WithoutCancel(ctx), delivery)
			}
			return delivery
		}
		signingSecret = decrypted
	}

	backoff := 500 * time.Millisecond
	for attempt := 1; attempt <= MaxAttempts; attempt++ {
		delivery.Attempts = attempt
		timestamp := fmt.Sprint(time.Now().Unix())
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, target.URL, bytes.NewReader(body))
		if err != nil {
			delivery.Status = "failed"
			delivery.Error = "invalid webhook URL"
			break
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "OpenPatch-Alerts/"+version.String())
		req.Header.Set("X-OpenPatch-Event", event)
		req.Header.Set("X-OpenPatch-Timestamp", timestamp)
		req.Header.Set("X-OpenPatch-Delivery-Attempt", fmt.Sprint(attempt))
		if signingSecret != "" {
			req.Header.Set("X-OpenPatch-Signature", Sign(signingSecret, body, timestamp))
		}
		resp, err := d.client.Do(req)
		if err != nil {
			delivery.Error = err.Error()
			if attempt == MaxAttempts {
				break
			}
			time.Sleep(backoff)
			backoff *= 3
			continue
		}
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		resp.Body.Close()
		code := resp.StatusCode
		delivery.ResponseCode = &code
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			delivery.Status = "delivered"
			delivery.Error = ""
			delivered := time.Now().UTC()
			delivery.DeliveredAt = &delivered
			break
		}
		delivery.Status = "failed"
		delivery.Error = strings.TrimSpace(fmt.Sprintf("HTTP %d: %s", resp.StatusCode, truncate(string(raw), 200)))
		if resp.StatusCode < 500 && resp.StatusCode != http.StatusTooManyRequests {
			break
		}
		if attempt == MaxAttempts {
			break
		}
		time.Sleep(backoff)
		backoff *= 3
	}
	if delivery.Status == "" {
		delivery.Status = "failed"
	}
	if record {
		if err := d.store.RecordNotificationDelivery(context.WithoutCancel(ctx), delivery); err != nil {
			d.log.Warn("record alert delivery", "channel", target.Name, "error", err)
		}
	}
	if delivery.Status != "delivered" {
		d.log.Warn("alert delivery failed", "channel", target.Name, "event", event, "error", delivery.Error)
	}
	return delivery
}

func truncate(text string, limit int) string {
	text = strings.TrimSpace(text)
	if len(text) <= limit {
		return text
	}
	return text[:limit] + "…"
}
