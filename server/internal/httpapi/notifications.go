package httpapi

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/openpatch/server/internal/model"
	"github.com/openpatch/server/internal/notify"
	"github.com/openpatch/server/internal/store"
)

// SupportedAlertEvents is the subscription catalogue shown in the dashboard.
var SupportedAlertEvents = []string{"patch.failed", "rollout.paused"}

// listNotificationChannels returns webhooks and their recent delivery log.
func (a *API) listNotificationChannels(w http.ResponseWriter, r *http.Request) {
	channels, err := a.store.ListNotificationChannels(r.Context())
	if err != nil {
		a.log.Error("list alert channels", "error", err)
		writeError(w, http.StatusInternalServerError, "database_error", "could not list alert channels")
		return
	}
	deliveries, err := a.store.ListNotificationDeliveries(r.Context(), 50)
	if err != nil {
		a.log.Error("list alert deliveries", "error", err)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"channels":   channels,
		"deliveries": deliveries,
		"events":     SupportedAlertEvents,
	})
}

func validateNotification(input *model.NotificationChannelInput) string {
	input.Name = strings.TrimSpace(input.Name)
	input.URL = strings.TrimSpace(input.URL)
	input.Secret = strings.TrimSpace(input.Secret)
	input.ChatID = strings.TrimSpace(input.ChatID)
	input.Kind = notify.NormaliseKind(input.Kind, input.URL)
	if input.Name == "" {
		input.Name = "Operations webhook"
	}
	parsed, err := url.Parse(input.URL)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return "the channel URL must start with http:// or https:// and include a host"
	}
	if input.Kind == "telegram" {
		if input.ChatID == "" {
			return "Telegram channels require a chat_id (for example 123456789 or @channelname)"
		}
		if len(input.ChatID) > 200 {
			return "chat_id must be 200 characters or fewer"
		}
	} else {
		input.ChatID = ""
	}
	if len(input.Events) == 0 {
		input.Events = append([]string{}, SupportedAlertEvents...)
	}
	allowed := map[string]bool{}
	for _, event := range SupportedAlertEvents {
		allowed[event] = true
	}
	seen := map[string]bool{}
	clean := make([]string, 0, len(input.Events))
	for _, event := range input.Events {
		event = strings.TrimSpace(event)
		if !allowed[event] {
			return "unknown alert event: " + event
		}
		if !seen[event] {
			seen[event] = true
			clean = append(clean, event)
		}
	}
	input.Events = clean
	return ""
}

func newSigningSecret() (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw), nil
}

func (a *API) createNotificationChannel(w http.ResponseWriter, r *http.Request) {
	var input model.NotificationChannelInput
	if err := decodeJSON(w, r, &input); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if problem := validateNotification(&input); problem != "" {
		writeError(w, http.StatusBadRequest, "invalid_channel", problem)
		return
	}
	generated := ""
	if input.Secret == "" && input.Kind == "custom" {
		secret, err := newSigningSecret()
		if err != nil {
			writeError(w, http.StatusInternalServerError, "secret_error", "could not generate a signing secret")
			return
		}
		input.Secret = secret
		generated = secret
	}
	ciphertext := ""
	if input.Secret != "" {
		if a.secrets == nil {
			writeError(w, http.StatusConflict, "master_key_missing",
				"OPENPATCH_MASTER_KEY is required to seal webhook signing secrets")
			return
		}
		var err error
		ciphertext, err = a.secrets.Encrypt(input.Secret)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "secret_error", "could not seal the signing secret")
			return
		}
	}
	channel, err := a.store.CreateNotificationChannel(r.Context(), input, ciphertext)
	if err != nil {
		a.log.Error("create alert channel", "error", err)
		writeError(w, http.StatusInternalServerError, "database_error", "could not save the alert channel")
		return
	}
	actor, _ := a.actor(r)
	_ = a.store.RecordAudit(r.Context(), actor, "user", "alerts.channel_created", "notification_channel", channel.ID,
		clientIP(r), map[string]any{"name": channel.Name, "kind": channel.Kind, "events": channel.Events})
	a.publish("alerts.changed", map[string]any{"channel_id": channel.ID, "action": "created"})
	response := map[string]any{"channel": channel}
	if generated != "" {
		response["signing_secret"] = generated
		response["notice"] = "Copy the signing secret into the receiver now; it is not shown again."
	}
	writeJSON(w, http.StatusCreated, response)
}

func (a *API) updateNotificationChannel(w http.ResponseWriter, r *http.Request) {
	var input model.NotificationChannelInput
	if err := decodeJSON(w, r, &input); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if problem := validateNotification(&input); problem != "" {
		writeError(w, http.StatusBadRequest, "invalid_channel", problem)
		return
	}
	cipher := ""
	if input.Secret != "" {
		if a.secrets == nil {
			writeError(w, http.StatusConflict, "master_key_missing",
				"OPENPATCH_MASTER_KEY is required to seal webhook signing secrets")
			return
		}
		sealed, err := a.secrets.Encrypt(input.Secret)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "secret_error", "could not seal the signing secret")
			return
		}
		cipher = sealed
	}
	channel, err := a.store.UpdateNotificationChannel(r.Context(), r.PathValue("id"), input, cipher)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "alert channel not found")
		return
	}
	if err != nil {
		a.log.Error("update alert channel", "error", err)
		writeError(w, http.StatusInternalServerError, "database_error", "could not update the alert channel")
		return
	}
	actor, _ := a.actor(r)
	_ = a.store.RecordAudit(r.Context(), actor, "user", "alerts.channel_updated", "notification_channel", channel.ID,
		clientIP(r), map[string]any{"name": channel.Name, "kind": channel.Kind, "events": channel.Events, "enabled": channel.Enabled})
	a.publish("alerts.changed", map[string]any{"channel_id": channel.ID, "action": "updated"})
	writeJSON(w, http.StatusOK, map[string]any{"channel": channel})
}

func (a *API) deleteNotificationChannel(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := a.store.DeleteNotificationChannel(r.Context(), id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "alert channel not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "database_error", "could not delete the alert channel")
		return
	}
	actor, _ := a.actor(r)
	_ = a.store.RecordAudit(r.Context(), actor, "user", "alerts.channel_deleted", "notification_channel", id,
		clientIP(r), nil)
	a.publish("alerts.changed", map[string]any{"channel_id": id, "action": "deleted"})
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
}

func (a *API) testNotificationChannel(w http.ResponseWriter, r *http.Request) {
	if a.notifier == nil {
		writeError(w, http.StatusServiceUnavailable, "alerts_unavailable", "the alert dispatcher is not running")
		return
	}
	result, err := a.notifier.Test(r.Context(), r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "alert channel not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusBadGateway, "delivery_failed", err.Error())
		return
	}
	if !result.Delivered {
		writeJSON(w, http.StatusBadGateway, map[string]any{
			"delivered": false, "status_code": result.StatusCode,
			"attempts": result.Attempts, "error": result.Error,
		})
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (a *API) listNotificationDeliveries(w http.ResponseWriter, r *http.Request) {
	items, err := a.store.ListNotificationDeliveries(r.Context(), queryInt(r, "limit", 100))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "database_error", "could not list alert deliveries")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deliveries": items, "total": len(items)})
}
