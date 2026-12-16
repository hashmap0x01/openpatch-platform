package notify

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/openpatch/server/internal/model"
	"github.com/openpatch/server/internal/store"
)

func TestSignCoversTimestampAndBody(t *testing.T) {
	body := []byte(`{"event":"patch.failed"}`)
	timestamp := "1765000000"
	first := Sign("secret", body, timestamp)
	if !strings.HasPrefix(first, "sha256=") || len(first) != len("sha256=")+64 {
		t.Fatalf("unexpected signature shape: %q", first)
	}
	if first != Sign("secret", body, timestamp) {
		t.Fatal("signature must be deterministic")
	}
	if first == Sign("other", body, timestamp) {
		t.Fatal("a different secret must change the signature")
	}
	if first == Sign("secret", []byte(`{"event":"rollout.paused"}`), timestamp) {
		t.Fatal("a different body must change the signature")
	}
	if first == Sign("secret", body, "1765000001") {
		t.Fatal("a different timestamp must change the signature")
	}

	mac := hmac.New(sha256.New, []byte("secret"))
	mac.Write([]byte(timestamp))
	mac.Write([]byte("."))
	mac.Write(body)
	want := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if first != want {
		t.Fatalf("signature does not match the documented construction: got %s want %s", first, want)
	}
}

func TestNormaliseKindDetectsProviders(t *testing.T) {
	cases := []struct{ kind, rawURL, want string }{
		{"", "https://discord.com/api/webhooks/1/abc", "discord"},
		{"webhook", "https://discordapp.com/api/webhooks/1/abc", "discord"},
		{"", "https://hooks.slack.com/services/T/B/X", "slack"},
		{"", "https://api.telegram.org/bot123:abc/sendMessage", "telegram"},
		{"", "http://alerts.internal:9090/openpatch", "custom"},
		{"custom", "https://discord.com/api/webhooks/1/abc", "custom"},
	}
	for _, tc := range cases {
		if got := NormaliseKind(tc.kind, tc.rawURL); got != tc.want {
			t.Fatalf("NormaliseKind(%q, %q) = %q, want %q", tc.kind, tc.rawURL, got, tc.want)
		}
	}
}

func TestFormatPayloadPerProvider(t *testing.T) {
	event := Event{
		Event: "alert.test", Subject: "OpenPatch test alert",
		OccurredAt: time.Now().UTC(), Server: "OpenPatch", Version: "test",
		Data: map[string]any{"channel": "Ops", "message": "Delivery path is working."},
	}
	custom, err := formatPayload(store.NotificationTarget{NotificationChannel: model.NotificationChannel{Kind: "custom", URL: "http://example.test/hook"}}, event)
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(custom, &decoded); err != nil || decoded["event"] != "alert.test" {
		t.Fatalf("custom payload is not the Event JSON: %s", custom)
	}
	slack, err := formatPayload(store.NotificationTarget{NotificationChannel: model.NotificationChannel{Kind: "slack"}}, event)
	if err != nil {
		t.Fatal(err)
	}
	var slackBody map[string]any
	if err := json.Unmarshal(slack, &slackBody); err != nil || slackBody["text"] == "" || !strings.Contains(slackBody["text"].(string), "OpenPatch test alert") {
		t.Fatalf("slack body = %s", slack)
	}
	discord, err := formatPayload(store.NotificationTarget{NotificationChannel: model.NotificationChannel{Kind: "discord"}}, event)
	if err != nil {
		t.Fatal(err)
	}
	var discordBody map[string]any
	if err := json.Unmarshal(discord, &discordBody); err != nil || discordBody["content"] == "" {
		t.Fatalf("discord body = %s", discord)
	}
	if len([]rune(discordBody["content"].(string))) > 1900 {
		t.Fatal("discord content exceeds 2000 characters")
	}
	// Telegram requires chat_id and sends the documented sendMessage body.
	if _, err := formatPayload(store.NotificationTarget{NotificationChannel: model.NotificationChannel{Kind: "telegram"}}, event); err == nil {
		t.Fatal("telegram without chat_id must fail")
	}
	telegram, err := formatPayload(store.NotificationTarget{NotificationChannel: model.NotificationChannel{Kind: "telegram", ChatID: "12345"}}, event)
	if err != nil {
		t.Fatal(err)
	}
	var telegramBody map[string]any
	if err := json.Unmarshal(telegram, &telegramBody); err != nil || telegramBody["chat_id"] != "12345" || !strings.Contains(telegramBody["text"].(string), "OpenPatch test alert") {
		t.Fatalf("telegram body = %s", telegram)
	}
}
