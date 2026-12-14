package notify

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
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
