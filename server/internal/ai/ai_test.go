package ai

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNormalizeBaseURL(t *testing.T) {
	cases := map[string]string{
		"http://localhost:11434":                          "http://localhost:11434/v1",
		"http://localhost:11434/v1":                       "http://localhost:11434/v1",
		"https://api.example.com/v1/":                     "https://api.example.com/v1",
		"https://gateway.example.com/v1/chat/completions": "https://gateway.example.com/v1",
		"https://gateway.example.com":                     "https://gateway.example.com/v1",
	}
	for input, want := range cases {
		got, err := NormalizeBaseURL(input)
		if err != nil {
			t.Fatalf("%s: unexpected error: %v", input, err)
		}
		if got != want {
			t.Fatalf("%s: got %s, want %s", input, got, want)
		}
	}
	for _, bad := range []string{"", "ftp://host/v1", "host-without-scheme", "https://user:pass@host/v1"} {
		if _, err := NormalizeBaseURL(bad); err == nil {
			t.Fatalf("%q should have been rejected", bad)
		}
	}
}

func TestCompleteSendsKeyAndParsesAnswer(t *testing.T) {
	var gotAuth, gotPath string
	var gotModel string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotPath = r.URL.Path
		var payload completionRequest
		_ = json.NewDecoder(r.Body).Decode(&payload)
		gotModel = payload.Model
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{"message": map[string]string{"content": "OPENPATCH_OK"}}},
		})
	}))
	defer server.Close()

	client := New(Settings{Enabled: true, BaseURL: server.URL, Model: "test-model", APIKey: "sk-secret"})
	answer, err := client.Ping(context.Background())
	if err != nil {
		t.Fatalf("ping: %v", err)
	}
	if answer != "OPENPATCH_OK" {
		t.Fatalf("unexpected answer %q", answer)
	}
	if gotAuth != "Bearer sk-secret" {
		t.Fatalf("authorization header was %q", gotAuth)
	}
	if gotPath != "/v1/chat/completions" {
		t.Fatalf("path was %q", gotPath)
	}
	if gotModel != "test-model" {
		t.Fatalf("model was %q", gotModel)
	}
}

func TestCompleteDoesNotLeakKeyOnFailure(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "backend unavailable", http.StatusBadGateway)
	}))
	defer server.Close()
	client := New(Settings{Enabled: true, BaseURL: server.URL, Model: "m", APIKey: "sk-must-not-leak"})
	_, err := client.Ping(context.Background())
	if err == nil {
		t.Fatal("expected an error")
	}
	if strings.Contains(err.Error(), "sk-must-not-leak") {
		t.Fatal("error leaked the API key")
	}
}

func TestDisabledClientIsNotConfigured(t *testing.T) {
	client := New(Settings{Enabled: false, BaseURL: "http://localhost:11434", Model: "llama3"})
	if client.Configured() {
		t.Fatal("disabled client should not be configured")
	}
	if _, err := client.Ping(context.Background()); err != ErrNotConfigured {
		t.Fatalf("got %v, want ErrNotConfigured", err)
	}
}
