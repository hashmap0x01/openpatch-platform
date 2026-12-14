package client

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/openpatch/agent/internal/config"
)

func TestSyncCompressesBodyAndDecodesTasks(t *testing.T) {
	var sawGzip bool
	var sawAuth string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/agents/sync" {
			t.Errorf("path = %s", r.URL.Path)
		}
		sawGzip = r.Header.Get("Content-Encoding") == "gzip"
		sawAuth = r.Header.Get("Authorization")
		body := r.Body
		if sawGzip {
			reader, err := gzip.NewReader(r.Body)
			if err != nil {
				t.Errorf("gzip reader: %v", err)
				return
			}
			defer reader.Close()
			body = reader
		}
		raw, _ := io.ReadAll(body)
		var payload map[string]any
		if err := json.Unmarshal(raw, &payload); err != nil {
			t.Errorf("json: %v", err)
		}
		if payload["protocol"] != "v2" || payload["node_id"] != "node-1" {
			t.Errorf("payload = %v", payload)
		}
		_, _ = w.Write([]byte(`{"protocol":"v2","tasks":[{"id":"t1","kind":"INSTALL_PATCH","package_name":"demo"}],"heartbeat_interval_seconds":30,"jitter_seconds":5,"long_poll_seconds":25,"results_accepted":1}`))
	}))
	defer server.Close()

	cfg := &config.Config{ServerURL: server.URL, NodeID: "node-1", AgentSecret: "secret"}
	api, err := New(cfg)
	if err != nil {
		t.Fatalf("client.New: %v", err)
	}
	exit := 0
	resp, err := api.Sync(context.Background(), Host{IPAddress: "10.0.0.2", OSBuild: "b", KernelVersion: "k", AgentPrivilege: "root", NetworkMode: "online"}, false,
		[]SyncResult{{TaskID: "t0", Status: "succeeded", ExitCode: &exit, Output: "ok"}}, true)
	if err != nil {
		t.Fatalf("Sync: %v", err)
	}
	if !sawGzip {
		t.Fatal("expected gzip request body")
	}
	if sawAuth != "Bearer secret" {
		t.Fatalf("authorization = %q", sawAuth)
	}
	if resp.Protocol != "v2" || len(resp.Tasks) != 1 || resp.Tasks[0].ID != "t1" {
		t.Fatalf("response = %+v", resp)
	}
	if resp.JitterSeconds != 5 || resp.LongPollSeconds != 25 {
		t.Fatalf("cadence = %+v", resp)
	}
}

func TestHTTPErrorStatus(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "nope", http.StatusNotFound)
	}))
	defer server.Close()
	cfg := &config.Config{ServerURL: server.URL, NodeID: "node-1", AgentSecret: "secret"}
	api, err := New(cfg)
	if err != nil {
		t.Fatalf("client.New: %v", err)
	}
	_, err = api.Sync(context.Background(), Host{}, false, nil, false)
	httpErr, ok := err.(*HTTPError)
	if !ok {
		t.Fatalf("error type = %T (%v), want *HTTPError", err, err)
	}
	if httpErr.Status != http.StatusNotFound {
		t.Fatalf("status = %d", httpErr.Status)
	}
}
