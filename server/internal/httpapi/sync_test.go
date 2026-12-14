package httpapi

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/openpatch/server/internal/config"
)

func TestHealthzDoesNotTouchDependencies(t *testing.T) {
	api := &API{cfg: config.Config{}, log: slog.Default()}
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	api.healthz(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("healthz status = %d, want 200", recorder.Code)
	}
	if !strings.Contains(recorder.Body.String(), `"ok"`) {
		t.Fatalf("healthz body = %q", recorder.Body.String())
	}
}

func TestAgentWaitersWakeOnlyMatchingNode(t *testing.T) {
	waiters := newAgentWaiters()
	first, cancelFirst := waiters.Wait("node-a")
	defer cancelFirst()
	second, cancelSecond := waiters.Wait("node-b")
	defer cancelSecond()
	waiters.Wake("node-a")
	select {
	case <-first:
	case <-time.After(time.Second):
		t.Fatal("waiter for node-a was not woken")
	}
	select {
	case <-second:
		t.Fatal("waiter for node-b should not have been woken")
	default:
	}
	waiters.Wake("missing")
}

func TestDecompressRequestBodyGzipAndDeflate(t *testing.T) {
	payload := []byte(`{"node_id":"n1","status":"online"}`)
	gzipBuf := &bytes.Buffer{}
	gz := gzip.NewWriter(gzipBuf)
	_, _ = gz.Write(payload)
	_ = gz.Close()
	defBuf := &bytes.Buffer{}
	zw := zlib.NewWriter(defBuf)
	_, _ = zw.Write(payload)
	_ = zw.Close()

	api := &API{cfg: config.Config{AllowedOrigin: "http://localhost:3000"}, log: slog.Default()}
	handler := api.middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read body: %v", err)
			return
		}
		var decoded map[string]any
		if err := json.Unmarshal(body, &decoded); err != nil {
			t.Errorf("decode body: %v", err)
		}
		if decoded["node_id"] != "n1" {
			t.Errorf("decoded node_id = %v", decoded["node_id"])
		}
		w.WriteHeader(http.StatusOK)
	}))

	for name, tc := range map[string]struct {
		encoding string
		body     []byte
	}{
		"gzip":    {"gzip", gzipBuf.Bytes()},
		"deflate": {"deflate", defBuf.Bytes()},
	} {
		t.Run(name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, "/api/v1/agents/sync", bytes.NewReader(tc.body))
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("Content-Encoding", tc.encoding)
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, request)
			if recorder.Code != http.StatusOK {
				t.Fatalf("status = %d, body = %s", recorder.Code, recorder.Body.String())
			}
		})
	}

	request := httptest.NewRequest(http.MethodPost, "/api/v1/agents/sync", bytes.NewReader([]byte(`{}`)))
	request.Header.Set("Content-Encoding", "br")
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("unsupported encoding status = %d, want 400", recorder.Code)
	}
}

func TestAgentSyncRequiresCredential(t *testing.T) {
	api := &API{cfg: config.Config{}, log: slog.Default()}
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/api/v1/agents/sync", strings.NewReader(`{}`))
	api.agentSync(recorder, request)
	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", recorder.Code)
	}
}
