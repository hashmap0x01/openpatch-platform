package httpapi

import (
	"bufio"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/openpatch/server/internal/events"
)

func TestEventStreamDeliversReadyAndMutations(t *testing.T) {
	api := &API{events: events.New(), log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	server := httptest.NewServer(http.HandlerFunc(api.eventsStream))
	defer server.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", response.StatusCode)
	}
	if got := response.Header.Get("Content-Type"); !strings.HasPrefix(got, "text/event-stream") {
		t.Fatalf("content type = %q", got)
	}

	reader := bufio.NewReader(response.Body)
	if !readUntil(t, reader, "event: ready") {
		t.Fatal("never received the ready event")
	}
	api.publish("patches.changed", map[string]any{"node_id": "node-1"})
	if !readUntil(t, reader, "event: patches.changed") {
		t.Fatal("never received the published mutation")
	}
}

func readUntil(t *testing.T, reader *bufio.Reader, marker string) bool {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		line, err := reader.ReadString('\n')
		if err != nil {
			if err == io.EOF {
				return false
			}
			t.Fatal(err)
		}
		if strings.Contains(line, marker) {
			return true
		}
	}
	return false
}

func TestStatusWriterKeepsTheFinalStatus(t *testing.T) {
	recorder := httptest.NewRecorder()
	writer := &statusWriter{ResponseWriter: recorder, status: http.StatusOK}
	writer.WriteHeader(http.StatusNotFound)
	writer.WriteHeader(http.StatusInternalServerError)
	if writer.status != http.StatusNotFound {
		t.Fatalf("status = %d, want 404 from the first header", writer.status)
	}
	if _, err := writer.Write([]byte("body")); err != nil {
		t.Fatal(err)
	}
	if writer.status != http.StatusNotFound {
		t.Fatalf("status changed after a write: %d", writer.status)
	}
}
