// Server-sent events for the dashboard.
//
// The browser opens one authenticated stream and refreshes its fleet snapshot
// when a mutation arrives, so an approval, a ring pause or a finished agent
// task appears in a second instead of at the next poll. The stream is
// intentionally notification-only: it never carries a full record, so a lost
// event cannot leave stale data behind once the periodic poll runs.

package httpapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/openpatch/server/internal/version"
)

const eventStreamBuffer = 64

// publish notifies every open dashboard stream. It is safe to call from any
// request goroutine and never blocks on a slow client.
func (a *API) publish(kind string, fields map[string]any) {
	if a.events == nil {
		return
	}
	data := make(map[string]any, len(fields)+1)
	for key, value := range fields {
		data[key] = value
	}
	data["server_time"] = time.Now().UTC().Format(time.RFC3339)
	a.events.Publish(kind, data)
}

// eventsStream keeps an SSE connection open for one signed-in operator.
func (a *API) eventsStream(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "streaming_unsupported",
			"this server cannot stream events to this client")
		return
	}
	// The server has a 60-second WriteTimeout for ordinary API calls. An SSE
	// connection is intentionally long-lived, so clear the write deadline for
	// this response; the client still reconnects after a network failure.
	_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})
	events, cancel := a.events.Subscribe(eventStreamBuffer)
	defer cancel()

	header := w.Header()
	header.Set("Content-Type", "text/event-stream; charset=utf-8")
	header.Set("Cache-Control", "no-cache, no-transform")
	header.Set("Connection", "keep-alive")
	header.Set("X-Accel-Buffering", "no") // nginx must not buffer the stream
	w.WriteHeader(http.StatusOK)

	// Tell EventSource-style clients how fast to reconnect, and write the
	// initial comment immediately so a proxy flushes the response headers.
	fmt.Fprint(w, "retry: 3000\n\n")
	writeEvent(w, "ready", 0, map[string]any{
		"version":     version.String(),
		"server_time": time.Now().UTC().Format(time.RFC3339),
	})
	flusher.Flush()

	keepAlive := time.NewTicker(20 * time.Second)
	defer keepAlive.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case event, open := <-events:
			if !open {
				return
			}
			writeEvent(w, event.Type, event.ID, event.Data)
			flusher.Flush()
		case <-keepAlive.C:
			// A comment frame keeps idle connections and proxy timeouts open
			// without inventing an application event.
			fmt.Fprint(w, ": keep-alive\n\n")
			flusher.Flush()
		}
	}
}

func writeEvent(w http.ResponseWriter, kind string, id uint64, data map[string]any) {
	if id > 0 {
		fmt.Fprintf(w, "id: %d\n", id)
	}
	fmt.Fprintf(w, "event: %s\n", kind)
	payload, err := json.Marshal(data)
	if err != nil {
		payload = []byte(`{}`)
	}
	fmt.Fprintf(w, "data: %s\n\n", payload)
}
