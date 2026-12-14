// Package events is an in-process fan-out hub for server-sent events.
//
// The dashboard holds one /api/v1/events stream open. Whenever a handler
// changes fleet state it publishes a small notification (type plus a few
// identifying fields). Subscribers are non-blocking: a slow browser drops
// events instead of stalling the API, and the dashboard still has its slower
// poll as a fallback.
package events

import (
	"sync"
	"time"
)

// Event is one notification delivered to every current subscriber.
type Event struct {
	ID   uint64         `json:"id"`
	Type string         `json:"type"`
	At   time.Time      `json:"at"`
	Data map[string]any `json:"data,omitempty"`
}

// Hub keeps the current subscriber set. The zero value is not ready; use New.
type Hub struct {
	mu     sync.RWMutex
	next   uint64
	subs   map[chan Event]struct{}
	closed bool
}

// New returns an empty hub.
func New() *Hub {
	return &Hub{subs: make(map[chan Event]struct{})}
}

// Publish sends an event to every subscriber without blocking. Data may be nil.
func (h *Hub) Publish(kind string, data map[string]any) Event {
	h.mu.Lock()
	h.next++
	event := Event{ID: h.next, Type: kind, At: time.Now().UTC(), Data: data}
	for ch := range h.subs {
		select {
		case ch <- event:
		default:
			// The subscriber is not keeping up; skip this one rather than
			// blocking the API. Its next non-dropped event (or the slow poll)
			// will resynchronise it.
		}
	}
	h.mu.Unlock()
	return event
}

// Subscribe registers a buffered channel and returns a cancel function that
// must be called when the client disconnects. Cancelling is idempotent.
func (h *Hub) Subscribe(buffer int) (<-chan Event, func()) {
	if buffer < 1 {
		buffer = 1
	}
	ch := make(chan Event, buffer)
	h.mu.Lock()
	h.subs[ch] = struct{}{}
	h.mu.Unlock()

	var once sync.Once
	cancel := func() {
		once.Do(func() {
			h.mu.Lock()
			if _, ok := h.subs[ch]; ok {
				delete(h.subs, ch)
				close(ch)
			}
			h.mu.Unlock()
		})
	}
	return ch, cancel
}

// Subscribers reports the number of open streams, for tests and diagnostics.
func (h *Hub) Subscribers() int {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return len(h.subs)
}
