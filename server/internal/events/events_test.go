package events

import (
	"sync"
	"testing"
)

func TestPublishReachesEverySubscriber(t *testing.T) {
	hub := New()
	first, cancelFirst := hub.Subscribe(4)
	defer cancelFirst()
	second, cancelSecond := hub.Subscribe(4)
	defer cancelSecond()

	if hub.Subscribers() != 2 {
		t.Fatalf("subscribers = %d, want 2", hub.Subscribers())
	}
	published := hub.Publish("patches.changed", map[string]any{"node_id": "n-1"})
	if published.ID != 1 || published.Type != "patches.changed" {
		t.Fatalf("published = %+v", published)
	}
	for name, ch := range map[string]<-chan Event{"first": first, "second": second} {
		select {
		case got := <-ch:
			if got.ID != published.ID || got.Data["node_id"] != "n-1" {
				t.Fatalf("%s got %+v", name, got)
			}
		default:
			t.Fatalf("%s received no event", name)
		}
	}
}

func TestSlowSubscriberIsSkippedNotBlocked(t *testing.T) {
	hub := New()
	slow, cancel := hub.Subscribe(1)
	defer cancel()

	hub.Publish("one", nil)
	done := make(chan struct{})
	go func() {
		hub.Publish("two", nil)
		hub.Publish("three", nil)
		close(done)
	}()
	<-done // Publish must not block on a full subscriber buffer.
	<-slow

	if hub.Subscribers() != 1 {
		t.Fatalf("subscribers = %d, want 1", hub.Subscribers())
	}
}

func TestCancelIsIdempotent(t *testing.T) {
	hub := New()
	_, cancel := hub.Subscribe(1)
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cancel()
		}()
	}
	wg.Wait()
	if hub.Subscribers() != 0 {
		t.Fatalf("subscribers = %d, want 0", hub.Subscribers())
	}
	// Publishing with no subscribers is harmless.
	hub.Publish("noop", nil)
}
