//go:build linux

package report

import (
	"context"
	"testing"
	"time"
)

// The survey must honour its own deadline and return rather than hang the
// heartbeat. A cancelled parent context is the simplest proof: the probes are
// refused and the function returns an empty, non-nil slice quickly.
func TestSnapshotSurveyReturnsPromptlyOnCancelledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	done := make(chan []string, 1)
	go func() { done <- snapshotProviders(ctx) }()
	select {
	case got := <-done:
		if got == nil {
			t.Fatal("survey must return a non-nil slice")
		}
	case <-time.After(snapshotSurveyTimeout + 2*time.Second):
		t.Fatal("survey did not return within its timeout")
	}
}
