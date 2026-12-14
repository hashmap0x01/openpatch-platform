package main

import (
	"testing"
	"time"
)

func TestSyncJitterIsDeterministicAndBounded(t *testing.T) {
	first := syncJitter("node-1", 15*time.Second)
	for i := 0; i < 5; i++ {
		if got := syncJitter("node-1", 15*time.Second); got != first {
			t.Fatalf("jitter changed between calls: %v then %v", first, got)
		}
	}
	if first < 0 || first >= 15*time.Second {
		t.Fatalf("jitter %v outside [0, 15s)", first)
	}
	if syncJitter("node-1", 0) != 0 {
		t.Fatal("zero max should give zero jitter")
	}
	distinct := map[time.Duration]bool{}
	for i := 0; i < 50; i++ {
		distinct[syncJitter(string(rune('a'+i)), time.Minute)] = true
	}
	if len(distinct) < 10 {
		t.Fatalf("jitter not spreading: only %d distinct values", len(distinct))
	}
}
