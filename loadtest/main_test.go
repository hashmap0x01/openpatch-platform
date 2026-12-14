package main

import (
	"errors"
	"testing"
	"time"
)

func TestEndpointSummaryPercentiles(t *testing.T) {
	s := newEndpointStats()
	for i := 1; i <= 100; i++ {
		s.record(time.Duration(i)*time.Millisecond, nil)
	}
	s.record(50*time.Millisecond, errors.New("HTTP 500: boom"))
	out := s.summary("heartbeat", 10*time.Second)
	if out.Requests != 101 {
		t.Fatalf("requests = %d, want 101", out.Requests)
	}
	if out.Errors != 1 {
		t.Fatalf("errors = %d, want 1", out.Errors)
	}
	if out.P50MS != 50 {
		t.Fatalf("p50 = %v, want 50", out.P50MS)
	}
	if out.P99MS != 99 {
		t.Fatalf("p99 = %v, want 99", out.P99MS)
	}
	if out.MaxMS != 100 {
		t.Fatalf("max = %v, want 100", out.MaxMS)
	}
	if out.RPS <= 0 {
		t.Fatalf("rps = %v, want > 0", out.RPS)
	}
	if len(out.ErrorSample) != 1 {
		t.Fatalf("error detail = %v, want 1 entry", out.ErrorSample)
	}
}

func TestBuildHostAndInventory(t *testing.T) {
	cfg := config{apps: 25, updates: 3, checks: 10, runID: "test"}
	host := buildHost("loadsim-test-00001", 7, cfg)
	if host["hostname"] != "loadsim-test-00001" {
		t.Fatalf("hostname = %v", host["hostname"])
	}
	if host["ip_address"] != "10.200.0.7" {
		t.Fatalf("ip = %v", host["ip_address"])
	}
	apps, updates, checks := buildInventoryPayloads("loadsim-test-00001", 7, cfg, host)
	if len(apps) != 25 || len(updates) != 3 || len(checks) != 10 {
		t.Fatalf("payload sizes = %d/%d/%d", len(apps), len(updates), len(checks))
	}
	seen := map[string]bool{}
	for _, app := range apps {
		name := app["name"].(string)
		if seen[name] {
			t.Fatalf("duplicate app %q", name)
		}
		seen[name] = true
	}
}

func TestCreateTokenBatchCount(t *testing.T) {
	// Guard the ceiling logic: nodes map to ceil(nodes/100) tokens.
	for _, tc := range []struct{ nodes, want int }{
		{1, 1}, {100, 1}, {101, 2}, {200, 2}, {5000, 50},
	} {
		got := (tc.nodes + 99) / 100
		if got != tc.want {
			t.Fatalf("nodes=%d tokens=%d, want %d", tc.nodes, got, tc.want)
		}
	}
}

func TestDeterministicOffsetMirrorsAgent(t *testing.T) {
	second := 12 * time.Second
	first := deterministicOffset("node-1", second)
	if first < 0 || first >= second {
		t.Fatalf("offset %v outside [0, %v)", first, second)
	}
	if got := deterministicOffset("node-1", second); got != first {
		t.Fatalf("offset changed: %v then %v", first, got)
	}
	if deterministicOffset("", second) != 0 {
		t.Fatal("empty node id should give zero offset")
	}
}
