package orchestrator

import (
	"testing"
	"time"
)

func TestParseAndMatch(t *testing.T) {
	// Saturday 2026-12-05 02:00 UTC.
	at := time.Date(2026, 12, 5, 2, 0, 0, 0, time.UTC)
	schedule, err := ParseSchedule("0 2 * * 6")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if !schedule.Matches(at) {
		t.Fatal("expected Saturday 02:00 to match")
	}
	if schedule.Matches(at.Add(24 * time.Hour)) {
		t.Fatal("Sunday 02:00 must not match a Saturday schedule")
	}
	if _, err := ParseSchedule("0 2 * *"); err == nil {
		t.Fatal("expected a four-field expression to be rejected")
	}
	if _, err := ParseSchedule("61 2 * * *"); err == nil {
		t.Fatal("expected minute 61 to be rejected")
	}
}

func TestParseNamesRangesAndSteps(t *testing.T) {
	// Weekdays at 02:00, which is how the ring definitions read.
	at := time.Date(2026, 12, 7, 2, 0, 0, 0, time.UTC) // Monday
	schedule, err := ParseSchedule("0 2 * * mon-fri")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if !schedule.Matches(at) {
		t.Fatal("expected Monday to match mon-fri")
	}
	if schedule.Matches(time.Date(2026, 12, 6, 2, 0, 0, 0, time.UTC)) {
		t.Fatal("Sunday must not match mon-fri")
	}
	step, err := ParseSchedule("*/15 * * * *")
	if err != nil {
		t.Fatalf("parse step: %v", err)
	}
	if !step.Matches(time.Date(2026, 12, 7, 9, 45, 0, 0, time.UTC)) {
		t.Fatal("expected 09:45 to match */15")
	}
	if step.Matches(time.Date(2026, 12, 7, 9, 44, 0, 0, time.UTC)) {
		t.Fatal("expected 09:44 not to match */15")
	}
}

func TestInWindowAndNextOpening(t *testing.T) {
	// Windows open Saturday at 02:00 and last two hours.
	spec := "0 2 * * 6"
	inside := time.Date(2026, 12, 5, 3, 30, 0, 0, time.UTC)
	if !InWindow(spec, inside) {
		t.Fatal("03:30 should be inside the 02:00 Saturday window")
	}
	outside := time.Date(2026, 12, 5, 5, 0, 0, 0, time.UTC)
	if InWindow(spec, outside) {
		t.Fatal("05:00 should be outside a two-hour window")
	}
	next, ok := NextOpening(spec, outside)
	if !ok {
		t.Fatal("expected a next opening")
	}
	want := time.Date(2026, 12, 12, 2, 0, 0, 0, time.UTC)
	if !next.Equal(want) {
		t.Fatalf("next opening = %s, want %s", next, want)
	}
}

func TestRingTimezoneWindow(t *testing.T) {
	kolkata, err := time.LoadLocation("Asia/Kolkata")
	if err != nil {
		t.Skipf("tzdata unavailable: %v", err)
	}
	// Friday 15:00 in India is 09:30 UTC. The same instant must open a
	// "0 15 * * 5" window in Asia/Kolkata but not in UTC.
	at := time.Date(2026, 12, 11, 9, 35, 0, 0, time.UTC)
	gate := EvaluatePushIn("in_progress", "0 15 * * 5", at, kolkata)
	if !gate.Allowed || !gate.WithinWindow {
		t.Fatalf("15:00 Friday in Asia/Kolkata should be open, gate = %+v", gate)
	}
	utcGate := EvaluatePushIn("in_progress", "0 15 * * 5", at, time.UTC)
	if !utcGate.Allowed || utcGate.WithinWindow {
		t.Fatalf("09:35 UTC is not the 15:00 UTC window, gate = %+v", utcGate)
	}
	nextUTC := utcGate.NextOpening.In(time.UTC)
	if nextUTC.Weekday() != time.Friday || nextUTC.Hour() != 15 || nextUTC.Minute() != 0 {
		t.Fatalf("next UTC opening = %s", nextUTC)
	}
	// At 14:30 in India the window is still closed and the next opening is
	// 15:00 on the ring's clock, not 15:00 UTC.
	before := time.Date(2026, 12, 11, 9, 0, 0, 0, time.UTC)
	queued := EvaluatePushIn("in_progress", "0 15 * * 5", before, kolkata)
	if queued.WithinWindow {
		t.Fatalf("14:30 IST should be outside the 15:00 window, gate = %+v", queued)
	}
	next := queued.NextOpening.In(kolkata)
	if next.Weekday() != time.Friday || next.Hour() != 15 || next.Minute() != 0 {
		t.Fatalf("next opening in the ring zone = %s", next)
	}
	if loc, label := ResolveLocation("Asia/Kolkata"); loc == nil || label != "Asia/Kolkata" {
		t.Fatalf("resolve zone = %v %q", loc, label)
	}
	if _, label := ResolveLocation("not/a-zone"); label != "UTC" {
		t.Fatalf("invalid zone should fall back to UTC, got %q", label)
	}
}

func TestEvaluatePush(t *testing.T) {
	spec := "0 2 * * 6"
	inside := time.Date(2026, 12, 5, 2, 30, 0, 0, time.UTC)
	if gate := EvaluatePush("in_progress", spec, inside); !gate.Allowed || !gate.WithinWindow {
		t.Fatalf("inside window gate = %+v", gate)
	}
	outside := time.Date(2026, 12, 5, 9, 0, 0, 0, time.UTC)
	gate := EvaluatePush("in_progress", spec, outside)
	if !gate.Allowed || gate.WithinWindow {
		t.Fatalf("outside window should queue, gate = %+v", gate)
	}
	if gate.NextOpening.IsZero() {
		t.Fatal("outside window must report the next opening")
	}
	if gate := EvaluatePush("paused", spec, inside); gate.Allowed {
		t.Fatalf("paused ring must not dispatch: %+v", gate)
	}
	if gate := EvaluatePush("rolled_back", spec, inside); gate.Allowed {
		t.Fatalf("rolled-back ring must not dispatch: %+v", gate)
	}
	if gate := EvaluatePush("complete", spec, inside); !gate.Allowed {
		t.Fatalf("a complete ring must accept a new patch and start a new rollout: %+v", gate)
	}
}

func TestTransition(t *testing.T) {
	cases := []struct {
		state, action, want string
		ok                  bool
	}{
		{"scheduled", "resume", "in_progress", true},
		{"paused", "resume", "in_progress", true},
		{"in_progress", "pause", "paused", true},
		{"scheduled", "pause", "paused", true},
		{"in_progress", "rollback", "rolled_back", true},
		{"rolled_back", "retry", "in_progress", true},
		{"complete", "resume", "in_progress", true},
		{"paused", "rollback", "rolled_back", true},
		{"paused", "bogus", "paused", false},
	}
	for _, tc := range cases {
		got, ok := Transition(tc.state, tc.action)
		if got != tc.want || ok != tc.ok {
			t.Fatalf("Transition(%q,%q) = %q,%v want %q,%v", tc.state, tc.action, got, ok, tc.want, tc.ok)
		}
	}
}

func TestShouldPause(t *testing.T) {
	if ShouldPause(5, 1, 4) {
		t.Fatal("fewer than five tasks must not pause")
	}
	if ShouldPause(5, 1, 100) {
		t.Fatal("1% failure is below a 5% budget")
	}
	if !ShouldPause(20, 3, 10) {
		t.Fatal("30% failure must exceed a 20% budget")
	}
	if ShouldPause(20, 0, 100) {
		t.Fatal("no failures must never pause")
	}
}
