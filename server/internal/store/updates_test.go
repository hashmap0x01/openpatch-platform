package store

import (
	"testing"

	"github.com/openpatch/server/internal/model"
)

func TestUpdatesFromChecksParsesPacmanEvidence(t *testing.T) {
	checks := []model.ComplianceCheck{{
		CheckID: "pending_updates",
		Status:  "fail",
		Evidence: "4 package(s) upgradable via pacman:\n" +
			"mise-bin 2026.12.5-1 -> 2026.12.6-1\n" +
			"pi-coding-agent 1.8.0-2 -> 1.9.0-1\n",
	}}
	updates := updatesFromChecks(checks)
	if len(updates) != 2 {
		t.Fatalf("expected 2 updates, got %d", len(updates))
	}
	if updates[0].PackageName != "mise-bin" || updates[0].TargetVersion != "2026.12.6-1" ||
		updates[0].AdvisoryID != "OS-UPDATE:pacman" {
		t.Fatalf("unexpected update: %+v", updates[0])
	}
}

func TestUpdatesFromChecksIgnoresPassingOrUnrelatedChecks(t *testing.T) {
	checks := []model.ComplianceCheck{
		{CheckID: "pending_updates", Status: "pass", Evidence: "nothing to do"},
		{CheckID: "firewall", Status: "fail", Evidence: "pkg 1 -> 2"},
	}
	if got := updatesFromChecks(checks); len(got) != 0 {
		t.Fatalf("expected no updates, got %+v", got)
	}
}

func TestNormaliseUpdateAdvisoryAndSeverity(t *testing.T) {
	if got := normaliseUpdateAdvisory(model.InventoryUpdate{SourceManager: "apt"}); got != "OS-UPDATE:apt" {
		t.Fatalf("unexpected advisory: %s", got)
	}
	if got := normaliseUpdateAdvisory(model.InventoryUpdate{AdvisoryID: "OS-UPDATE:pacman"}); got != "OS-UPDATE:pacman" {
		t.Fatalf("unexpected advisory: %s", got)
	}
	if got := normaliseUpdateSeverity("CRITICAL"); got != "critical" {
		t.Fatalf("unexpected severity: %s", got)
	}
	if got := normaliseUpdateSeverity("weird"); got != "medium" {
		t.Fatalf("unexpected severity: %s", got)
	}
}
