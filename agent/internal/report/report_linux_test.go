//go:build linux

package report

import "testing"

func TestParsePacmanUpdates(t *testing.T) {
	updates := parsePacmanUpdates([]string{
		"mise-bin 2026.12.5-1 -> 2026.12.6-1",
		"qwen-code 0.29.8-1 -> 0.29.9-1",
		"not an update line",
	})
	if len(updates) != 2 {
		t.Fatalf("expected 2 updates, got %d", len(updates))
	}
	if updates[0].PackageName != "mise-bin" || updates[0].CurrentVersion != "2026.12.5-1" ||
		updates[0].TargetVersion != "2026.12.6-1" || updates[0].AdvisoryID != "OS-UPDATE:pacman" {
		t.Fatalf("unexpected update: %+v", updates[0])
	}
}

func TestParseAPTUpdates(t *testing.T) {
	out := "Inst libssl3 [3.0.1] (3.0.2 Ubuntu:22.04/jammy-security [amd64])\n" +
		"Inst curl (7.81.0-1ubuntu1.16 Ubuntu:22.04/jammy-updates [amd64])\n" +
		"Conf curl (7.81.0-1ubuntu1.16 Ubuntu:22.04/jammy-updates [amd64])\n"
	updates := parseAPTUpdates(out)
	if len(updates) != 2 {
		t.Fatalf("expected 2 updates, got %d", len(updates))
	}
	if updates[0].CurrentVersion != "3.0.1" || updates[0].TargetVersion != "3.0.2" || !updates[0].IsSecurity {
		t.Fatalf("unexpected security update: %+v", updates[0])
	}
	if updates[1].PackageName != "curl" || updates[1].CurrentVersion != "" || updates[1].IsSecurity {
		t.Fatalf("unexpected curl update: %+v", updates[1])
	}
}

func TestParseDNFUpdates(t *testing.T) {
	out := "Last metadata expiration check: 0:10:00 ago.\n" +
		"openssl.x86_64  1:3.0.7-24.el9  baseos\n" +
		"kernel.x86_64  5.14.0-362.el9  updates-security\n"
	updates := parseDNFUpdates(out)
	if len(updates) != 2 {
		t.Fatalf("expected 2 updates, got %d", len(updates))
	}
	if updates[0].PackageName != "openssl" || updates[0].TargetVersion != "1:3.0.7-24.el9" {
		t.Fatalf("unexpected update: %+v", updates[0])
	}
	if !updates[1].IsSecurity {
		t.Fatalf("expected security repo to mark the update: %+v", updates[1])
	}
}

func TestParseAPKUpdates(t *testing.T) {
	out := "musl-1.2.4-r2 < 1.2.5-r0\nbusybox-1.36.0-r9 < 1.36.1-r0\n"
	updates := parseAPKUpdates(out)
	if len(updates) != 2 {
		t.Fatalf("expected 2 updates, got %d", len(updates))
	}
	if updates[0].PackageName != "musl" || updates[0].CurrentVersion != "1.2.4-r2" ||
		updates[0].TargetVersion != "1.2.5-r0" {
		t.Fatalf("unexpected update: %+v", updates[0])
	}
}
