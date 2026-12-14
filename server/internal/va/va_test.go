package va

import (
	"encoding/json"
	"testing"
)

func TestCVSS3BaseScore(t *testing.T) {
	cases := []struct {
		vector string
		want   float64
		wantS  string
	}{
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "critical"},
		{"CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 8.4, "high"},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", 5.3, "medium"},
		{"CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1, "medium"},
	}
	for _, tc := range cases {
		score, ok := cvss3BaseScore(tc.vector)
		if !ok {
			t.Fatalf("cvss3BaseScore(%q) failed to parse", tc.vector)
		}
		if score != tc.want {
			t.Errorf("cvss3BaseScore(%q) = %v, want %v", tc.vector, score, tc.want)
		}
		if got := severityForScore(score); got != tc.wantS {
			t.Errorf("severityForScore(%v) = %q, want %q", score, got, tc.wantS)
		}
	}
	if _, ok := cvss3BaseScore("not-a-vector"); ok {
		t.Fatal("an invalid vector must not produce a score")
	}
}

func TestOSVFixedVersionPicksMatchingPackage(t *testing.T) {
	raw := `{"id":"DEBIAN-CVE-TEST","affected":[
		{"package":{"name":"openssl","ecosystem":"Debian:12"},
		 "ranges":[{"events":[{"introduced":"0"},{"fixed":"3.0.15-1~deb12u1"}]}],
		 "versions":["3.0.14-1~deb12u1"]},
		{"package":{"name":"openssl","ecosystem":"Debian:13"},
		 "ranges":[{"events":[{"introduced":"0"},{"fixed":"3.5.10-1~deb13u2"}]}],
		 "versions":["3.5.10-1~deb13u1"]}]}`
	var vuln osvVuln
	if err := json.Unmarshal([]byte(raw), &vuln); err != nil {
		t.Fatalf("decode fixture: %v", err)
	}
	// Inventory knows only the "Debian" family; the release comes from which
	// affected entry lists the installed version.
	if got := osvFixedVersion(&vuln, "openssl", "Debian", "3.5.10-1~deb13u1"); got != "3.5.10-1~deb13u2" {
		t.Fatalf("osvFixedVersion = %q, want the Debian:13 fix", got)
	}
	if got := osvFixedVersion(&vuln, "openssl", "Debian", "3.0.14-1~deb12u1"); got != "3.0.15-1~deb12u1" {
		t.Fatalf("osvFixedVersion = %q, want the Debian:12 fix", got)
	}
	if got := osvFixedVersion(&vuln, "curl", "Debian", "8.14.1-2"); got != "" {
		t.Fatalf("osvFixedVersion for an unrelated package = %q, want empty", got)
	}
	if got := osvFixedVersion(&vuln, "openssl", "Alpine", "3.5.10-r0"); got != "" {
		t.Fatalf("osvFixedVersion for another ecosystem = %q, want empty", got)
	}
}

func TestOSVFixedVersionUsesDistroHint(t *testing.T) {
	raw := `{"affected":[
		{"package":{"name":"perl","ecosystem":"Debian:12"},"ranges":[{"events":[{"fixed":"5.36.0-7+deb12u4"}]}]},
		{"package":{"name":"perl","ecosystem":"Debian:13"},"ranges":[{"events":[{"fixed":"5.40.1-6+deb13u2"}]}]}]}`
	var vuln osvVuln
	if err := json.Unmarshal([]byte(raw), &vuln); err != nil {
		t.Fatalf("decode fixture: %v", err)
	}
	// The installed version's "deb13" suffix must select the Debian:13 entry
	// even when the record does not list the exact installed version.
	if got := osvFixedVersion(&vuln, "perl", "Debian", "5.40.1-6+deb13u1"); got != "5.40.1-6+deb13u2" {
		t.Fatalf("osvFixedVersion = %q, want the Debian:13 fix", got)
	}
	if got := osvFixedVersion(&vuln, "perl", "Debian", "5.36.0-7+deb12u3"); got != "5.36.0-7+deb12u4" {
		t.Fatalf("osvFixedVersion = %q, want the Debian:12 fix", got)
	}
}

func TestOSVCVECanonicalisesDebianIDs(t *testing.T) {
	v := &osvVuln{ID: "DEBIAN-CVE-2026-57432"}
	if got := osvCVE(v); got != "CVE-2026-57432" {
		t.Fatalf("osvCVE = %q, want CVE-2026-57432", got)
	}
	withAlias := &osvVuln{ID: "DEBIAN-CVE-2026-1", Aliases: []string{"CVE-2026-9999"}}
	if got := osvCVE(withAlias); got != "CVE-2026-9999" {
		t.Fatalf("osvCVE alias = %q, want the alias", got)
	}
}

func TestArchVersionLess(t *testing.T) {
	cases := []struct {
		installed, fixed string
		want             bool
	}{
		{"9.0.1224-1", "9.0.1225-1", true},
		{"9.0.1225-1", "9.0.1224-1", false},
		{"9.0.1225-1", "9.0.1225-1", false},
		{"1:2.0-1", "2.1-1", false}, // epoch 1 beats epoch 0
		{"8.14.1-2", "8.15.0-1", true},
	}
	for _, tc := range cases {
		if got := archVersionLess(tc.installed, tc.fixed); got != tc.want {
			t.Errorf("archVersionLess(%q, %q) = %v, want %v", tc.installed, tc.fixed, got, tc.want)
		}
	}
}
