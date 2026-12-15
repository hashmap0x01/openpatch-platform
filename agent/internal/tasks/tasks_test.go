package tasks

import (
	"context"
	"testing"
)

func TestVersionsEqual(t *testing.T) {
	cases := []struct {
		installed, target string
		want              bool
	}{
		{"2026.12.5-1", "2026.12.5-1", true},
		{"2026.12.5-1", "2026.12.6-1", false},
		{"1:2.38.1-5+deb12u3", "1:2.38.1-5+deb12u3", true},
		{"0:1.2.3-1", "1.2.3-1", true},
		{"(none):1.2.3-1", "1.2.3-1", true},
	}
	for _, tc := range cases {
		if got := versionsEqual(tc.installed, tc.target); got != tc.want {
			t.Fatalf("versionsEqual(%q, %q) = %v, want %v", tc.installed, tc.target, got, tc.want)
		}
	}
}

func TestVersionSatisfiesNewerInstalled(t *testing.T) {
	ctx := context.Background()
	if ok, newer := versionSatisfies(ctx, "1.106.6", "1.106.5"); exists("dpkg") && (!ok || !newer) {
		t.Fatalf("versionSatisfies(1.106.6, 1.106.5) = (%v, %v), want (true, true)", ok, newer)
	}
	if ok, newer := versionSatisfies(ctx, "1.106.5", "1.106.6"); exists("dpkg") && (ok || newer) {
		t.Fatalf("versionSatisfies(1.106.5, 1.106.6) = (%v, %v), want (false, false)", ok, newer)
	}
	if ok, newer := versionSatisfies(ctx, "1.106.5", "1.106.5"); !ok || newer {
		t.Fatalf("versionSatisfies equal = (%v, %v), want (true, false)", ok, newer)
	}
}
