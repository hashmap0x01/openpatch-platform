package tasks

import "testing"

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
