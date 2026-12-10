package store

import "testing"

func TestCPEProductMatchUsesVulnerabilityProduct(t *testing.T) {
	openssh := "cpe:2.3:a:openbsd:openssh:9.6p1:*:*:*:*:*:*:*"
	if !cpeProductMatches("OpenSSH", openssh, "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*") {
		t.Fatal("OpenSSH should match the OpenSSH advisory")
	}
	if cpeProductMatches("OpenSSH", openssh, "cpe:2.3:a:nginx:nginx:*:*:*:*:*:*:*:*") {
		t.Fatal("nginx must not match an OpenSSH package")
	}
	if cpeProductMatches("OpenSSH", openssh, "cpe:2.3:a:tukaani:xz:*:*:*:*:*:*:*:*") {
		t.Fatal("xz must not match an OpenSSH package")
	}
}

func TestVersionAtLeast(t *testing.T) {
	cases := []struct {
		installed string
		fixed     string
		want      bool
	}{
		{"9.6p1", "9.8p1", false},
		{"9.8p1", "9.8p1", true},
		{"9.9p1", "9.8p1", true},
		{"8.5.0", "8.4.0", true},
		{"3.0.13-1ubuntu1.2", "3.0.13-1ubuntu1.3", false},
		{"1:3.0.13-1ubuntu1.4", "3.0.13-1ubuntu1.3", true},
		{"9.8", "9.8.1", false},
	}
	for _, tc := range cases {
		if got := versionAtLeast(tc.installed, tc.fixed); got != tc.want {
			t.Fatalf("versionAtLeast(%q, %q) = %v, want %v", tc.installed, tc.fixed, got, tc.want)
		}
	}
}
