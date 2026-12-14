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

func TestCPEProductMatchRejectsSubstringNoise(t *testing.T) {
	cases := []struct {
		name    string
		appName string
		appCPE  string
		vulnCPE string
		want    bool
	}{
		// These are the real false positives seen in a live fleet.
		{"nss is not openssl", "nss", "cpe:2.3:a:nss:nss:3.134-1:*:*:*:*:*:*:*", "cpe:2.3:a:*:openssl:*:*:*:*:*:*:*:*", false},
		{"kwindowsystem is not windows", "kwindowsystem", "cpe:2.3:a:kwindowsystem:kwindowsystem:6.32.0:*", "cpe:2.3:a:microsoft:windows:*:*:*:*:*:*:*:*", false},
		{"bat is not acrobat", "bat", "cpe:2.3:a:bat:bat:0.25:*:*:*:*:*:*:*", "cpe:2.3:a:adobe:acrobat_and_reader:*:*:*:*:*:*:*:*", false},
		{"apt is not cisco asa", "apt", "cpe:2.3:a:apt:apt:3.0.3:*:*:*:*:*:*:*", "cpe:2.3:a:cisco:adaptive_security_appliance_(asa):*", false},
		{"coreutils is not drupal core", "coreutils", "cpe:2.3:a:coreutils:coreutils:9.7:*:*:*:*:*:*:*", "cpe:2.3:a:drupal:core:*:*:*:*:*:*:*:*", false},
		{"tftp-hpa is not php", "tftp-hpa", "cpe:2.3:a:tftp_hpa:tftp_hpa:5.2:*:*:*:*:*:*:*", "cpe:2.3:a:php_group:php:*:*:*:*:*:*:*:*", false},
		// Real matches that must survive.
		{"exact product with synthetic vendor", "curl", "cpe:2.3:a:curl:curl:8.23.0:*:*:*:*:*:*:*", "cpe:2.3:a:haxx:curl:*:*:*:*:*:*:*:*", true},
		{"vendor wildcard advisory", "perl", "cpe:2.3:a:perl:perl:5.40:*:*:*:*:*:*:*", "cpe:2.3:a:*:perl:*:*:*:*:*:*:*:*", true},
		{"distinct vendor must agree", "openssl", "cpe:2.3:a:openssl:openssl:3.5:*", "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*", true},
		{"distinct vendor mismatch", "openssl", "cpe:2.3:a:debian:openssl:3.5:*", "cpe:2.3:a:othervendor:openssl:*", false},
		{"debian arch suffix ignored", "libnftables1:amd64", "", "cpe:2.3:a:*:libnftables1:*:*:*:*:*:*:*:*", true},
	}
	for _, tc := range cases {
		if got := cpeProductMatches(tc.appName, tc.appCPE, tc.vulnCPE); got != tc.want {
			t.Errorf("%s: cpeProductMatches(%q, %q, %q) = %v, want %v",
				tc.name, tc.appName, tc.appCPE, tc.vulnCPE, got, tc.want)
		}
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
