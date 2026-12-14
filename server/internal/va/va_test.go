package va

import (
	"encoding/json"
	"testing"
)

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
