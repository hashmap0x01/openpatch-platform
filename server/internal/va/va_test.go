package va

import (
	"encoding/json"
	"testing"
)

func TestOSVFixedVersionPicksMatchingPackage(t *testing.T) {
	raw := `{"id":"DEBIAN-CVE-TEST","affected":[
		{"package":{"name":"openssl","ecosystem":"Debian:13"},
		 "ranges":[{"events":[{"introduced":"0"},{"fixed":"3.5.10-1~deb13u2"}]}]}]}`
	var vuln osvVuln
	if err := json.Unmarshal([]byte(raw), &vuln); err != nil {
		t.Fatalf("decode fixture: %v", err)
	}
	if got := osvFixedVersion(&vuln, "openssl", "Debian:13"); got != "3.5.10-1~deb13u2" {
		t.Fatalf("osvFixedVersion = %q, want the fixed event for openssl", got)
	}
	if got := osvFixedVersion(&vuln, "curl", "Debian:13"); got != "" {
		t.Fatalf("osvFixedVersion for an unrelated package = %q, want empty", got)
	}
	if got := osvFixedVersion(&vuln, "openssl", "Alpine:v3.20"); got != "" {
		t.Fatalf("osvFixedVersion for another ecosystem = %q, want empty", got)
	}
}
