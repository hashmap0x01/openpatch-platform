package agentrelease

import "testing"

func TestParseRejectsUnsignedOrInvalidManifest(t *testing.T) {
	valid := `{"version":"0.4.2","assets":[{"version":"0.4.2","os":"linux","arch":"amd64","url":"/api/v1/agents/openpatch-agent-linux-amd64","sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","signature":"c2ln"}]}`
	if _, err := Parse([]byte(valid)); err != nil {
		t.Fatalf("valid manifest rejected: %v", err)
	}
	cases := map[string]string{
		"empty":     `{}`,
		"unsigned":  `{"version":"0.4.2","assets":[{"version":"0.4.2","os":"linux","arch":"amd64","url":"/x","sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}]}`,
		"badsha":    `{"version":"0.4.2","assets":[{"version":"0.4.2","os":"linux","arch":"amd64","url":"/x","sha256":"abc","signature":"c2ln"}]}`,
		"no assets": `{"version":"0.4.2","assets":[]}`,
	}
	for name, body := range cases {
		if _, err := Parse([]byte(body)); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestSelectNormalizesNodePlatformNames(t *testing.T) {
	manifest := &Manifest{Version: "0.4.2", Assets: []Entry{
		{Version: "0.4.2", OS: "darwin", Arch: "arm64", URL: "/d", SHA256: "x", Signature: "y"},
		{Version: "0.4.2", OS: "linux", Arch: "amd64", URL: "/l", SHA256: "x", Signature: "y"},
	}}
	if entry, err := Select(manifest, "macos", "aarch64"); err != nil || entry.OS != "darwin" {
		t.Fatalf("macos selection = %+v, %v", entry, err)
	}
	if entry, err := Select(manifest, "linux", "x86_64"); err != nil || entry.URL != "/l" {
		t.Fatalf("linux selection = %+v, %v", entry, err)
	}
	if _, err := Select(manifest, "windows", "amd64"); err == nil {
		t.Fatal("expected missing platform error")
	}
	// Android endpoints stay on the APK path: no manifest asset may match them.
	if _, err := Select(manifest, "android", "arm64"); err == nil {
		t.Fatal("android must not match an OS agent release asset")
	}
}
