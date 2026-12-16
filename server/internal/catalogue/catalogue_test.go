package catalogue

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestManifestSignsVerifiesAndRejectsTamper(t *testing.T) {
	dir := t.TempDir()
	signer, err := LoadOrCreate(dir)
	if err != nil {
		t.Fatal(err)
	}
	again, err := LoadOrCreate(dir)
	if err != nil || again.KeyID != signer.KeyID || again.PublicBase64 != signer.PublicBase64 {
		t.Fatalf("signer key did not persist: %v", err)
	}
	body, err := BuildManifest(signer, []ManifestEntry{{
		AppKey: "testapp", Name: "Test App", Vendor: "OpenPatch", Category: "utility",
		Platforms: []string{"linux"}, DetectNames: []string{"Test App"},
		Releases: []ManifestRelease{{ID: "r1", Platform: "linux", Version: "1.0.0", CacheID: "c1", FileName: "test.sh", SHA256: "abc", RollbackMode: "script"}},
	}}, time.Unix(1700000000, 0))
	if err != nil {
		t.Fatal(err)
	}
	var env Envelope
	if err := json.Unmarshal(body, &env); err != nil {
		t.Fatal(err)
	}
	if err := VerifyEnvelope(env, signer.PublicBase64); err != nil {
		t.Fatalf("valid manifest failed verification: %v", err)
	}
	// Emphasise compact serialisation (no indentation of embedded payload).
	if strings.Contains(string(body), "\n  \"payload\"") {
		t.Fatal("manifest envelope was not compact")
	}
	var tampered Envelope
	_ = json.Unmarshal(body, &tampered)
	tampered.Payload = json.RawMessage(strings.Replace(string(tampered.Payload), `"version":"1.0.0"`, `"version":"9.9.9"`, 1))
	if err := VerifyEnvelope(tampered, signer.PublicBase64); err == nil {
		t.Fatal("tampered manifest verified")
	}
	other, _ := LoadOrCreate(t.TempDir())
	if err := VerifyEnvelope(env, other.PublicBase64); err == nil {
		t.Fatal("manifest verified with the wrong key")
	}
}
