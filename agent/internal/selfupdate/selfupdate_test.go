package selfupdate

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func testKey(t *testing.T) (ed25519.PrivateKey, ed25519.PublicKey) {
	t.Helper()
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	private := ed25519.NewKeyFromSeed(seed)
	return private, private.Public().(ed25519.PublicKey)
}

func signedEntry(t *testing.T, private ed25519.PrivateKey, body []byte) Entry {
	t.Helper()
	sum := sha256.Sum256(body)
	entry := Entry{
		Version: "9.9.9",
		OS:      runtime.GOOS,
		Arch:    runtime.GOARCH,
		URL:     "/api/v1/agents/openpatch-agent-test",
		SHA256:  hex.EncodeToString(sum[:]),
		Size:    int64(len(body)),
	}
	signature, err := SignEntry(private, entry)
	if err != nil {
		t.Fatalf("SignEntry: %v", err)
	}
	entry.Signature = signature
	return entry
}

func TestVerifyEntryRejectsTampering(t *testing.T) {
	private, public := testKey(t)
	entry := signedEntry(t, private, []byte("binary"))
	if err := VerifyEntry(public, entry); err != nil {
		t.Fatalf("valid entry rejected: %v", err)
	}
	tampered := entry
	tampered.SHA256 = strings.Repeat("0", 64)
	if err := VerifyEntry(public, tampered); err == nil {
		t.Fatal("expected tampered sha256 to fail verification")
	}
	tampered = entry
	tampered.URL = "/api/v1/agents/evil"
	if err := VerifyEntry(public, tampered); err == nil {
		t.Fatal("expected tampered url to fail verification")
	}
	tampered = entry
	tampered.Signature = ""
	if err := VerifyEntry(public, tampered); err == nil {
		t.Fatal("expected missing signature to fail verification")
	}
	_, otherPublic := func() (ed25519.PrivateKey, ed25519.PublicKey) {
		seed := make([]byte, ed25519.SeedSize)
		seed[0] = 42
		priv := ed25519.NewKeyFromSeed(seed)
		return priv, priv.Public().(ed25519.PublicKey)
	}()
	if err := VerifyEntry(otherPublic, entry); err == nil {
		t.Fatal("expected a different public key to reject the signature")
	}
}

func TestSelectAssetNormalizesPlatforms(t *testing.T) {
	manifest := Manifest{Version: "1.0.0", Assets: []Entry{
		{OS: "darwin", Arch: "arm64"},
		{OS: "linux", Arch: "amd64"},
	}}
	if entry, err := SelectAsset(manifest, "macos", "aarch64"); err != nil || entry.OS != "darwin" {
		t.Fatalf("macos/aarch64 selection = %+v, %v", entry, err)
	}
	if entry, err := SelectAsset(manifest, "linux", "x86_64"); err != nil || entry.Arch != "amd64" {
		t.Fatalf("linux/x86_64 selection = %+v, %v", entry, err)
	}
	if _, err := SelectAsset(manifest, "windows", "amd64"); err == nil {
		t.Fatal("expected missing platform error")
	}
}

func TestApplyVerifiesAndSwaps(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix swap path")
	}
	private, public := testKey(t)
	// A tiny executable script that reports the expected version.
	newBinary := []byte("#!/bin/sh\necho 9.9.9\n")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(newBinary)
	}))
	defer server.Close()
	entry := signedEntry(t, private, newBinary)

	dir := t.TempDir()
	dataDir := filepath.Join(dir, "data")
	exe := filepath.Join(dir, "openpatch-agent")
	oldBinary := "#!/bin/sh\necho 1.0.0\n"
	if err := os.WriteFile(exe, []byte(oldBinary), 0o755); err != nil {
		t.Fatal(err)
	}

	var gotURL string
	apply := func(override Entry) (*Applied, error) {
		return Apply(context.Background(), override, Options{
			ExecutablePath: exe,
			DataDir:        dataDir,
			PublicKey:      public,
			Fetch: func(ctx context.Context, url string) (io.ReadCloser, error) {
				gotURL = url
				resp, err := http.Get(server.URL + "/agent")
				if err != nil {
					return nil, err
				}
				return resp.Body, nil
			},
		})
	}
	if _, err := apply(entry); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if gotURL != entry.URL {
		t.Fatalf("fetch url = %q, want %q", gotURL, entry.URL)
	}
	replaced, _ := os.ReadFile(exe)
	if !strings.Contains(string(replaced), "9.9.9") {
		t.Fatalf("executable was not replaced: %q", replaced)
	}
	backup, err := os.ReadFile(exe + ".bak")
	if err != nil || string(backup) != oldBinary {
		t.Fatalf("backup missing or wrong: %q, %v", backup, err)
	}
	marker, err := ReadMarker(dataDir)
	if err != nil || marker.Version != "9.9.9" {
		t.Fatalf("marker = %+v, %v", marker, err)
	}
	msg, handled := ReconcilePending(dataDir, "9.9.9")
	if !handled || !strings.Contains(msg, "confirmed") {
		t.Fatalf("ReconcilePending = %q, %v", msg, handled)
	}
	if _, err := ReadMarker(dataDir); !os.IsNotExist(err) {
		t.Fatalf("marker should be removed, err=%v", err)
	}
}

func TestApplyRejectsBadSignatureAndLeavesBinaryUntouched(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix swap path")
	}
	private, public := testKey(t)
	newBinary := []byte("#!/bin/sh\necho 9.9.9\n")
	entry := signedEntry(t, private, newBinary)
	entry.Signature = "AAAA"

	dir := t.TempDir()
	exe := filepath.Join(dir, "openpatch-agent")
	oldBinary := "#!/bin/sh\necho 1.0.0\n"
	if err := os.WriteFile(exe, []byte(oldBinary), 0o755); err != nil {
		t.Fatal(err)
	}
	_, err := Apply(context.Background(), entry, Options{
		ExecutablePath: exe,
		DataDir:        filepath.Join(dir, "data"),
		PublicKey:      public,
		Fetch: func(ctx context.Context, url string) (io.ReadCloser, error) {
			t.Fatal("fetch must not run when the signature is invalid")
			return nil, nil
		},
	})
	if err == nil || !strings.Contains(err.Error(), "signature") {
		t.Fatalf("expected signature failure, got %v", err)
	}
	still, _ := os.ReadFile(exe)
	if string(still) != oldBinary {
		t.Fatalf("binary changed despite bad signature: %q", still)
	}
	if _, err := os.Stat(exe + ".bak"); !os.IsNotExist(err) {
		t.Fatalf("backup should not exist, err=%v", err)
	}
}

func TestApplyRejectsChecksumMismatch(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix swap path")
	}
	private, public := testKey(t)
	newBinary := []byte("#!/bin/sh\necho 9.9.9\n")
	entry := signedEntry(t, private, newBinary)
	entry.SHA256 = strings.Repeat("a", 64)
	// Re-sign so the signature is valid and the checksum check is what fails.
	signature, err := SignEntry(private, entry)
	if err != nil {
		t.Fatal(err)
	}
	entry.Signature = signature

	dir := t.TempDir()
	exe := filepath.Join(dir, "openpatch-agent")
	oldBinary := "#!/bin/sh\necho 1.0.0\n"
	if err := os.WriteFile(exe, []byte(oldBinary), 0o755); err != nil {
		t.Fatal(err)
	}
	_, err = Apply(context.Background(), entry, Options{
		ExecutablePath: exe,
		DataDir:        filepath.Join(dir, "data"),
		PublicKey:      public,
		Fetch: func(ctx context.Context, url string) (io.ReadCloser, error) {
			return io.NopCloser(strings.NewReader(string(newBinary))), nil
		},
	})
	if err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("expected checksum mismatch, got %v", err)
	}
	still, _ := os.ReadFile(exe)
	if string(still) != oldBinary {
		t.Fatalf("binary changed despite checksum mismatch: %q", still)
	}
}

func TestApplyRejectsVersionMismatchAndLeavesOldProxy(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix swap path")
	}
	private, public := testKey(t)
	newBinary := []byte("#!/bin/sh\necho 8.8.8\n") // script reports wrong version
	entry := signedEntry(t, private, newBinary)
	entry.Version = "9.9.9"
	signature, _ := SignEntry(private, entry)
	entry.Signature = signature

	dir := t.TempDir()
	exe := filepath.Join(dir, "openpatch-agent")
	oldBinary := "#!/bin/sh\necho 1.0.0\n"
	if err := os.WriteFile(exe, []byte(oldBinary), 0o755); err != nil {
		t.Fatal(err)
	}
	_, err := Apply(context.Background(), entry, Options{
		ExecutablePath: exe,
		DataDir:        filepath.Join(dir, "data"),
		PublicKey:      public,
		Fetch: func(ctx context.Context, url string) (io.ReadCloser, error) {
			return io.NopCloser(strings.NewReader(string(newBinary))), nil
		},
	})
	if err == nil || !strings.Contains(err.Error(), "version") {
		t.Fatalf("expected version check failure, got %v", err)
	}
	still, _ := os.ReadFile(exe)
	if string(still) != oldBinary {
		t.Fatalf("binary changed despite version mismatch: %q", still)
	}
}

func TestRestartIfPendingTreatsSignalTerminationAsHandoff(t *testing.T) {
	dir := t.TempDir()
	marker := Marker{Version: "9.9.9", Executable: "/tmp/agent", BackupPath: "/tmp/agent.bak", RequestedAt: time.Now().UTC()}
	encoded, _ := json.Marshal(marker)
	if err := os.WriteFile(filepath.Join(dir, markerFilename), encoded, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OPENPATCH_SELFUPDATE_RESTART_COMMAND", "kill -TERM $$")
	handled, err := RestartIfPending(context.Background(), dir)
	if !handled || err != nil {
		t.Fatalf("RestartIfPending with signal-terminated helper = %v, %v", handled, err)
	}
	removeMarker(dir)
}

func TestRestartIfPendingUsesConfiguredCommand(t *testing.T) {
	dir := t.TempDir()
	marker := Marker{Version: "9.9.9", Executable: "/tmp/agent", BackupPath: "/tmp/agent.bak", RequestedAt: time.Now().UTC()}
	encoded, _ := json.Marshal(marker)
	if err := os.WriteFile(filepath.Join(dir, markerFilename), encoded, 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "restarted")
	t.Setenv("OPENPATCH_SELFUPDATE_RESTART_COMMAND", "touch "+out)
	handled, err := RestartIfPending(context.Background(), dir)
	if !handled || err != nil {
		t.Fatalf("RestartIfPending = %v, %v", handled, err)
	}
	if _, err := os.Stat(out); err != nil {
		t.Fatalf("restart command did not run: %v", err)
	}
	if msg, handled := ReconcilePending(dir, "9.9.9"); !handled || !strings.Contains(msg, "confirmed") {
		t.Fatalf("ReconcilePending = %q, %v", msg, handled)
	}
	handled, err = RestartIfPending(context.Background(), dir)
	if handled || err != nil {
		t.Fatalf("second RestartIfPending should be a no-op, got %v, %v", handled, err)
	}
}
