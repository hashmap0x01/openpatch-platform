package selfupdate

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const (
	markerFilename   = "self-update-pending.json"
	defaultMaxBytes  = 256 << 20 // 256 MiB sanity cap for an agent binary
	versionCheckTime = 15 * time.Second
)

// Options controls Apply. ExecutablePath and DataDir are required in the agent.
type Options struct {
	ExecutablePath   string
	DataDir          string
	Fetch            func(ctx context.Context, url string) (io.ReadCloser, error)
	SkipVersionCheck bool
	// PublicKey overrides the embedded key for tests; production leaves it nil.
	PublicKey ed25519.PublicKey
}

// Applied describes a completed staging/swap. RestartRequired is always true
// on success: the service must restart to run the new binary.
type Applied struct {
	Version         string
	ExecutablePath  string
	NewPath         string
	BackupPath      string
	RestartRequired bool
}

// Marker is written next to the agent state so a crash between swap and
// restart is reconcilable on the next start.
type Marker struct {
	Version     string    `json:"version"`
	Executable  string    `json:"executable"`
	NewPath     string    `json:"new_path,omitempty"`
	BackupPath  string    `json:"backup_path"`
	RequestedAt time.Time `json:"requested_at"`
}

// Apply verifies the signed entry, downloads and checksums the binary, checks
// that it reports the expected version, then replaces the executable atomically
// (or stages it for a Windows service helper). The previous binary is kept at
// <executable>.bak. Any failure before the swap leaves the current binary and
// process untouched.
func Apply(ctx context.Context, entry Entry, opts Options) (*Applied, error) {
	if err := ValidateEntry(entry); err != nil {
		return nil, err
	}
	if len(opts.PublicKey) > 0 {
		if err := VerifyEntry(opts.PublicKey, entry); err != nil {
			return nil, err
		}
	} else if err := Verify(entry); err != nil {
		return nil, err
	}
	if NormalizeOS(entry.OS) != NormalizeOS(runtime.GOOS) || NormalizeArch(entry.Arch) != NormalizeArch(runtime.GOARCH) {
		return nil, fmt.Errorf("release entry is for %s/%s, this agent is %s/%s",
			entry.OS, entry.Arch, runtime.GOOS, runtime.GOARCH)
	}
	if opts.Fetch == nil {
		return nil, errors.New("no download function configured")
	}
	executable := strings.TrimSpace(opts.ExecutablePath)
	if executable == "" {
		resolved, err := os.Executable()
		if err != nil {
			return nil, fmt.Errorf("resolve executable path: %w", err)
		}
		executable = resolved
	}
	if resolved, err := filepath.EvalSymlinks(executable); err == nil {
		executable = resolved
	}
	if opts.DataDir == "" {
		opts.DataDir = filepath.Dir(executable)
	}
	if err := os.MkdirAll(opts.DataDir, 0o700); err != nil {
		return nil, fmt.Errorf("create data dir: %w", err)
	}

	temp, err := stage(ctx, entry, executable, opts)
	if err != nil {
		return nil, err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(temp)
		}
	}()

	if !opts.SkipVersionCheck {
		if err := checkVersion(ctx, temp, entry.Version); err != nil {
			return nil, err
		}
	}

	applied, err := commitBinary(executable, temp)
	if err != nil {
		return nil, err
	}
	cleanup = false
	marker := Marker{
		Version:     entry.Version,
		Executable:  executable,
		NewPath:     applied.NewPath,
		BackupPath:  applied.BackupPath,
		RequestedAt: time.Now().UTC(),
	}
	if err := writeMarker(opts.DataDir, marker); err != nil {
		return nil, fmt.Errorf("self-update applied but could not write restart marker: %w", err)
	}
	applied.Version = entry.Version
	applied.ExecutablePath = executable
	applied.RestartRequired = true
	return applied, nil
}

func stage(ctx context.Context, entry Entry, executable string, opts Options) (string, error) {
	body, err := opts.Fetch(ctx, entry.URL)
	if err != nil {
		return "", fmt.Errorf("download agent release: %w", err)
	}
	defer body.Close()

	dir := filepath.Dir(executable)
	pattern := ".openpatch-agent-update-*"
	if runtime.GOOS == "windows" {
		pattern += ".exe"
	}
	temp, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return "", fmt.Errorf("create staging file: %w", err)
	}
	tempPath := temp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = temp.Close()
			_ = os.Remove(tempPath)
		}
	}()

	hasher := sha256.New()
	maxBytes := int64(defaultMaxBytes)
	if entry.Size > 0 && entry.Size < maxBytes {
		maxBytes = entry.Size + 1
	}
	written, err := io.Copy(io.MultiWriter(temp, hasher), io.LimitReader(body, maxBytes+1))
	if err != nil {
		return "", fmt.Errorf("write staged binary: %w", err)
	}
	if entry.Size > 0 && written != entry.Size {
		return "", fmt.Errorf("release size mismatch: expected %d bytes, received %d", entry.Size, written)
	}
	if written > maxBytes {
		return "", fmt.Errorf("release exceeds the %d byte download cap", maxBytes)
	}
	if err := temp.Sync(); err != nil {
		return "", fmt.Errorf("sync staged binary: %w", err)
	}
	if err := temp.Close(); err != nil {
		return "", fmt.Errorf("close staged binary: %w", err)
	}
	actual := hex.EncodeToString(hasher.Sum(nil))
	if !strings.EqualFold(actual, strings.TrimSpace(entry.SHA256)) {
		return "", fmt.Errorf("checksum mismatch for agent release: expected %s, received %s", entry.SHA256, actual)
	}
	if err := os.Chmod(tempPath, 0o755); err != nil {
		return "", fmt.Errorf("chmod staged binary: %w", err)
	}
	cleanup = false
	return tempPath, nil
}

func checkVersion(ctx context.Context, path, expected string) error {
	checkCtx, cancel := context.WithTimeout(ctx, versionCheckTime)
	defer cancel()
	output, err := exec.CommandContext(checkCtx, path, "version").CombinedOutput()
	if err != nil {
		return fmt.Errorf("staged agent failed its version check: %w: %s", err, strings.TrimSpace(string(output)))
	}
	actual := strings.TrimSpace(string(output))
	if actual != strings.TrimSpace(expected) {
		return fmt.Errorf("staged agent reports version %q, release expects %q", actual, expected)
	}
	return nil
}

// terminatedBySignal reports whether a command failed because it (or the
// agent's whole service cgroup) was terminated by a signal, which is expected
// when systemd stops the unit to restart it.
func terminatedBySignal(err error) bool {
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) && exitErr.ProcessState != nil {
		return exitErr.ExitCode() == -1
	}
	return false
}

func markerPath(dataDir string) string {
	return filepath.Join(dataDir, markerFilename)
}

func writeMarker(dataDir string, marker Marker) error {
	encoded, err := json.MarshalIndent(marker, "", "  ")
	if err != nil {
		return err
	}
	path := markerPath(dataDir)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, encoded, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// ReadMarker returns the pending restart marker, or os.ErrNotExist.
func ReadMarker(dataDir string) (*Marker, error) {
	raw, err := os.ReadFile(markerPath(dataDir))
	if err != nil {
		return nil, err
	}
	var marker Marker
	if err := json.Unmarshal(raw, &marker); err != nil {
		return nil, err
	}
	if marker.Version == "" {
		return nil, errors.New("pending self-update marker has no version")
	}
	return &marker, nil
}

func removeMarker(dataDir string) {
	_ = os.Remove(markerPath(dataDir))
}

// ReconcilePending is called at agent startup. It confirms an update that
// became active (and clears the marker), or reports that the pending version
// is not the running one.
func ReconcilePending(dataDir, currentVersion string) (string, bool) {
	marker, err := ReadMarker(dataDir)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			removeMarker(dataDir)
			return fmt.Sprintf("ignoring unreadable self-update marker: %v", err), true
		}
		return "", false
	}
	removeMarker(dataDir)
	if strings.TrimSpace(marker.Version) == strings.TrimSpace(currentVersion) {
		return fmt.Sprintf("self-update to %s confirmed (previous binary kept at %s)", currentVersion, marker.BackupPath), true
	}
	return fmt.Sprintf("pending self-update to %s did not become active; running %s (previous binary kept at %s)",
		marker.Version, currentVersion, marker.BackupPath), true
}

// RestartIfPending (re)starts the installed service when an update is pending.
// It returns handled=false when there is nothing to do; err non-nil means a
// restart was due but the service manager rejected it.
func RestartIfPending(ctx context.Context, dataDir string) (bool, error) {
	marker, err := ReadMarker(dataDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		removeMarker(dataDir)
		return true, fmt.Errorf("unreadable self-update marker: %w", err)
	}
	if err := restartService(ctx, marker); err != nil {
		return true, err
	}
	return true, nil
}
