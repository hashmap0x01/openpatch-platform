// Package agentrelease reads the signed agent release manifest installed next
// to the cross-built agent binaries. The server publishes it unchanged and
// copies one signed entry into each UPDATE_AGENT task; the agent verifies the
// signature before downloading or replacing its executable.
package agentrelease

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
)

// ManifestName is the file placed next to the agent binaries.
const ManifestName = "openpatch-agent-manifest.json"

// Entry mirrors one signed asset entry (see agent/internal/selfupdate).
type Entry struct {
	Version   string `json:"version"`
	OS        string `json:"os"`
	Arch      string `json:"arch"`
	URL       string `json:"url"`
	SHA256    string `json:"sha256"`
	Size      int64  `json:"size,omitempty"`
	Signature string `json:"signature"`
}

// Manifest is the signed release manifest document.
type Manifest struct {
	Version string  `json:"version"`
	Assets  []Entry `json:"assets"`
}

// Parse decodes and minimally validates a manifest.
func Parse(raw []byte) (*Manifest, error) {
	var manifest Manifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return nil, fmt.Errorf("parse agent release manifest: %w", err)
	}
	if strings.TrimSpace(manifest.Version) == "" {
		return nil, errors.New("agent release manifest has no version")
	}
	if len(manifest.Assets) == 0 {
		return nil, errors.New("agent release manifest has no assets")
	}
	for i, asset := range manifest.Assets {
		if strings.TrimSpace(asset.Version) == "" {
			return nil, fmt.Errorf("agent release manifest asset %d has no version", i)
		}
		if strings.TrimSpace(asset.OS) == "" || strings.TrimSpace(asset.Arch) == "" {
			return nil, fmt.Errorf("agent release manifest asset %d has no os/arch", i)
		}
		if strings.TrimSpace(asset.URL) == "" {
			return nil, fmt.Errorf("agent release manifest asset %d has no url", i)
		}
		digest := strings.TrimSpace(asset.SHA256)
		if len(digest) != 64 {
			return nil, fmt.Errorf("agent release manifest asset %d has an invalid sha256", i)
		}
		if strings.TrimSpace(asset.Signature) == "" {
			return nil, fmt.Errorf("agent release manifest asset %d is unsigned", i)
		}
	}
	return &manifest, nil
}

// Load reads and parses a manifest file.
func Load(path string) (*Manifest, []byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	manifest, err := Parse(raw)
	if err != nil {
		return nil, nil, err
	}
	return manifest, raw, nil
}

// NormalizeOS maps node OS names to manifest names.
func NormalizeOS(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "macos", "mac", "osx", "darwin":
		return "darwin"
	case "win", "windows":
		return "windows"
	case "linux":
		return "linux"
	default:
		return strings.ToLower(strings.TrimSpace(value))
	}
}

// NormalizeArch maps architecture aliases to Go GOARCH names.
func NormalizeArch(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "x86_64", "x64", "amd64":
		return "amd64"
	case "aarch64", "arm64":
		return "arm64"
	default:
		return strings.ToLower(strings.TrimSpace(value))
	}
}

// Select returns the signed entry for a node's os/arch.
func Select(manifest *Manifest, osType, arch string) (Entry, error) {
	if manifest == nil {
		return Entry{}, errors.New("no agent release manifest is available")
	}
	wantOS, wantArch := NormalizeOS(osType), NormalizeArch(arch)
	for _, asset := range manifest.Assets {
		if NormalizeOS(asset.OS) == wantOS && NormalizeArch(asset.Arch) == wantArch {
			return asset, nil
		}
	}
	return Entry{}, fmt.Errorf("agent release manifest has no asset for %s/%s", wantOS, wantArch)
}
