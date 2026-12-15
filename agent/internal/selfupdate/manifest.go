// Package selfupdate verifies and applies signed agent release manifests.
//
// A release manifest lists one signed entry per os/arch. The signature is an
// Ed25519 signature over the canonical JSON of the entry's version, os, arch,
// url, sha256 and size fields. The public key is embedded in the agent binary
// at build time (override with -ldflags -X ...PublicKeyBase64=...), so a
// compromised or offline server cannot push an unsigned binary.
package selfupdate

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// PublicKeyBase64 is the release signing public key (base64, raw 32 bytes).
// It can be replaced at build time with
// -ldflags "-X github.com/openpatch/agent/internal/selfupdate.PublicKeyBase64=...".
var PublicKeyBase64 = "eDk4VBb6Nv7jqV+MJK3/YHY1u1c45q+dTL3yggbKBYU="

// Entry is one platform asset in the signed release manifest and the payload
// of an UPDATE_AGENT task.
type Entry struct {
	Version   string `json:"version"`
	OS        string `json:"os"`
	Arch      string `json:"arch"`
	URL       string `json:"url"`
	SHA256    string `json:"sha256"`
	Size      int64  `json:"size,omitempty"`
	Signature string `json:"signature"`
}

// Manifest is the file served at /api/v1/agents/releases/manifest and shipped
// alongside the agent binaries in releases and packages.
type Manifest struct {
	Version string  `json:"version"`
	Assets  []Entry `json:"assets"`
}

type unsignedEntry struct {
	Version string `json:"version"`
	OS      string `json:"os"`
	Arch    string `json:"arch"`
	URL     string `json:"url"`
	SHA256  string `json:"sha256"`
	Size    int64  `json:"size,omitempty"`
}

// CanonicalBytes returns the exact bytes covered by Entry.Signature.
func CanonicalBytes(entry Entry) ([]byte, error) {
	return json.Marshal(unsignedEntry{
		Version: entry.Version,
		OS:      strings.ToLower(strings.TrimSpace(entry.OS)),
		Arch:    strings.ToLower(strings.TrimSpace(entry.Arch)),
		URL:     entry.URL,
		SHA256:  strings.ToLower(strings.TrimSpace(entry.SHA256)),
		Size:    entry.Size,
	})
}

// SignEntry fills Entry.Signature with an Ed25519 signature.
func SignEntry(private ed25519.PrivateKey, entry Entry) (string, error) {
	if len(private) != ed25519.PrivateKeySize {
		return "", errors.New("invalid private key size")
	}
	body, err := CanonicalBytes(entry)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(ed25519.Sign(private, body)), nil
}

// VerifyEntry checks an entry's signature with the given public key.
func VerifyEntry(public ed25519.PublicKey, entry Entry) error {
	if len(public) != ed25519.PublicKeySize {
		return errors.New("invalid release public key")
	}
	if entry.Signature == "" {
		return errors.New("release entry has no signature")
	}
	signature, err := base64.StdEncoding.DecodeString(entry.Signature)
	if err != nil {
		return fmt.Errorf("release signature is not valid base64: %w", err)
	}
	if len(signature) != ed25519.SignatureSize {
		return errors.New("release signature has the wrong length")
	}
	body, err := CanonicalBytes(entry)
	if err != nil {
		return err
	}
	if !ed25519.Verify(public, body, signature) {
		return errors.New("release signature does not match the embedded release public key")
	}
	return nil
}

// PublicKey returns the embedded release public key (or the build-time override).
func PublicKey() (ed25519.PublicKey, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(PublicKeyBase64))
	if err != nil {
		return nil, fmt.Errorf("embedded release public key is not valid base64: %w", err)
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("embedded release public key has wrong length %d", len(raw))
	}
	return ed25519.PublicKey(raw), nil
}

// Verify checks an entry against the embedded release public key.
func Verify(entry Entry) error {
	public, err := PublicKey()
	if err != nil {
		return err
	}
	return VerifyEntry(public, entry)
}

// DecodePrivateKey parses a base64 Ed25519 seed (32 bytes) or private key (64 bytes).
func DecodePrivateKey(encoded string) (ed25519.PrivateKey, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded))
	if err != nil {
		return nil, fmt.Errorf("release signing key is not valid base64: %w", err)
	}
	switch len(raw) {
	case ed25519.SeedSize:
		return ed25519.NewKeyFromSeed(raw), nil
	case ed25519.PrivateKeySize:
		return ed25519.PrivateKey(raw), nil
	default:
		return nil, fmt.Errorf("release signing key has wrong length %d", len(raw))
	}
}

// NormalizeOS maps agent OS names to the release manifest's names.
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

// NormalizeArch maps machine architecture aliases to Go GOARCH names.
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

// SelectAsset returns the signed entry for goos/goarch.
func SelectAsset(manifest Manifest, goos, goarch string) (Entry, error) {
	wantOS, wantArch := NormalizeOS(goos), NormalizeArch(goarch)
	for _, asset := range manifest.Assets {
		if NormalizeOS(asset.OS) == wantOS && NormalizeArch(asset.Arch) == wantArch {
			return asset, nil
		}
	}
	return Entry{}, fmt.Errorf("release manifest has no asset for %s/%s", wantOS, wantArch)
}

// ValidateEntry checks the required fields and hash shape before downloading.
func ValidateEntry(entry Entry) error {
	if strings.TrimSpace(entry.Version) == "" {
		return errors.New("release entry has no version")
	}
	if strings.TrimSpace(entry.URL) == "" {
		return errors.New("release entry has no download url")
	}
	digest := strings.TrimSpace(entry.SHA256)
	if len(digest) != 64 {
		return fmt.Errorf("release entry sha256 must be 64 hex characters, got %d", len(digest))
	}
	if _, err := hex.DecodeString(digest); err != nil {
		return errors.New("release entry sha256 is not hexadecimal")
	}
	if entry.Size < 0 {
		return errors.New("release entry size is negative")
	}
	return nil
}
