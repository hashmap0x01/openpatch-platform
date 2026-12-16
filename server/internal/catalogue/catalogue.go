// Package catalogue signs the third-party application manifest so operators
// and endpoints can verify which releases, checksums and recipes are
// authoritative. The key is separate from evidence-pack signing.
package catalogue

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

type Signer struct {
	KeyID        string
	PublicBase64 string
	private      ed25519.PrivateKey
}

type Envelope struct {
	KeyID        string          `json:"key_id"`
	PublicKeyB64 string          `json:"public_key_base64"`
	SHA256       string          `json:"sha256"`
	Payload      json.RawMessage `json:"payload"`
	Signature    string          `json:"signature"`
}

type Manifest struct {
	SchemaVersion int             `json:"schema_version"`
	GeneratedAt   time.Time       `json:"generated_at"`
	Entries       []ManifestEntry `json:"entries"`
}

type ManifestEntry struct {
	AppKey      string            `json:"app_key"`
	Name        string            `json:"name"`
	Vendor      string            `json:"vendor"`
	Category    string            `json:"category"`
	Platforms   []string          `json:"platforms"`
	DetectNames []string          `json:"detect_names"`
	Releases    []ManifestRelease `json:"releases"`
}

type ManifestRelease struct {
	ID            string   `json:"id"`
	Platform      string   `json:"platform"`
	Version       string   `json:"version"`
	CacheID       string   `json:"cache_id"`
	FileName      string   `json:"file_name"`
	SHA256        string   `json:"sha256"`
	SilentArgs    []string `json:"silent_args"`
	UninstallArgs []string `json:"uninstall_args"`
	RollbackMode  string   `json:"rollback_mode"`
}

func LoadOrCreate(dir string) (*Signer, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, "catalogue-signing.key")
	if raw, err := os.ReadFile(path); err == nil {
		key := ed25519.PrivateKey(raw)
		if len(key) != ed25519.PrivateKeySize {
			return nil, fmt.Errorf("catalogue signing key has invalid length %d", len(key))
		}
		return newSigner(key), nil
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, priv, 0o600); err != nil {
		return nil, err
	}
	_ = pub
	return newSigner(priv), nil
}

func newSigner(priv ed25519.PrivateKey) *Signer {
	pub := priv.Public().(ed25519.PublicKey)
	sum := sha256.Sum256(pub)
	return &Signer{
		KeyID:        "cat-" + hex.EncodeToString(sum[:6]),
		PublicBase64: base64.StdEncoding.EncodeToString(pub),
		private:      priv,
	}
}

func (s *Signer) SignPayload(payload []byte) (Envelope, []byte, error) {
	digest := sha256.Sum256(payload)
	sig := ed25519.Sign(s.private, payload)
	env := Envelope{
		KeyID:        s.KeyID,
		PublicKeyB64: s.PublicBase64,
		SHA256:       hex.EncodeToString(digest[:]),
		Payload:      json.RawMessage(payload),
		Signature:    base64.StdEncoding.EncodeToString(sig),
	}
	body, err := json.Marshal(env)
	if err != nil {
		return Envelope{}, nil, err
	}
	return env, body, nil
}

func VerifyEnvelope(env Envelope, publicKeyBase64 string) error {
	keyText := publicKeyBase64
	if keyText == "" {
		keyText = env.PublicKeyB64
	}
	pub, err := base64.StdEncoding.DecodeString(keyText)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return errors.New("invalid catalogue public key")
	}
	sig, err := base64.StdEncoding.DecodeString(env.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return errors.New("invalid catalogue signature encoding")
	}
	digest := sha256.Sum256(env.Payload)
	if env.SHA256 != "" && env.SHA256 != hex.EncodeToString(digest[:]) {
		return errors.New("catalogue payload digest mismatch")
	}
	if !ed25519.Verify(ed25519.PublicKey(pub), env.Payload, sig) {
		return errors.New("catalogue signature verification failed")
	}
	return nil
}

// BuildManifest serialises the catalogue deterministically and returns the
// compact signed envelope bytes.
func BuildManifest(signer *Signer, entries []ManifestEntry, now time.Time) ([]byte, error) {
	if entries == nil {
		entries = []ManifestEntry{}
	}
	for i := range entries {
		if entries[i].Releases == nil {
			entries[i].Releases = []ManifestRelease{}
		}
		if entries[i].Platforms == nil {
			entries[i].Platforms = []string{}
		}
		if entries[i].DetectNames == nil {
			entries[i].DetectNames = []string{}
		}
	}
	payload, err := json.Marshal(Manifest{SchemaVersion: 1, GeneratedAt: now.UTC(), Entries: entries})
	if err != nil {
		return nil, err
	}
	_, body, err := signer.SignPayload(payload)
	return body, err
}
