package evidence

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
	"strings"
)

// Signer holds the Ed25519 key used to sign evidence packs.
type Signer struct {
	private      ed25519.PrivateKey
	Public       ed25519.PublicKey
	KeyID        string
	PublicBase64 string
}

// LoadOrCreate reads evidence-signing.key (base64 32-byte Ed25519 seed) from
// dir or creates it with mode 0600. The public key is derived; KeyID is
// ed25519:<sha256 prefix of public key>.
func LoadOrCreate(dir string) (*Signer, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("evidence signer directory is empty")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create evidence directory: %w", err)
	}
	keyPath := filepath.Join(dir, "evidence-signing.key")
	var seed []byte
	if raw, err := os.ReadFile(keyPath); err == nil {
		seed, err = base64.RawStdEncoding.DecodeString(strings.TrimSpace(string(raw)))
		if err != nil || len(seed) != ed25519.SeedSize {
			return nil, fmt.Errorf("evidence signing key in %s is malformed", keyPath)
		}
	} else if errors.Is(err, os.ErrNotExist) {
		seed = make([]byte, ed25519.SeedSize)
		if _, err := rand.Read(seed); err != nil {
			return nil, err
		}
		encoded := base64.RawStdEncoding.EncodeToString(seed) + "\n"
		if err := os.WriteFile(keyPath, []byte(encoded), 0o600); err != nil {
			return nil, fmt.Errorf("write evidence signing key: %w", err)
		}
	} else {
		return nil, err
	}
	private := ed25519.NewKeyFromSeed(seed)
	public := private.Public().(ed25519.PublicKey)
	pub64 := base64.StdEncoding.EncodeToString(public)
	return &Signer{private: private, Public: public, PublicBase64: pub64, KeyID: "ed25519:" + Fingerprint(public)}, nil
}

func Fingerprint(public []byte) string {
	sum := sha256.Sum256(public)
	return hex.EncodeToString(sum[:])[:16]
}

func SHA256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func (s *Signer) Sign(payload []byte) string {
	return base64.StdEncoding.EncodeToString(ed25519.Sign(s.private, payload))
}

// VerifyBytes checks a base64 Ed25519 signature over payload with a base64 or
// PEM public key.
func VerifyBytes(payload []byte, signatureBase64, publicKeyBase64 string) error {
	pub, err := parsePublicKey(publicKeyBase64)
	if err != nil {
		return err
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(signatureBase64))
	if err != nil {
		return fmt.Errorf("signature is not valid base64: %w", err)
	}
	if len(sig) != ed25519.SignatureSize {
		return errors.New("signature has the wrong length")
	}
	if !ed25519.Verify(pub, payload, sig) {
		return errors.New("signature verification failed")
	}
	return nil
}

func parsePublicKey(value string) (ed25519.PublicKey, error) {
	value = strings.TrimSpace(value)
	if strings.Contains(value, "BEGIN PUBLIC KEY") {
		lines := strings.Split(value, "\n")
		var body []byte
		for _, line := range lines {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "-----") {
				continue
			}
			part, err := base64.StdEncoding.DecodeString(line)
			if err != nil {
				return nil, fmt.Errorf("public key PEM is malformed: %w", err)
			}
			body = append(body, part...)
		}
		// SubjectPublicKeyInfo has a 12-byte fixed prefix before the raw key.
		if len(body) < ed25519.PublicKeySize {
			return nil, errors.New("public key is truncated")
		}
		raw := body[len(body)-ed25519.PublicKeySize:]
		return ed25519.PublicKey(raw), nil
	}
	raw, err := base64.StdEncoding.DecodeString(value)
	if err != nil {
		if raw, err = base64.RawStdEncoding.DecodeString(value); err != nil {
			return nil, fmt.Errorf("public key is not valid base64: %w", err)
		}
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, errors.New("public key has the wrong length")
	}
	return ed25519.PublicKey(raw), nil
}

// SignEnvelope marshals pack as canonical JSON, signs it and returns the
// signed envelope plus the indented JSON saved for download.
func (s *Signer) SignEnvelope(pack Pack) (Envelope, []byte, error) {
	payload, err := json.Marshal(pack)
	if err != nil {
		return Envelope{}, nil, err
	}
	env := Envelope{
		Format:        Format,
		KeyID:         s.KeyID,
		PublicKey:     s.PublicBase64,
		PayloadSHA256: SHA256Hex(payload),
		Signature:     s.Sign(payload),
		Payload:       payload,
	}
	body, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return Envelope{}, nil, err
	}
	return env, body, nil
}
