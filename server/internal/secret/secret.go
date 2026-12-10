// Package secret implements the AES-256-GCM envelope used for credentials
// that must be readable by the server (AD bind passwords, upstream API keys).
//
// The master key is supplied through OPENPATCH_MASTER_KEY as either 32 raw
// bytes, 64 hex characters or base64. Nothing sensitive is logged.
package secret

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
)

const prefix = "v1:"

var ErrNoKey = errors.New("OPENPATCH_MASTER_KEY is not configured")

type Box struct {
	aead cipher.AEAD
}

func ParseKey(raw string) ([]byte, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, ErrNoKey
	}
	if decoded, err := base64.StdEncoding.DecodeString(raw); err == nil && len(decoded) == 32 {
		return decoded, nil
	}
	if decoded, err := base64.RawStdEncoding.DecodeString(raw); err == nil && len(decoded) == 32 {
		return decoded, nil
	}
	if decoded, err := hex.DecodeString(raw); err == nil && len(decoded) == 32 {
		return decoded, nil
	}
	if len(raw) == 32 {
		return []byte(raw), nil
	}
	// A passphrase is accepted but stretched deterministically. Callers are
	// warned to use a generated 32-byte key in production.
	if len(raw) >= 24 {
		sum := sha256.Sum256([]byte(raw))
		return sum[:], nil
	}
	return nil, fmt.Errorf("master key must be 32 raw bytes, 64 hex characters or base64 for 32 bytes")
}

func New(raw string) (*Box, error) {
	key, err := ParseKey(raw)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Box{aead: aead}, nil
}

func (b *Box) Encrypt(plaintext string) (string, error) {
	if plaintext == "" {
		return "", nil
	}
	nonce := make([]byte, b.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	out := b.aead.Seal(nil, nonce, []byte(plaintext), nil)
	return prefix + base64.RawStdEncoding.EncodeToString(append(nonce, out...)), nil
}

func (b *Box) Decrypt(encoded string) (string, error) {
	if encoded == "" {
		return "", nil
	}
	if !strings.HasPrefix(encoded, prefix) {
		return "", errors.New("encrypted value has an unsupported format")
	}
	raw, err := base64.RawStdEncoding.DecodeString(strings.TrimPrefix(encoded, prefix))
	if err != nil {
		return "", err
	}
	if len(raw) < b.aead.NonceSize() {
		return "", errors.New("encrypted value is truncated")
	}
	nonce, ciphertext := raw[:b.aead.NonceSize()], raw[b.aead.NonceSize():]
	plain, err := b.aead.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return "", errors.New("encrypted value could not be authenticated")
	}
	return string(plain), nil
}

// GenerateKey returns a base64 key suitable for OPENPATCH_MASTER_KEY.
func GenerateKey() string {
	raw := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, raw); err != nil {
		panic("crypto/rand unavailable: " + err.Error())
	}
	return base64.StdEncoding.EncodeToString(raw)
}
