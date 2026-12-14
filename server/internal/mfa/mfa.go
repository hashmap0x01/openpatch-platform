// Package mfa implements RFC 6238 time-based one-time passwords (TOTP) and
// single-use recovery codes for local operator accounts.
//
// The server keeps only a sealed copy of each shared secret and SHA-256 hashes
// of recovery codes. Codes are compared in constant time and accepted within a
// one-step clock skew in either direction.
package mfa

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"math/big"
	"net/url"
	"strings"
	"time"
)

const (
	Period = 30 * time.Second
	Digits = 6
	Issuer = "OpenPatch"
)

var encoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// GenerateSecret returns a new 160-bit base32 secret without padding.
func GenerateSecret() (string, error) {
	raw := make([]byte, 20)
	if _, err := io.ReadFull(rand.Reader, raw); err != nil {
		return "", err
	}
	return encoding.EncodeToString(raw), nil
}

// ValidateSecret reports whether a stored secret can produce codes.
func ValidateSecret(secret string) error {
	secret = strings.ToUpper(strings.TrimSpace(secret))
	if secret == "" {
		return fmt.Errorf("empty secret")
	}
	if _, err := encoding.DecodeString(secret); err != nil {
		return fmt.Errorf("secret is not base32: %w", err)
	}
	return nil
}

// Code returns the six-digit code for an instant. Exporting it makes the
// algorithm testable against the RFC vectors and the enrollment screen.
func Code(secret string, at time.Time) (string, error) {
	secret = strings.ToUpper(strings.TrimSpace(secret))
	key, err := encoding.DecodeString(secret)
	if err != nil {
		return "", fmt.Errorf("decode secret: %w", err)
	}
	counter := uint64(at.Unix() / int64(Period/time.Second))
	var message [8]byte
	binary.BigEndian.PutUint64(message[:], counter)
	mac := hmac.New(sha1.New, key)
	mac.Write(message[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	value := binary.BigEndian.Uint32(sum[offset:offset+4]) & 0x7fffffff
	return fmt.Sprintf("%0*d", Digits, value%1_000_000), nil
}

// Verify checks a submitted code against the secret at the given instant,
// accepting the previous, current and next 30-second step.
func Verify(secret, submitted string, at time.Time) bool {
	submitted = strings.TrimSpace(submitted)
	if len(submitted) != Digits {
		return false
	}
	for skew := -1; skew <= 1; skew++ {
		expected, err := Code(secret, at.Add(time.Duration(skew)*Period))
		if err != nil {
			return false
		}
		if subtle.ConstantTimeCompare([]byte(expected), []byte(submitted)) == 1 {
			return true
		}
	}
	return false
}

// OtpauthURL is the standard otpauth:// URI an authenticator app scans. The
// dashboard shows it as a copyable link when a camera is not available.
func OtpauthURL(account, secret string) string {
	label := Issuer + ":" + account
	values := url.Values{}
	values.Set("secret", secret)
	values.Set("issuer", Issuer)
	values.Set("algorithm", "SHA1")
	values.Set("digits", fmt.Sprint(Digits))
	values.Set("period", fmt.Sprint(int(Period/time.Second)))
	return "otpauth://totp/" + url.PathEscape(label) + "?" + values.Encode()
}

// NewRecoveryCodes returns n human-friendly one-time codes and their hashes.
// Codes are shown once, at confirmation time.
func NewRecoveryCodes(n int) ([]string, []string, error) {
	if n <= 0 {
		n = 10
	}
	codes := make([]string, 0, n)
	hashes := make([]string, 0, n)
	for i := 0; i < n; i++ {
		raw := make([]byte, 5)
		if _, err := io.ReadFull(rand.Reader, raw); err != nil {
			return nil, nil, err
		}
		code := strings.ToUpper(hex.EncodeToString(raw))
		code = code[:5] + "-" + code[5:]
		codes = append(codes, code)
		hashes = append(hashes, HashRecoveryCode(code))
	}
	return codes, hashes, nil
}

// HashRecoveryCode normalizes and hashes a recovery code for storage.
func HashRecoveryCode(code string) string {
	normalized := NormalizeRecoveryCode(code)
	sum := sha256.Sum256([]byte("openpatch-recovery:" + normalized))
	return hex.EncodeToString(sum[:])
}

// NormalizeRecoveryCode removes separators and upper-cases a recovery code.
func NormalizeRecoveryCode(code string) string {
	return strings.ToUpper(strings.NewReplacer("-", "", " ", "").Replace(strings.TrimSpace(code)))
}

// NewChallengeID returns a random, unguessable challenge identifier.
func NewChallengeID() (string, error) {
	raw := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, raw); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw), nil
}

// RandomCode returns a numeric code, used for nothing security-sensitive today
// but handy for tests of the code path.
func RandomCode() string {
	max := big.NewInt(1_000_000)
	n, err := rand.Int(rand.Reader, max)
	if err != nil {
		return "000000"
	}
	return fmt.Sprintf("%06d", n.Int64())
}
