// Package pki owns the optional internal certificate authority used to issue
// per-agent X.509 client certificates. The CA private key never leaves the
// server's private volume; the agent receives only its own certificate and key.
package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"time"
)

// DefaultClientLifetime is the lifetime of agent client certificates.
const DefaultClientLifetime = 90 * 24 * time.Hour

type CA struct {
	Dir     string
	Cert    *x509.Certificate
	Key     *ecdsa.PrivateKey
	RootPEM []byte
}

type Certificate struct {
	CertPEM     string    `json:"certificate"`
	KeyPEM      string    `json:"private_key"`
	RootCAPEM   string    `json:"root_ca"`
	Serial      string    `json:"serial"`
	Fingerprint string    `json:"fingerprint"`
	ExpiresAt   time.Time `json:"expires_at"`
}

// RevokedEntry describes one serial in the signed CRL.
type RevokedEntry struct {
	Serial    string
	RevokedAt time.Time
	Reason    string
}

func LoadOrCreate(dir string) (*CA, error) {
	if dir == "" {
		return nil, nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create CA directory: %w", err)
	}
	certPath := filepath.Join(dir, "ca.crt")
	keyPath := filepath.Join(dir, "ca.key")

	if certPEM, certErr := os.ReadFile(certPath); certErr == nil {
		keyPEM, keyErr := os.ReadFile(keyPath)
		if keyErr != nil {
			return nil, fmt.Errorf("read CA key: %w", keyErr)
		}
		certBlock, _ := pem.Decode(certPEM)
		keyBlock, _ := pem.Decode(keyPEM)
		if certBlock == nil || keyBlock == nil {
			return nil, fmt.Errorf("CA files in %s are malformed", dir)
		}
		cert, err := x509.ParseCertificate(certBlock.Bytes)
		if err != nil {
			return nil, err
		}
		keyAny, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
		if err != nil {
			return nil, err
		}
		key, ok := keyAny.(*ecdsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("CA key is not ECDSA")
		}
		return &CA{Dir: dir, Cert: cert, Key: key, RootPEM: certPEM}, nil
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "OpenPatch Internal Root CA",
			Organization: []string{"OpenPatch"},
		},
		NotBefore:             time.Now().Add(-5 * time.Minute),
		NotAfter:              time.Now().AddDate(10, 0, 0),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		return nil, err
	}
	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &CA{Dir: dir, Cert: cert, Key: key, RootPEM: certPEM}, nil
}

func (ca *CA) IssueClient(nodeID, hostname string) (*Certificate, error) {
	return ca.IssueClientTTL(nodeID, hostname, DefaultClientLifetime)
}

// IssueClientTTL issues a leaf certificate bound to the node. The caller must
// record the serial so rotation and revocation can find it again.
func (ca *CA) IssueClientTTL(nodeID, hostname string, lifetime time.Duration) (*Certificate, error) {
	if ca == nil {
		return nil, nil
	}
	if lifetime <= 0 {
		lifetime = DefaultClientLifetime
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	expires := now.Add(lifetime)
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "openpatch-agent:" + hostname,
			Organization: []string{"OpenPatch Agents"},
		},
		NotBefore:   now.Add(-5 * time.Minute),
		NotAfter:    expires,
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		DNSNames:    []string{hostname},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca.Cert, &key.PublicKey, ca.Key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	sum := sha256.Sum256(der)
	return &Certificate{
		CertPEM:     string(certPEM),
		KeyPEM:      string(keyPEM),
		RootCAPEM:   string(ca.RootPEM),
		Serial:      cert.SerialNumber.String(),
		Fingerprint: formatFingerprint(sum[:]),
		ExpiresAt:   expires,
	}, nil
}

// BuildCRL signs a CRL containing every revoked agent serial. Go clients can
// fetch it from GET /api/v1/pki/crl.pem and feed it to x509.RevocationList.
func (ca *CA) BuildCRL(entries []RevokedEntry) ([]byte, error) {
	if ca == nil {
		return nil, fmt.Errorf("internal CA is disabled")
	}
	number, err := randomSerial()
	if err != nil {
		return nil, err
	}
	revoked := make([]x509.RevocationListEntry, 0, len(entries))
	for _, entry := range entries {
		serial, ok := new(big.Int).SetString(entry.Serial, 10)
		if !ok {
			continue
		}
		when := entry.RevokedAt
		if when.IsZero() {
			when = time.Now()
		}
		item := x509.RevocationListEntry{SerialNumber: serial, RevocationTime: when.UTC()}
		switch entry.Reason {
		case "key_compromise":
			item.ReasonCode = 1
		case "superseded":
			item.ReasonCode = 4
		case "cessation_of_operation":
			item.ReasonCode = 5
		default:
			item.ReasonCode = 0
		}
		revoked = append(revoked, item)
	}
	template := &x509.RevocationList{
		Number:                    number,
		ThisUpdate:                time.Now().Add(-5 * time.Minute).UTC(),
		NextUpdate:                time.Now().Add(24 * time.Hour).UTC(),
		RevokedCertificateEntries: revoked,
	}
	der, err := x509.CreateRevocationList(rand.Reader, template, ca.Cert, ca.Key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der}), nil
}

func (ca *CA) RootFingerprint() string {
	if ca == nil || ca.Cert == nil {
		return ""
	}
	sum := sha256.Sum256(ca.Cert.Raw)
	return formatFingerprint(sum[:])
}

func (ca *CA) RootExpiresAt() time.Time {
	if ca == nil || ca.Cert == nil {
		return time.Time{}
	}
	return ca.Cert.NotAfter
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	for {
		serial, err := rand.Int(rand.Reader, limit)
		if err != nil {
			return nil, err
		}
		if serial.Sign() > 0 {
			return serial, nil
		}
	}
}

func formatFingerprint(raw []byte) string {
	encoded := hex.EncodeToString(raw)
	parts := make([]string, 0, len(encoded)/2)
	for i := 0; i < len(encoded); i += 2 {
		parts = append(parts, encoded[i:i+2])
	}
	out := ""
	for i, part := range parts {
		if i > 0 {
			out += ":"
		}
		out += part
	}
	return out
}
