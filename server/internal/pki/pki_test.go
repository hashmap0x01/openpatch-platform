package pki

import (
	"crypto/x509"
	"encoding/pem"
	"testing"
	"time"
)

func TestIssueClientCertificateAndCRL(t *testing.T) {
	ca, err := LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatalf("create CA: %v", err)
	}
	issued, err := ca.IssueClientTTL("node-1", "host-1.corp.internal", 90*24*time.Hour)
	if err != nil {
		t.Fatalf("issue certificate: %v", err)
	}
	block, _ := pem.Decode([]byte(issued.CertPEM))
	if block == nil {
		t.Fatal("issued certificate is not PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	if cert.SerialNumber.Sign() <= 0 {
		t.Fatal("serial number must be positive")
	}
	if cert.SerialNumber.String() != issued.Serial {
		t.Fatalf("serial mismatch: certificate=%s result=%s", cert.SerialNumber, issued.Serial)
	}
	if len(cert.ExtKeyUsage) != 1 || cert.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
		t.Fatalf("unexpected extended key usage: %v", cert.ExtKeyUsage)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca.RootPEM) {
		t.Fatal("root CA is not valid PEM")
	}
	if _, err := cert.Verify(x509.VerifyOptions{
		Roots:     roots,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		t.Fatalf("verify certificate against the internal root: %v", err)
	}

	crlPEM, err := ca.BuildCRL([]RevokedEntry{{
		Serial:    issued.Serial,
		RevokedAt: time.Now().Add(-time.Minute),
		Reason:    "key_compromise",
	}})
	if err != nil {
		t.Fatalf("build CRL: %v", err)
	}
	crlBlock, _ := pem.Decode(crlPEM)
	if crlBlock == nil {
		t.Fatal("CRL is not PEM")
	}
	crl, err := x509.ParseRevocationList(crlBlock.Bytes)
	if err != nil {
		t.Fatalf("parse CRL: %v", err)
	}
	if err := crl.CheckSignatureFrom(ca.Cert); err != nil {
		t.Fatalf("CRL signature: %v", err)
	}
	if len(crl.RevokedCertificateEntries) != 1 {
		t.Fatalf("expected one revoked entry, got %d", len(crl.RevokedCertificateEntries))
	}
	entry := crl.RevokedCertificateEntries[0]
	if entry.SerialNumber.String() != issued.Serial {
		t.Fatalf("revoked serial mismatch: %s", entry.SerialNumber)
	}
	if entry.ReasonCode != 1 {
		t.Fatalf("expected key_compromise reason code, got %d", entry.ReasonCode)
	}
}
