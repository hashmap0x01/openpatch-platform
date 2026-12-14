package mfa

import (
	"strings"
	"testing"
	"time"
)

// The RFC 6238 SHA-1 vectors use this ASCII secret. Codes are truncated to the
// six digits OpenPatch asks the operator to type.
func TestCodeMatchesRFC6238Vectors(t *testing.T) {
	secret := "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	cases := []struct {
		unix int64
		want string
	}{
		{59, "287082"},
		{1111111109, "081804"},
		{1111111111, "050471"},
		{1234567890, "005924"},
		{2000000000, "279037"},
	}
	for _, tc := range cases {
		at := time.Unix(tc.unix, 0).UTC()
		got, err := Code(secret, at)
		if err != nil {
			t.Fatalf("code at %d: %v", tc.unix, err)
		}
		if got != tc.want {
			t.Errorf("code at %d = %s, want %s", tc.unix, got, tc.want)
		}
	}
}

func TestVerifyAcceptsOneStepSkewOnly(t *testing.T) {
	secret, err := GenerateSecret()
	if err != nil {
		t.Fatal(err)
	}
	at := time.Unix(1_700_000_000, 0).UTC()
	code, err := Code(secret, at)
	if err != nil {
		t.Fatal(err)
	}
	if !Verify(secret, code, at) {
		t.Fatal("current code must verify")
	}
	if !Verify(secret, code, at.Add(Period)) {
		t.Fatal("previous step must be accepted for clock skew")
	}
	if Verify(secret, code, at.Add(3*Period)) {
		t.Fatal("code three steps old must not verify")
	}
	if Verify(secret, "000000", at) && code != "000000" {
		t.Fatal("an unrelated code must not verify")
	}
	if Verify(secret, "", at) {
		t.Fatal("an empty code must not verify")
	}
}

func TestRecoveryCodesAreUniqueAndHashed(t *testing.T) {
	codes, hashes, err := NewRecoveryCodes(8)
	if err != nil {
		t.Fatal(err)
	}
	if len(codes) != 8 || len(hashes) != 8 {
		t.Fatalf("expected 8 codes and hashes, got %d/%d", len(codes), len(hashes))
	}
	seen := map[string]bool{}
	for i, code := range codes {
		if strings.Count(code, "-") != 1 {
			t.Errorf("code %q is not separated", code)
		}
		if seen[code] {
			t.Errorf("duplicate code %q", code)
		}
		seen[code] = true
		if hashes[i] != HashRecoveryCode(strings.ToLower(code)) {
			t.Errorf("hash must ignore case and separators for %q", code)
		}
		if hashes[i] == code {
			t.Error("recovery code must not be stored in clear")
		}
	}
}

func TestOtpauthURLCarriesIssuerAndSecret(t *testing.T) {
	link := OtpauthURL("ops@example.internal", "ABCDEFGHIJKLMNOP")
	for _, want := range []string{
		"otpauth://totp/OpenPatch:ops@example.internal",
		"secret=ABCDEFGHIJKLMNOP",
		"issuer=OpenPatch",
		"digits=6",
		"period=30",
	} {
		if !strings.Contains(link, want) {
			t.Errorf("otpauth link missing %q: %s", want, link)
		}
	}
}
