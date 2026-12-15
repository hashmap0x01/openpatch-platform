package store

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/openpatch/server/internal/model"
)

func TestGenerateAPITokenShape(t *testing.T) {
	token, prefix, hash, err := generateAPIToken()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(token, "op_api_") {
		t.Fatalf("token missing op_api_ prefix: %q", token)
	}
	if len(token) < 40 {
		t.Fatalf("token too short: %d", len(token))
	}
	if !strings.HasPrefix(token, prefix) || len(prefix) != apiTokenPrefixLen {
		t.Fatalf("prefix %q does not match token start", prefix)
	}
	if hash != hashAPIToken(token) || len(hash) != 64 {
		t.Fatalf("hash is not the SHA-256 of the token")
	}
	other, _, otherHash, err := generateAPIToken()
	if err != nil {
		t.Fatal(err)
	}
	if other == token || otherHash == hash {
		t.Fatal("two generated tokens collided")
	}
}

func TestHashAPITokenMatchesSHA256(t *testing.T) {
	const token = "op_api_example_token"
	sum := sha256.Sum256([]byte(token))
	if got, want := hashAPIToken(token), hex.EncodeToString(sum[:]); got != want {
		t.Fatalf("hash = %s, want %s", got, want)
	}
	if hashAPIToken(token) == hashAPIToken(token+"x") {
		t.Fatal("different tokens hashed identically")
	}
}

func TestAPITokenScopeMapping(t *testing.T) {
	cases := map[string]string{
		"read-only":      "security_auditor",
		"patch-operator": "patch_operator",
	}
	for scope, wantRole := range cases {
		role, ok := model.APITokenScopeRole(scope)
		if !ok || role != wantRole {
			t.Fatalf("scope %q maps to %q (ok=%v), want %q", scope, role, ok, wantRole)
		}
	}
	if _, ok := model.APITokenScopeRole("super-admin"); ok {
		t.Fatal("unknown scope must be rejected")
	}
	if _, ok := model.APITokenScopeRole(""); ok {
		t.Fatal("empty scope must be rejected")
	}
}
