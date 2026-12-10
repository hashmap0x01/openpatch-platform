package httpapi

import "testing"

func TestAllowedPermissions(t *testing.T) {
	super := &Principal{Role: "super_admin", Permissions: []string{"*"}}
	if !allowed(super, "certificates:write") {
		t.Fatal("wildcard role must pass every permission")
	}
	auditor := &Principal{Role: "security_auditor", Permissions: []string{"nodes:read", "audit:read"}}
	if !allowed(auditor, "audit:read") {
		t.Fatal("auditor should read the audit trail")
	}
	if allowed(auditor, "tokens:write") {
		t.Fatal("auditor must not create enrollment tokens")
	}
	if !allowed(auditor, "") {
		t.Fatal("authentication-only routes should not require a permission")
	}
}
