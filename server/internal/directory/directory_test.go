package directory

import (
	"errors"
	"strings"
	"testing"

	"github.com/go-ldap/ldap/v3"

	"github.com/openpatch/server/internal/model"
)

func TestAddressAndTransportDefaults(t *testing.T) {
	cases := []struct {
		name      string
		config    Config
		address   string
		transport string
	}{
		{"plain ldap", Config{Host: "192.0.2.10"}, "192.0.2.10:389", "ldap"},
		{"ldap starttls", Config{Host: "192.0.2.10", Port: 389, UseTLS: true}, "192.0.2.10:389", "starttls"},
		{"ldaps", Config{Host: "192.0.2.10", Port: 636, UseTLS: true}, "192.0.2.10:636", "ldaps"},
		{"ldaps default port", Config{Host: "dc01.corp.example", UseTLS: true}, "dc01.corp.example:636", "ldaps"},
		{"ipv6", Config{Host: "2001:db8::10", Port: 389}, "[2001:db8::10]:389", "ldap"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.config.address(); got != tc.address {
				t.Fatalf("address = %q, want %q", got, tc.address)
			}
			if got := tc.config.transport(); got != tc.transport {
				t.Fatalf("transport = %q, want %q", got, tc.transport)
			}
		})
	}
}

func TestComputerFromEntryReadsADFields(t *testing.T) {
	entry := ldap.NewEntry(
		"CN=WS-014,OU=Workstations,OU=Pilot,DC=example,DC=com",
		map[string][]string{
			"name":                       {"WS-014"},
			"sAMAccountName":             {"WS-014$"},
			"dNSHostName":                {"ws-014.example.com"},
			"operatingSystem":            {"Windows 11 Enterprise"},
			"operatingSystemVersion":     {"10.0 (22631)"},
			"operatingSystemServicePack": {"23H2"},
			"userAccountControl":         {"4096"},
			"lastLogonTimestamp":         {"133500000000000000"},
			"memberOf":                   {"CN=OP-Pilot,OU=Groups,DC=example,DC=com"},
		},
	)
	mappings := []model.DirectoryMapping{
		{Kind: "ou", Match: "OU=Pilot", Ring: "pilot", Tag: "early"},
	}
	computer := computerFromEntry(entry, mappings)
	if computer.Hostname != "WS-014" {
		t.Fatalf("hostname = %q", computer.Hostname)
	}
	if computer.FQDN != "ws-014.example.com" {
		t.Fatalf("fqdn = %q", computer.FQDN)
	}
	if computer.OU != "OU=Workstations,OU=Pilot,DC=example,DC=com" {
		t.Fatalf("ou = %q", computer.OU)
	}
	if computer.OS != "Windows 11 Enterprise" || computer.OSVersion != "10.0 (22631)" || computer.OSServicePack != "23H2" {
		t.Fatalf("os fields = %q / %q / %q", computer.OS, computer.OSVersion, computer.OSServicePack)
	}
	if !computer.Enabled {
		t.Fatal("computer should be enabled")
	}
	if computer.Ring != "pilot" || len(computer.Tags) != 1 || computer.Tags[0] != "early" {
		t.Fatalf("mapping = ring %q tags %v", computer.Ring, computer.Tags)
	}
	if computer.LastLogon == "" {
		t.Fatal("last logon should be parsed")
	}
}

func TestGroupRoleAndGroupRingMappings(t *testing.T) {
	roles := []model.GroupRoleMapping{
		{Group: "OP-Admins", Role: "super_admin"},
		{Group: "OP-PatchOperators", Role: "patch_operator"},
	}
	if got := roleForGroups([]string{"Domain Users", "op-patchoperators"}, roles); got != "patch_operator" {
		t.Fatalf("case-insensitive group role = %q", got)
	}
	if got := roleForGroups([]string{"OP-ADMINS"}, roles); got != "super_admin" {
		t.Fatalf("admin group role = %q", got)
	}
	if got := roleForGroups([]string{"Domain Users"}, roles); got != "" {
		t.Fatalf("unmapped group should not get a role, got %q", got)
	}

	rings := []model.DirectoryMapping{
		{Kind: "group", Match: "OP-Pilot", Ring: "pilot", Tag: "early"},
	}
	ring, tags := ringForEntry(
		"CN=WS-014,OU=Workstations,DC=example,DC=com",
		[]string{"Domain Computers", "OP-Pilot"},
		rings,
	)
	if ring != "pilot" || len(tags) != 1 || tags[0] != "early" {
		t.Fatalf("group ring mapping = ring %q tags %v", ring, tags)
	}
}

func TestComputerDisabledFlag(t *testing.T) {
	entry := ldap.NewEntry("CN=OLD,DC=example,DC=com", map[string][]string{
		"sAMAccountName":     {"OLD$"},
		"userAccountControl": {"4098"}, // 4096 + ACCOUNTDISABLE
	})
	if computerFromEntry(entry, nil).Enabled {
		t.Fatal("account disable flag was ignored")
	}
}

func TestParseADTimestamp(t *testing.T) {
	if got := parseADTimestamp(""); got != "" {
		t.Fatalf("empty timestamp = %q", got)
	}
	if got := parseADTimestamp("not-a-number"); got != "" {
		t.Fatalf("invalid timestamp = %q", got)
	}
	if got := parseADTimestamp("133500000000000000"); got == "" {
		t.Fatal("valid timestamp did not parse")
	}
}

func TestLoginFilterAcceptsADIdentityForms(t *testing.T) {
	cases := []struct {
		login string
		want  string
	}{
		{"alice", "(sAMAccountName=alice)"},
		{"EXAMPLE\\alice", "(sAMAccountName=alice)"},
		{"alice@example.com", "(sAMAccountName=alice)"},
		{"CN=Alice,OU=Staff,DC=example,DC=com", "(distinguishedName=CN=Alice"},
	}
	for _, tc := range cases {
		filter := loginFilter("sAMAccountName", tc.login)
		if !strings.Contains(filter, tc.want) {
			t.Fatalf("filter for %q = %q, want it to contain %q", tc.login, filter, tc.want)
		}
	}
	if bind := bindCandidates("EXAMPLE\\alice", "", "DC=example,DC=com"); bind[0] != "EXAMPLE\\alice" {
		t.Fatalf("raw DOMAIN\\user should be tried first: %v", bind)
	} else if !containsFold(bind, "alice@example.com") {
		t.Fatalf("UPN fallback missing: %v", bind)
	}
	if got := domainFromBaseDN("DC=example,DC=com"); got != "example.com" {
		t.Fatalf("domain = %q", got)
	}
}

func TestLDAPFriendlyError(t *testing.T) {
	err := &ldap.Error{Err: errors.New("invalid credentials"), ResultCode: ldap.LDAPResultInvalidCredentials}
	message := ldapFriendlyError(err)
	if !strings.Contains(message, "LDAP 49") || !strings.Contains(message, "DN, user@domain and DOMAIN\\user") {
		t.Fatalf("unexpected message: %q", message)
	}
	anonymous := ldapFriendlyError(&ldap.Error{Err: errors.New("operations error"), ResultCode: ldap.LDAPResultOperationsError})
	if !strings.Contains(anonymous, "authenticated bind") {
		t.Fatalf("anonymous discovery message = %q", anonymous)
	}
	missing := ldapFriendlyError(&ldap.Error{Err: errors.New("no such object"), ResultCode: ldap.LDAPResultNoSuchObject})
	if !strings.Contains(missing, "base DN does not exist") {
		t.Fatalf("missing base message = %q", missing)
	}
}

func TestPreferredNamingContextSkipsInfrastructure(t *testing.T) {
	contexts := []string{
		"CN=Configuration,DC=example,DC=com",
		"CN=Schema,CN=Configuration,DC=example,DC=com",
		"DC=DomainDnsZones,DC=example,DC=com",
		"DC=ForestDnsZones,DC=example,DC=com",
		" DC=example, DC=com ",
	}
	got := preferredNamingContexts(contexts)
	if len(got) != 1 || got[0] != "DC=example,DC=com" {
		t.Fatalf("preferred contexts = %v", got)
	}
	dse := &RootDSE{
		DefaultNamingContext: "DC=example,DC=com",
		NamingContexts:       contexts,
	}
	if got := dse.preferredBaseDN(); got != "DC=example,DC=com" {
		t.Fatalf("preferred base = %q", got)
	}
}

func TestComputerFilterFallbacks(t *testing.T) {
	got := computerFilterFallbacks("(objectCategory=computer)")
	if got[0] != DefaultComputerFilter {
		t.Fatalf("primary filter = %v", got)
	}
	if !containsFold(got, "(objectClass=computer)") {
		t.Fatalf("objectClass fallback missing: %v", got)
	}
	custom := computerFilterFallbacks("(department=Finance)")
	if len(custom) != 1 || custom[0] != "(department=Finance)" {
		t.Fatalf("custom filter should not fall back: %v", custom)
	}
}
