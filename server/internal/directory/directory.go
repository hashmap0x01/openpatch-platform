// Package directory is the optional AD/LDAP connector. It is only used when
// an operator enables the integration; a server with no directory configured
// never dials out. Bind passwords are decrypted by the caller and never
// logged. TLS is used for LDAPS and StartTLS; a pinned CA can be supplied.
package directory

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/openpatch/server/internal/model"
)

var (
	ErrAuthenticationFailed = errors.New("directory authentication failed")
	// ErrRoleNotMapped means the password was correct but the account has no
	// group-to-role mapping and no existing local role, so sign-in is refused
	// rather than silently granting a default role.
	ErrRoleNotMapped = errors.New("directory account is not mapped to an OpenPatch role")
)

const (
	DefaultPort           = 389
	DefaultLDAPSPort      = 636
	DefaultComputerFilter = "(objectCategory=computer)"
)

type Config struct {
	Host              string
	Port              int
	UseTLS            bool
	BindDN            string
	BindPassword      string
	BaseDN            string
	UserFilter        string
	ComputerFilter    string
	UsernameAttribute string
	CAPEM             string
	OURingMappings    []model.DirectoryMapping
	GroupRoleMappings []model.GroupRoleMapping
	Timeout           time.Duration
}

type Computer struct {
	Hostname      string
	FQDN          string
	DN            string
	OU            string
	OS            string
	OSVersion     string
	OSServicePack string
	Description   string
	Enabled       bool
	LastLogon     string
	Groups        []string
	Ring          string
	Tags          []string
}

type Account struct {
	Username    string
	Email       string
	DisplayName string
	DN          string
	Groups      []string
	Role        string
}

type Result struct {
	Computers []Computer
	Users     []Account
	Groups    []string
	Warnings  []string
}

// Discovery is the read-only answer used by the console's computer browser.
type Discovery struct {
	BaseDN    string
	Filter    string
	Computers []Computer
	Warnings  []string
	Details   map[string]string
}

type RootDSE struct {
	Vendor                  string
	Version                 string
	NamingContexts          []string
	LDAPVersions            []string
	DefaultNamingContext    string
	RootDomainNamingContext string
}

func (c Config) effectivePort() int {
	if c.Port > 0 {
		return c.Port
	}
	if c.UseTLS {
		return DefaultLDAPSPort
	}
	return DefaultPort
}

func (c Config) address() string {
	host := strings.TrimSpace(c.Host)
	port := c.effectivePort()
	if strings.Contains(host, ":") && !strings.Contains(host, "]") {
		// IPv6 literal
		host = "[" + host + "]"
	}
	return fmt.Sprintf("%s:%d", host, port)
}

func (c Config) transport() string {
	if !c.UseTLS {
		return "ldap"
	}
	if c.effectivePort() == DefaultLDAPSPort {
		return "ldaps"
	}
	return "starttls"
}

func (c Config) tlsConfig() *tls.Config {
	server := strings.TrimSpace(c.Host)
	config := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: server}
	if strings.TrimSpace(c.CAPEM) != "" {
		pool := x509.NewCertPool()
		if pool.AppendCertsFromPEM([]byte(c.CAPEM)) {
			config.RootCAs = pool
		}
	}
	return config
}

// connect opens an LDAP connection and applies TLS. Port 636 uses LDAPS;
// port 389 with use_tls uses StartTLS. No bind is performed here.
func (c Config) connect() (*ldap.Conn, error) {
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	scheme := "ldap"
	if c.UseTLS && c.effectivePort() == DefaultLDAPSPort {
		scheme = "ldaps"
	}
	conn, err := ldap.DialURL(scheme+"://"+c.address(),
		ldap.DialWithDialer(&net.Dialer{Timeout: timeout}),
		ldap.DialWithTLSConfig(c.tlsConfig()))
	if err != nil {
		return nil, fmt.Errorf("connect to directory: %w", err)
	}
	conn.SetTimeout(timeout)
	if c.UseTLS && scheme == "ldap" {
		if err := conn.StartTLS(c.tlsConfig()); err != nil {
			conn.Close()
			return nil, fmt.Errorf("StartTLS: %w", err)
		}
	}
	return conn, nil
}

func (c Config) dial() (*ldap.Conn, error) {
	conn, err := c.connect()
	if err != nil {
		return nil, err
	}
	identity := strings.TrimSpace(c.BindDN)
	if identity == "" {
		return conn, nil
	}
	if c.BindPassword == "" {
		conn.Close()
		return nil, fmt.Errorf("bind password is required for %s", describeIdentity(identity))
	}
	if err := conn.Bind(identity, c.BindPassword); err != nil {
		conn.Close()
		return nil, fmt.Errorf("bind as %s failed: %s", describeIdentity(identity), ldapFriendlyError(err))
	}
	return conn, nil
}

func (c Config) dialAnonymously() (*ldap.Conn, error) {
	return c.connect()
}

// Test binds and reads the RootDSE so the operator gets a definitive answer
// before enabling sync. A blank bind DN is allowed for anonymous RootDSE
// checks; discovery still needs an account that can read computer objects.
func Test(ctx context.Context, cfg Config) (map[string]string, error) {
	if strings.TrimSpace(cfg.Host) == "" {
		return nil, errors.New("directory host is required")
	}
	done := make(chan struct{})
	var info map[string]string
	var err error
	go func() {
		defer close(done)
		var conn *ldap.Conn
		conn, err = cfg.dial()
		if err != nil {
			return
		}
		defer conn.Close()
		dse, searchErr := readRootDSE(conn)
		if searchErr != nil {
			err = searchErr
			return
		}
		info = dse.details(cfg)
	}()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-done:
		return info, err
	}
}

func readRootDSE(conn *ldap.Conn) (*RootDSE, error) {
	request := ldap.NewSearchRequest("", ldap.ScopeBaseObject, ldap.NeverDerefAliases,
		1, 10, false, "(objectClass=*)",
		[]string{
			"vendorName", "vendorVersion", "namingContexts", "supportedLDAPVersion",
			"defaultNamingContext", "rootDomainNamingContext",
		}, nil)
	response, err := conn.Search(request)
	if err != nil {
		return nil, fmt.Errorf("root DSE search: %w", err)
	}
	dse := &RootDSE{}
	if len(response.Entries) == 0 {
		return dse, nil
	}
	entry := response.Entries[0]
	dse.Vendor = entry.GetAttributeValue("vendorName")
	dse.Version = entry.GetAttributeValue("vendorVersion")
	dse.NamingContexts = entry.GetAttributeValues("namingContexts")
	dse.LDAPVersions = entry.GetAttributeValues("supportedLDAPVersion")
	dse.DefaultNamingContext = entry.GetAttributeValue("defaultNamingContext")
	dse.RootDomainNamingContext = entry.GetAttributeValue("rootDomainNamingContext")
	return dse, nil
}

func (r *RootDSE) details(cfg Config) map[string]string {
	info := map[string]string{
		"connected":       "true",
		"address":         cfg.address(),
		"host":            strings.TrimSpace(cfg.Host),
		"port":            strconv.Itoa(cfg.effectivePort()),
		"transport":       cfg.transport(),
		"bind_dn":         strings.TrimSpace(cfg.BindDN),
		"anonymous":       strconv.FormatBool(strings.TrimSpace(cfg.BindDN) == ""),
		"vendor":          r.Vendor,
		"version":         r.Version,
		"naming_contexts": strings.Join(r.NamingContexts, ", "),
		"ldap_versions":   strings.Join(r.LDAPVersions, ", "),
	}
	if base := r.preferredBaseDN(); base != "" {
		info["base_dn"] = base
	}
	if strings.TrimSpace(r.DefaultNamingContext) != "" {
		info["default_naming_context"] = normaliseDN(r.DefaultNamingContext)
	}
	if strings.TrimSpace(r.RootDomainNamingContext) != "" {
		info["root_domain_naming_context"] = normaliseDN(r.RootDomainNamingContext)
	}
	return info
}

// preferredBaseDN picks the domain naming context. AD exposes several naming
// contexts (Configuration, Schema, DNS zones) and only the first DC= one holds
// computer objects, so relying on namingContexts[0] is fragile.
func (r *RootDSE) preferredBaseDN() string {
	if r == nil {
		return ""
	}
	if base := normaliseDN(r.DefaultNamingContext); base != "" {
		return base
	}
	if base := normaliseDN(r.RootDomainNamingContext); base != "" {
		return base
	}
	if contexts := preferredNamingContexts(r.NamingContexts); len(contexts) > 0 {
		return contexts[0]
	}
	return ""
}

func preferredNamingContexts(contexts []string) []string {
	domain := make([]string, 0, len(contexts))
	other := make([]string, 0, len(contexts))
	for _, raw := range contexts {
		context := normaliseDN(raw)
		if context == "" {
			continue
		}
		if isInfrastructureContext(context) {
			continue
		}
		if strings.HasPrefix(strings.ToLower(context), "dc=") {
			domain = append(domain, context)
			continue
		}
		other = append(other, context)
	}
	if len(domain) > 0 {
		return domain
	}
	return other
}

func isInfrastructureContext(dn string) bool {
	lower := strings.ToLower(strings.TrimSpace(dn))
	return strings.HasPrefix(lower, "cn=configuration") ||
		strings.HasPrefix(lower, "cn=schema") ||
		strings.Contains(lower, "dc=domaindnszones") ||
		strings.Contains(lower, "dc=forestdnszones")
}

// normaliseDN removes the whitespace people paste after commas without
// changing the escaped content of an RDN.
func normaliseDN(dn string) string {
	parts := strings.Split(strings.TrimSpace(dn), ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return strings.Join(out, ",")
}

// Discover binds to the directory and reads computer objects. It prefers the
// AD objectCategory filter, uses the RootDSE default naming context when
// base_dn is blank, and pages through results so a large domain is not
// truncated. A zero result is a success: the caller can then show "no
// computers matched" instead of falling back to sample data.
func Discover(ctx context.Context, cfg Config) (*Discovery, error) {
	if strings.TrimSpace(cfg.Host) == "" {
		return nil, errors.New("directory host is required")
	}
	conn, err := cfg.dial()
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	details := map[string]string{
		"address":   cfg.address(),
		"transport": cfg.transport(),
	}
	baseDN := normaliseDN(cfg.BaseDN)
	contexts := []string{}
	if dse, dseErr := readRootDSE(conn); dseErr == nil {
		details = dse.details(cfg)
		contexts = preferredNamingContexts(dse.NamingContexts)
		if baseDN == "" {
			baseDN = dse.preferredBaseDN()
		}
	} else {
		details["root_dse_error"] = ldapFriendlyError(dseErr)
	}
	bases := make([]string, 0, 1+len(contexts))
	if baseDN != "" {
		bases = append(bases, baseDN)
	}
	for _, context := range contexts {
		if !containsFold(bases, context) {
			bases = append(bases, context)
		}
	}
	if len(bases) == 0 {
		return nil, errors.New("base DN is required: the RootDSE did not return a naming context")
	}
	baseDN = bases[0]
	details["base_dn"] = baseDN

	filter := strings.TrimSpace(cfg.ComputerFilter)
	if filter == "" {
		filter = DefaultComputerFilter
	}
	filters := computerFilterFallbacks(filter)

	result := &Discovery{
		BaseDN:    baseDN,
		Filter:    filter,
		Computers: []Computer{},
		Warnings:  []string{},
		Details:   details,
	}

	var entries []*ldap.Entry
	usedFilter := filter
	usedBase := baseDN
	searched := false
	var missingBaseErr error
search:
	for _, candidateBase := range bases {
		for _, candidateFilter := range filters {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			default:
			}
			found, warnings, searchErr := searchComputerEntries(conn, candidateBase, candidateFilter)
			result.Warnings = append(result.Warnings, warnings...)
			if searchErr != nil {
				// A stale custom base DN is common when an organisation
				// renames a domain. Try the RootDSE contexts instead.
				if ldapResultCode(searchErr) == ldap.LDAPResultNoSuchObject && len(bases) > 1 {
					missingBaseErr = searchErr
					result.Warnings = append(result.Warnings,
						fmt.Sprintf("Base DN %q was not found; tried another naming context.", candidateBase))
					continue search
				}
				return nil, fmt.Errorf("computer search under %q with %s failed: %s",
					candidateBase, candidateFilter, ldapFriendlyError(searchErr))
			}
			searched = true
			if len(found) > 0 {
				entries = found
				usedBase = candidateBase
				usedFilter = candidateFilter
				if !strings.EqualFold(candidateFilter, filter) {
					result.Warnings = append(result.Warnings,
						fmt.Sprintf("The configured filter %s matched no computer objects; fell back to %s.",
							filter, candidateFilter))
				}
				break search
			}
			// Zero entries is a valid answer. Try an alternate computer filter
			// only when the configured filter is one of the standard ones.
		}
		// Every filter returned zero without a search error. That is a real
		// empty result for this base; do not silently widen to the domain.
		break
	}
	if !searched && missingBaseErr != nil {
		return nil, fmt.Errorf("no configured or RootDSE naming context could be read: %s",
			ldapFriendlyError(missingBaseErr))
	}

	result.BaseDN = usedBase
	result.Filter = usedFilter
	result.Computers = make([]Computer, 0, len(entries))
	for _, entry := range entries {
		result.Computers = append(result.Computers, computerFromEntry(entry, cfg.OURingMappings))
	}
	sort.SliceStable(result.Computers, func(i, j int) bool {
		return strings.ToLower(result.Computers[i].Hostname) < strings.ToLower(result.Computers[j].Hostname)
	})
	if len(result.Computers) == 0 {
		result.Warnings = append(result.Warnings,
			fmt.Sprintf("No computer objects matched %s under %s.", usedFilter, usedBase))
	}
	if details["anonymous"] == "true" {
		result.Warnings = append(result.Warnings, "The bind was anonymous; AD usually needs a service account to read computer objects.")
	}
	return result, nil
}

func computerFilterFallbacks(filter string) []string {
	filter = strings.TrimSpace(filter)
	if filter == "" {
		filter = DefaultComputerFilter
	}
	out := []string{filter}
	// objectCategory is the fast AD index. objectClass works on other LDAP
	// servers and on the rare AD domain where objectCategory is not indexed.
	if strings.EqualFold(filter, DefaultComputerFilter) || strings.EqualFold(filter, "(objectClass=computer)") {
		for _, candidate := range []string{DefaultComputerFilter, "(objectClass=computer)", "(objectCategory=Computer)"} {
			if !containsFold(out, candidate) {
				out = append(out, candidate)
			}
		}
	}
	return out
}

// searchComputerEntries pages through the result. It retries with smaller
// pages before falling back to an unpaged search, and keeps a partial result
// when the server caps the response instead of treating it as total failure.
func searchComputerEntries(conn *ldap.Conn, baseDN, filter string) ([]*ldap.Entry, []string, error) {
	warnings := []string{}
	var lastErr error
	for _, pageSize := range []uint32{500, 200, 100} {
		request := ldap.NewSearchRequest(baseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases,
			0, 45, false, filter, computerAttributes(), nil)
		response, err := conn.SearchWithPaging(request, pageSize)
		if err == nil {
			return response.Entries, warnings, nil
		}
		lastErr = err
		if len(response.Entries) > 0 {
			warnings = append(warnings, fmt.Sprintf(
				"Paged search stopped after %d entries: %s", len(response.Entries), ldapFriendlyError(err)))
			return response.Entries, warnings, nil
		}
		if !retryableSearchError(err) {
			return nil, warnings, err
		}
	}
	// Some appliances reject the paged-results control entirely.
	request := ldap.NewSearchRequest(baseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases,
		0, 45, false, filter, computerAttributes(), nil)
	response, err := conn.Search(request)
	if err == nil {
		return response.Entries, warnings, nil
	}
	if len(response.Entries) > 0 {
		warnings = append(warnings, fmt.Sprintf(
			"Unpaged search stopped after %d entries: %s", len(response.Entries), ldapFriendlyError(err)))
		return response.Entries, warnings, nil
	}
	if lastErr != nil && ldapResultCode(err) == ldap.LDAPResultSizeLimitExceeded {
		err = lastErr
	}
	return nil, warnings, err
}

func retryableSearchError(err error) bool {
	code := ldapResultCode(err)
	switch code {
	case ldap.LDAPResultSizeLimitExceeded, ldap.LDAPResultUnavailableCriticalExtension,
		ldap.LDAPResultProtocolError, ldap.LDAPResultUnwillingToPerform, ldap.LDAPResultBusy,
		ldap.LDAPResultTimeLimitExceeded, ldap.LDAPResultAdminLimitExceeded:
		return true
	case -1:
		// A network error is worth one more attempt with a different page
		// size, but a credentials or access error is not.
		return true
	default:
		return false
	}
}

func ldapResultCode(err error) int {
	var ldapErr *ldap.Error
	if errors.As(err, &ldapErr) {
		return int(ldapErr.ResultCode)
	}
	return -1
}

func containsFold(values []string, want string) bool {
	for _, value := range values {
		if strings.EqualFold(strings.TrimSpace(value), strings.TrimSpace(want)) {
			return true
		}
	}
	return false
}

func computerAttributes() []string {
	return []string{
		"name",
		"sAMAccountName",
		"dNSHostName",
		"distinguishedName",
		"operatingSystem",
		"operatingSystemVersion",
		"operatingSystemServicePack",
		"description",
		"lastLogonTimestamp",
		"userAccountControl",
		"memberOf",
	}
}

func computerFromEntry(entry *ldap.Entry, mappings []model.DirectoryMapping) Computer {
	sam := strings.TrimSpace(entry.GetAttributeValue("sAMAccountName"))
	fqdn := strings.TrimSpace(entry.GetAttributeValue("dNSHostName"))
	hostname := strings.TrimSuffix(sam, "$")
	if hostname == "" {
		hostname = strings.TrimSpace(entry.GetAttributeValue("name"))
	}
	if hostname == "" {
		// OpenLDAP and several other directories expose the object name as cn
		// rather than the AD-only name/sAMAccountName attributes.
		hostname = strings.TrimSpace(entry.GetAttributeValue("cn"))
	}
	if hostname == "" && fqdn != "" {
		hostname = strings.Split(fqdn, ".")[0]
	}
	groups := groupCNs(entry.GetAttributeValues("memberOf"))
	ring, tags := ringForEntry(entry.DN, groups, mappings)
	enabled := true
	if raw := strings.TrimSpace(entry.GetAttributeValue("userAccountControl")); raw != "" {
		if flags, err := strconv.ParseUint(raw, 10, 32); err == nil {
			// ADS_UF_ACCOUNTDISABLE = 0x0002.
			enabled = flags&0x2 == 0
		}
	}
	return Computer{
		Hostname:      hostname,
		FQDN:          fqdn,
		DN:            entry.DN,
		OU:            ouOf(entry.DN),
		OS:            strings.TrimSpace(entry.GetAttributeValue("operatingSystem")),
		OSVersion:     strings.TrimSpace(entry.GetAttributeValue("operatingSystemVersion")),
		OSServicePack: strings.TrimSpace(entry.GetAttributeValue("operatingSystemServicePack")),
		Description:   strings.TrimSpace(entry.GetAttributeValue("description")),
		Enabled:       enabled,
		LastLogon:     parseADTimestamp(entry.GetAttributeValue("lastLogonTimestamp")),
		Groups:        groups,
		Ring:          ring,
		Tags:          tags,
	}
}

// parseADTimestamp converts an AD lastLogonTimestamp (100ns ticks since
// 1601-01-01 UTC) into RFC3339. Empty or malformed values are ignored.
func parseADTimestamp(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	ticks, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || ticks <= 0 {
		return ""
	}
	const unixEpochInFiletime = int64(116444736000000000)
	if ticks <= unixEpochInFiletime {
		return ""
	}
	unixNanos := (ticks - unixEpochInFiletime) * 100
	return time.Unix(0, unixNanos).UTC().Format(time.RFC3339)
}

// Authenticate verifies a username/password and returns group-derived role
// context. AD simple bind accepts a distinguished name, a UPN
// (user@domain.example) or DOMAIN\user; all three are tried without rewriting
// the account's stored identity. When no service account is configured it
// falls back to binding directly as the user, which works for many AD domains
// that allow authenticated users to read their own object.
func Authenticate(ctx context.Context, cfg Config, username, password string) (*Account, error) {
	username = strings.TrimSpace(username)
	if username == "" || password == "" {
		return nil, ErrAuthenticationFailed
	}
	if strings.TrimSpace(cfg.BaseDN) == "" {
		cfg.BaseDN = discoverBaseDN(ctx, cfg)
	}
	attribute := strings.TrimSpace(cfg.UsernameAttribute)
	if attribute == "" {
		attribute = "sAMAccountName"
	}

	conn, err := cfg.dial()
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	filter := loginFilter(attribute, username)
	request := ldap.NewSearchRequest(cfg.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases,
		2, 10, false, filter,
		[]string{"dn", "mail", "userPrincipalName", "displayName", "sAMAccountName", "memberOf"}, nil)
	response, searchErr := conn.Search(request)
	if searchErr != nil {
		// With only anonymous access, search is often denied. A direct bind
		// still proves the password and, once bound, AD lets the user read
		// their own entry on most domains.
		if strings.TrimSpace(cfg.BindDN) == "" {
			account, directErr := authenticateDirect(ctx, cfg, username, password)
			if directErr == nil {
				return account, nil
			}
			if errors.Is(directErr, ErrAuthenticationFailed) {
				return nil, ErrAuthenticationFailed
			}
			return nil, directErr
		}
		return nil, fmt.Errorf("user search under %q failed: %s", cfg.BaseDN, ldapFriendlyError(searchErr))
	}
	if len(response.Entries) == 0 {
		return nil, ErrAuthenticationFailed
	}
	entry := response.Entries[0]
	if err := verifyUserPassword(ctx, cfg, entry.DN, username, password); err != nil {
		return nil, err
	}

	domain := domainFromBaseDN(cfg.BaseDN)
	account := &Account{
		Username:    firstNonEmpty(entry.GetAttributeValue(attribute), entry.GetAttributeValue("sAMAccountName"), localPart(username)),
		Email:       firstNonEmpty(entry.GetAttributeValue("mail"), entry.GetAttributeValue("userPrincipalName"), makeEmail(localPart(username), domain)),
		DisplayName: firstNonEmpty(entry.GetAttributeValue("displayName"), localPart(username)),
		DN:          entry.DN,
		Groups:      groupCNs(entry.GetAttributeValues("memberOf")),
	}
	account.Role = roleForGroups(account.Groups, cfg.GroupRoleMappings)
	return account, nil
}

// authenticateDirect binds with the operator-supplied identity, then reads the
// same account's groups from the bound connection. It is the no-service-account
// fallback used by both test and sign-in.
func authenticateDirect(ctx context.Context, cfg Config, username, password string) (*Account, error) {
	var lastErr error
	for _, identity := range bindCandidates(username, "", cfg.BaseDN) {
		conn, err := cfg.connect()
		if err != nil {
			return nil, err
		}
		if err := conn.Bind(identity, password); err != nil {
			lastErr = err
			conn.Close()
			continue
		}
		baseDN := cfg.BaseDN
		if baseDN == "" {
			if dse, dseErr := readRootDSE(conn); dseErr == nil {
				baseDN = dse.preferredBaseDN()
			}
		}
		account := &Account{
			Username:    localPart(username),
			Email:       makeEmail(localPart(username), domainFromBaseDN(baseDN)),
			DisplayName: localPart(username),
		}
		attribute := strings.TrimSpace(cfg.UsernameAttribute)
		if attribute == "" {
			attribute = "sAMAccountName"
		}
		filter := loginFilter(attribute, username)
		request := ldap.NewSearchRequest(baseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases,
			2, 10, false, filter,
			[]string{"dn", "mail", "userPrincipalName", "displayName", "sAMAccountName", "memberOf"}, nil)
		if response, searchErr := conn.Search(request); searchErr == nil && len(response.Entries) > 0 {
			entry := response.Entries[0]
			account.Username = firstNonEmpty(entry.GetAttributeValue(attribute), entry.GetAttributeValue("sAMAccountName"), account.Username)
			account.Email = firstNonEmpty(entry.GetAttributeValue("mail"), entry.GetAttributeValue("userPrincipalName"), account.Email)
			account.DisplayName = firstNonEmpty(entry.GetAttributeValue("displayName"), account.DisplayName)
			account.DN = entry.DN
			account.Groups = groupCNs(entry.GetAttributeValues("memberOf"))
		}
		conn.Close()
		account.Role = roleForGroups(account.Groups, cfg.GroupRoleMappings)
		return account, nil
	}
	if lastErr != nil {
		return nil, ErrAuthenticationFailed
	}
	return nil, ErrAuthenticationFailed
}

func verifyUserPassword(ctx context.Context, cfg Config, dn, username, password string) error {
	for _, identity := range bindCandidates(username, dn, cfg.BaseDN) {
		conn, err := cfg.dialAnonymously()
		if err != nil {
			return err
		}
		err = conn.Bind(identity, password)
		conn.Close()
		if err == nil {
			return nil
		}
	}
	return ErrAuthenticationFailed
}

// loginFilter covers the three common AD sign-in forms without passing the
// original string as a raw LDAP assertion.
func loginFilter(attribute, login string) string {
	login = strings.TrimSpace(login)
	if looksLikeDN(login) {
		return "(distinguishedName=" + ldap.EscapeFilter(login) + ")"
	}
	local := localPart(login)
	upn := ""
	if strings.Contains(login, "@") {
		upn = login
	}
	parts := []string{
		fmt.Sprintf("(%s=%s)", attribute, ldap.EscapeFilter(local)),
		"(sAMAccountName=" + ldap.EscapeFilter(local) + ")",
		"(mail=" + ldap.EscapeFilter(login) + ")",
	}
	if upn != "" {
		parts = append(parts, "(userPrincipalName="+ldap.EscapeFilter(upn)+")")
	} else if login != local {
		parts = append(parts, "(userPrincipalName="+ldap.EscapeFilter(login)+")")
	}
	seen := map[string]bool{}
	unique := parts[:0]
	for _, part := range parts {
		if !seen[part] {
			seen[part] = true
			unique = append(unique, part)
		}
	}
	return "(|" + strings.Join(unique, "") + ")"
}

func bindCandidates(login, dn, baseDN string) []string {
	login = strings.TrimSpace(login)
	dn = strings.TrimSpace(dn)
	domain := domainFromBaseDN(baseDN)
	local := localPart(login)
	candidates := []string{}
	add := func(value string) {
		value = strings.TrimSpace(value)
		if value == "" {
			return
		}
		for _, existing := range candidates {
			if strings.EqualFold(existing, value) {
				return
			}
		}
		candidates = append(candidates, value)
	}
	add(dn)
	add(login)
	if domain != "" {
		add(local + "@" + domain)
	}
	if strings.Contains(login, "\\") {
		add(local)
	}
	return candidates
}

func localPart(login string) string {
	login = strings.TrimSpace(login)
	if idx := strings.LastIndex(login, "\\"); idx >= 0 {
		login = login[idx+1:]
	}
	if idx := strings.LastIndex(login, "@"); idx > 0 {
		login = login[:idx]
	}
	return strings.TrimSpace(login)
}

func makeEmail(local, domain string) string {
	local = strings.TrimSpace(local)
	if local == "" {
		return ""
	}
	if strings.Contains(local, "@") {
		return strings.ToLower(local)
	}
	if domain == "" {
		return strings.ToLower(local)
	}
	return strings.ToLower(local + "@" + domain)
}

func domainFromBaseDN(baseDN string) string {
	parts := strings.Split(baseDN, ",")
	labels := []string{}
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if len(part) >= 3 && strings.EqualFold(part[:3], "DC=") {
			labels = append(labels, part[3:])
		}
	}
	return strings.Join(labels, ".")
}

func looksLikeDN(value string) bool {
	lower := strings.ToLower(strings.TrimSpace(value))
	return strings.Contains(lower, "cn=") || strings.Contains(lower, "ou=") || strings.Contains(lower, "dc=")
}

func describeIdentity(identity string) string {
	identity = strings.TrimSpace(identity)
	switch {
	case looksLikeDN(identity):
		return "distinguished name"
	case strings.Contains(identity, "\\"):
		return "DOMAIN\\user identity"
	case strings.Contains(identity, "@"):
		return "user principal name"
	default:
		return "account name"
	}
}

func discoverBaseDN(ctx context.Context, cfg Config) string {
	conn, err := cfg.connect()
	if err != nil {
		return ""
	}
	defer conn.Close()
	select {
	case <-ctx.Done():
		return ""
	default:
	}
	if dse, dseErr := readRootDSE(conn); dseErr == nil {
		return dse.preferredBaseDN()
	}
	return ""
}

// ldapFriendlyError turns the server result code into an operator action.
func ldapFriendlyError(err error) string {
	if err == nil {
		return ""
	}
	var ldapErr *ldap.Error
	if errors.As(err, &ldapErr) {
		switch ldapErr.ResultCode {
		case ldap.LDAPResultOperationsError:
			return "the directory requires a successful authenticated bind before it will return computer objects (LDAP 1); enter the bind account and password, then retry"
		case ldap.LDAPResultInvalidCredentials:
			return "invalid credentials (LDAP 49): check the account name and password; DN, user@domain and DOMAIN\\user are accepted"
		case ldap.LDAPResultInsufficientAccessRights:
			return "the account bound but cannot read these objects (LDAP 50): grant read access to the base DN or use a read-only service account"
		case ldap.LDAPResultStrongAuthRequired:
			return "the directory requires a stronger transport (LDAP 8): use StartTLS on 389 or LDAPS on 636"
		case ldap.LDAPResultNoSuchObject:
			return "the base DN does not exist (LDAP 32): leave base DN blank to use the RootDSE naming context or check the DC= components"
		case ldap.LDAPResultSizeLimitExceeded:
			return "the directory truncated the result (LDAP 4): retry with paging enabled or narrow the search base"
		case ldap.LDAPResultUnwillingToPerform:
			return "the directory refused the operation (LDAP 53): check the bind format and whether the server allows simple binds"
		case ldap.LDAPResultUnavailable:
			return "the directory is temporarily unavailable (LDAP 52): retry or check the server health"
		case ldap.LDAPResultUnavailableCriticalExtension:
			return "the directory does not support the paged-results control (LDAP 12): the connector retries without paging"
		}
		return fmt.Sprintf("%s (LDAP %d)", strings.TrimSpace(ldapErr.Err.Error()), ldapErr.ResultCode)
	}
	return err.Error()
}

// Sync reads computers, users and groups. It is read-only on the directory;
// the caller writes the mapped values to PostgreSQL.
func Sync(ctx context.Context, cfg Config) (*Result, error) {
	conn, err := cfg.dial()
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	result := &Result{Computers: []Computer{}, Users: []Account{}, Groups: []string{}, Warnings: []string{}}

	baseDN := normaliseDN(cfg.BaseDN)
	if baseDN == "" {
		if dse, dseErr := readRootDSE(conn); dseErr == nil {
			baseDN = dse.preferredBaseDN()
		}
	}
	if baseDN == "" {
		return nil, errors.New("base DN is required: the RootDSE did not return a naming context")
	}

	computerFilter := strings.TrimSpace(cfg.ComputerFilter)
	if computerFilter == "" {
		computerFilter = DefaultComputerFilter
	}
	computerEntries, computerWarnings, err := searchComputerEntries(conn, baseDN, computerFilter)
	result.Warnings = append(result.Warnings, computerWarnings...)
	if err != nil {
		return nil, fmt.Errorf("computer search under %q with %s failed: %s",
			baseDN, computerFilter, ldapFriendlyError(err))
	}
	for _, entry := range computerEntries {
		result.Computers = append(result.Computers, computerFromEntry(entry, cfg.OURingMappings))
	}

	userFilter := strings.TrimSpace(cfg.UserFilter)
	if userFilter == "" {
		userFilter = "(sAMAccountName=*)"
	}
	users, err := searchWithFallback(conn, ldap.NewSearchRequest(baseDN, ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases, 0, 45, false, userFilter,
		[]string{"mail", "userPrincipalName", "displayName", "sAMAccountName", "distinguishedName", "memberOf"}, nil))
	if err != nil {
		return nil, fmt.Errorf("user search: %w", err)
	}
	seenGroups := map[string]bool{}
	for _, entry := range users.Entries {
		groups := groupCNs(entry.GetAttributeValues("memberOf"))
		for _, group := range groups {
			seenGroups[group] = true
		}
		role := roleForGroups(groups, cfg.GroupRoleMappings)
		email := firstNonEmpty(entry.GetAttributeValue("mail"), entry.GetAttributeValue("userPrincipalName"))
		if strings.TrimSpace(email) == "" {
			continue
		}
		result.Users = append(result.Users, Account{
			Username:    entry.GetAttributeValue("sAMAccountName"),
			Email:       strings.ToLower(email),
			DisplayName: firstNonEmpty(entry.GetAttributeValue("displayName"), entry.GetAttributeValue("sAMAccountName")),
			DN:          entry.DN,
			Groups:      groups,
			Role:        role,
		})
	}
	for group := range seenGroups {
		result.Groups = append(result.Groups, group)
	}
	return result, nil
}

func searchWithFallback(conn *ldap.Conn, request *ldap.SearchRequest) (*ldap.SearchResult, error) {
	var lastErr error
	for _, pageSize := range []uint32{500, 200, 100} {
		request.Controls = nil
		response, err := conn.SearchWithPaging(request, pageSize)
		if err == nil {
			return response, nil
		}
		lastErr = err
		if len(response.Entries) > 0 || !retryableSearchError(err) {
			return response, err
		}
	}
	request.Controls = nil
	response, err := conn.Search(request)
	if err == nil {
		return response, nil
	}
	if lastErr != nil && ldapResultCode(err) == ldap.LDAPResultSizeLimitExceeded {
		return response, lastErr
	}
	return response, err
}

func roleForGroups(groups []string, mappings []model.GroupRoleMapping) string {
	for _, mapping := range mappings {
		for _, group := range groups {
			if strings.EqualFold(strings.TrimSpace(mapping.Group), group) {
				return mapping.Role
			}
		}
	}
	return ""
}

func ringForEntry(dn string, groups []string, mappings []model.DirectoryMapping) (string, []string) {
	ring := ""
	tags := []string{}
	lowerDN := strings.ToLower(dn)
	for _, mapping := range mappings {
		match := strings.TrimSpace(mapping.Match)
		if match == "" {
			continue
		}
		matched := false
		if strings.EqualFold(mapping.Kind, "group") {
			for _, group := range groups {
				if strings.EqualFold(group, match) {
					matched = true
					break
				}
			}
		} else {
			matched = strings.Contains(lowerDN, strings.ToLower(match))
		}
		if !matched {
			continue
		}
		if ring == "" && mapping.Ring != "" {
			ring = mapping.Ring
		}
		if mapping.Tag != "" {
			tags = append(tags, mapping.Tag)
		}
	}
	return ring, tags
}

func ouOf(dn string) string {
	parts := strings.Split(dn, ",")
	start := -1
	for i, part := range parts {
		if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(part)), "OU=") {
			start = i
			break
		}
	}
	if start < 0 {
		return ""
	}
	return strings.Join(parts[start:], ",")
}

func groupCNs(dns []string) []string {
	out := make([]string, 0, len(dns))
	for _, dn := range dns {
		for _, part := range strings.Split(dn, ",") {
			part = strings.TrimSpace(part)
			if strings.HasPrefix(strings.ToUpper(part), "CN=") {
				out = append(out, part[3:])
				break
			}
		}
	}
	return out
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}
