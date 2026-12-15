package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/openpatch/server/internal/directory"
	"github.com/openpatch/server/internal/model"
	"github.com/openpatch/server/internal/pki"
	"github.com/openpatch/server/internal/store"
)

// ---------------------------------------------------------------------------
// Session authentication
// ---------------------------------------------------------------------------

// localConsoleToken hands the dashboard the operator's admin token when the
// request arrives on a loopback host name. It exists so that starting the
// server on a workstation produces a live dashboard without a copy-and-paste
// step. The route is deliberately refused for anything else: a browser on the
// LAN or behind a domain name still has to sign in.
func (a *API) localConsoleToken(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !a.cfg.LocalAutoLogin {
		writeError(w, http.StatusForbidden, "local_autologin_disabled",
			"OPENPATCH_LOCAL_AUTOLOGIN is off; sign in with an account or an admin token")
		return
	}
	if !loopbackHost(r.Host) {
		writeError(w, http.StatusForbidden, "not_loopback",
			"automatic local sign-in is only available at localhost; sign in with an account or an admin token")
		return
	}
	if a.cfg.AdminToken == "" {
		// With no admin token the middleware already trusts local requests
		// when no users exist, so there is nothing to hand back.
		writeError(w, http.StatusConflict, "admin_token_missing",
			"set OPENPATCH_ADMIN_TOKEN in the server environment or sign in with an account")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"token": a.cfg.AdminToken,
		"via":   "local_console",
	})
}

func loopbackHost(hostport string) bool {
	host := hostport
	if parsed, _, err := net.SplitHostPort(hostport); err == nil {
		host = parsed
	}
	host = strings.Trim(strings.TrimSpace(host), "[]")
	switch strings.ToLower(host) {
	case "localhost", "127.0.0.1", "::1":
		return true
	}
	return false
}

func (a *API) login(w http.ResponseWriter, r *http.Request) {
	var req model.LoginRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	req.Email = strings.TrimSpace(req.Email)
	if req.Email == "" || req.Password == "" {
		writeError(w, http.StatusBadRequest, "missing_fields", "email and password are required")
		return
	}
	key := loginKey(clientIP(r), req.Email)
	if wait, limited := a.loginLimiter.blocked(key); limited {
		seconds := int(wait.Seconds()) + 1
		w.Header().Set("Retry-After", strconv.Itoa(seconds))
		writeError(w, http.StatusTooManyRequests, "login_rate_limited",
			"too many failed sign-in attempts; try again in "+strconv.Itoa(seconds)+" seconds")
		return
	}
	succeeded := false
	defer func() {
		if succeeded {
			a.loginLimiter.reset(key)
		} else {
			a.loginLimiter.fail(key)
		}
	}()

	user, err := a.store.AuthenticateLocal(r.Context(), req.Email, req.Password)
	via := "local"
	if err != nil && !errors.Is(err, store.ErrInvalidCredentials) && !errors.Is(err, store.ErrNotFound) && !errors.Is(err, store.ErrUserDisabled) {
		a.log.Error("local login", "error", err)
		writeError(w, http.StatusInternalServerError, "auth_error", "could not verify the account")
		return
	}
	if errors.Is(err, store.ErrUserDisabled) {
		writeError(w, http.StatusForbidden, "account_disabled", "this account is disabled")
		return
	}
	if err != nil {
		// Fall back to the optional directory, but only when it is enabled.
		user, err = a.loginViaDirectory(r.Context(), req.Email, req.Password)
		via = "ldap"
		if err != nil {
			switch {
			case errors.Is(err, store.ErrUserDisabled):
				writeError(w, http.StatusForbidden, "account_disabled", "this account is disabled")
			case errors.Is(err, store.ErrInvalidCredentials), errors.Is(err, directory.ErrAuthenticationFailed):
				writeError(w, http.StatusUnauthorized, "invalid_credentials", "email or password is incorrect")
			case errors.Is(err, directory.ErrRoleNotMapped):
				writeError(w, http.StatusForbidden, "directory_role_not_mapped",
					"the directory accepted this account but no AD group is mapped to an OpenPatch role; ask an administrator to add a group role mapping or create a local account")
			default:
				a.log.Warn("directory sign-in", "error", err)
				writeError(w, http.StatusBadGateway, "directory_sign_in_failed",
					"directory sign-in failed: "+err.Error())
			}
			return
		}
	}

	if a.startMFAChallenge(w, r, user, via) {
		succeeded = true
		return
	}

	token, expires, err := a.store.CreateSession(r.Context(), user.ID, clientIP(r), r.UserAgent(), a.cfg.SessionTTL)
	if err != nil {
		a.log.Error("create session", "error", err)
		writeError(w, http.StatusInternalServerError, "session_error", "could not create a session")
		return
	}
	_ = a.store.RecordAudit(r.Context(), user.Email, "user", "auth.login", "user", user.ID,
		clientIP(r), map[string]any{"via": via, "role": user.Role})
	succeeded = true

	writeJSON(w, http.StatusOK, model.LoginResult{
		Token:     token,
		ExpiresAt: expires,
		User:      *user,
		Role:      user.Role,
		Via:       via,
	})
}

// loginViaDirectory binds to the configured AD/LDAP server and maps group
// membership to a local role. New accounts without a mapped role are refused.
func (a *API) loginViaDirectory(ctx context.Context, email, password string) (*model.User, error) {
	cfg, enabled, err := a.directoryConfig(ctx)
	if err != nil {
		return nil, err
	}
	if !enabled {
		return nil, store.ErrInvalidCredentials
	}
	account, err := directory.Authenticate(ctx, *cfg, email, password)
	if err != nil {
		if errors.Is(err, directory.ErrAuthenticationFailed) {
			return nil, store.ErrInvalidCredentials
		}
		return nil, err
	}
	role := account.Role
	if role == "" {
		existing, lookupErr := a.store.GetUserByEmail(ctx, account.Email)
		if lookupErr != nil {
			if errors.Is(lookupErr, store.ErrNotFound) {
				return nil, directory.ErrRoleNotMapped
			}
			return nil, lookupErr
		}
		if existing.Disabled {
			return nil, store.ErrUserDisabled
		}
		role = existing.Role
	}
	user, err := a.store.UpsertDirectoryUser(ctx, account.Email, account.DisplayName, account.DN, role, account.Groups)
	if err != nil {
		return nil, err
	}
	if user.Disabled {
		return nil, store.ErrUserDisabled
	}
	return user, nil
}

func (a *API) logout(w http.ResponseWriter, r *http.Request) {
	token := bearerToken(r)
	if token == "" {
		token = strings.TrimSpace(r.Header.Get("X-Admin-Token"))
	}
	if strings.HasPrefix(token, "op_sess_") {
		_ = a.store.RevokeSession(r.Context(), token)
	}
	writeJSON(w, http.StatusOK, map[string]any{"signed_out": true})
}

func (a *API) me(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r)
	if p == nil {
		writeError(w, http.StatusUnauthorized, "unauthorized", "sign in first")
		return
	}
	payload := map[string]any{
		"role": p.Role, "via": p.Via, "email": p.Email,
		"permissions": p.Permissions, "session_id": p.SessionID,
	}
	if p.TokenID != "" {
		payload["token"] = map[string]any{"id": p.TokenID, "prefix": p.TokenPrefix}
	}
	if p.UserID != "" {
		if user, err := a.store.GetUserByID(r.Context(), p.UserID); err == nil {
			payload["user"] = user
		}
	}
	writeJSON(w, http.StatusOK, payload)
}

func (a *API) listMySessions(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r)
	if p == nil || p.UserID == "" {
		writeJSON(w, http.StatusOK, map[string]any{"sessions": []any{}})
		return
	}
	items, err := a.store.ListUserSessions(r.Context(), p.UserID, p.SessionID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "database_error", "could not list sessions")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"sessions": items})
}

// ---------------------------------------------------------------------------
// User and role administration
// ---------------------------------------------------------------------------

func (a *API) listUsers(w http.ResponseWriter, r *http.Request) {
	users, err := a.store.ListUsers(r.Context())
	if err != nil {
		a.log.Error("list users", "error", err)
		writeError(w, http.StatusInternalServerError, "database_error", "could not list users")
		return
	}
	roles, err := a.store.ListRoles(r.Context())
	if err != nil {
		a.log.Error("list roles", "error", err)
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": users, "roles": roles, "total": len(users)})
}

func (a *API) createUser(w http.ResponseWriter, r *http.Request) {
	var req model.CreateUserRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	req.Role = strings.TrimSpace(req.Role)
	if req.Role == "" {
		req.Role = "security_auditor"
	}
	user, err := a.store.CreateUser(r.Context(), req)
	if err != nil {
		if errors.Is(err, store.ErrRoleUnknown) {
			writeError(w, http.StatusBadRequest, "unknown_role", "role does not exist")
			return
		}
		writeError(w, http.StatusBadRequest, "invalid_user", err.Error())
		return
	}
	actor, _ := a.actor(r)
	_ = a.store.RecordAudit(r.Context(), actor, "user", "user.created", "user", user.ID,
		clientIP(r), map[string]any{"email": user.Email, "role": user.Role})
	writeJSON(w, http.StatusCreated, user)
}

func (a *API) updateUser(w http.ResponseWriter, r *http.Request) {
	var req model.UpdateUserRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	id := r.PathValue("id")
	user, err := a.store.UpdateUser(r.Context(), id, req)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "user not found")
			return
		}
		if errors.Is(err, store.ErrRoleUnknown) {
			writeError(w, http.StatusBadRequest, "unknown_role", "role does not exist")
			return
		}
		writeError(w, http.StatusBadRequest, "invalid_user", err.Error())
		return
	}
	if req.Password != "" {
		_ = a.store.RevokeUserSessions(r.Context(), id)
	}
	actor, _ := a.actor(r)
	_ = a.store.RecordAudit(r.Context(), actor, "user", "user.updated", "user", id,
		clientIP(r), map[string]any{"role": user.Role, "disabled": user.Disabled, "password_rotated": req.Password != ""})
	writeJSON(w, http.StatusOK, user)
}

func (a *API) listRoles(w http.ResponseWriter, r *http.Request) {
	roles, err := a.store.ListRoles(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "database_error", "could not list roles")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"roles": roles, "total": len(roles)})
}

// ---------------------------------------------------------------------------
// Certificates and the internal CA
// ---------------------------------------------------------------------------

func (a *API) listCertificates(w http.ResponseWriter, r *http.Request) {
	items, err := a.store.ListCertificates(r.Context(), r.URL.Query().Get("node_id"),
		r.URL.Query().Get("state"), queryInt(r, "limit", 300))
	if err != nil {
		a.log.Error("list certificates", "error", err)
		writeError(w, http.StatusInternalServerError, "database_error", "could not list certificates")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"certificates": items, "total": len(items)})
}

func (a *API) revokeCertificate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Reason string `json:"reason"`
	}
	if r.ContentLength > 0 {
		if err := decodeJSON(w, r, &req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
			return
		}
	}
	serial := strings.TrimSpace(r.PathValue("serial"))
	switch req.Reason {
	case "", "unspecified", "key_compromise", "superseded", "cessation_of_operation":
	default:
		writeError(w, http.StatusBadRequest, "invalid_reason", "reason must be key_compromise, superseded, cessation_of_operation or unspecified")
		return
	}
	if err := a.store.RevokeCertificate(r.Context(), serial, req.Reason, ""); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "certificate not found or already revoked")
			return
		}
		writeError(w, http.StatusInternalServerError, "database_error", "could not revoke certificate")
		return
	}
	actor, _ := a.actor(r)
	_ = a.store.RecordAudit(r.Context(), actor, "user", "certificate.revoked", "agent_certificate", serial,
		clientIP(r), map[string]any{"reason": req.Reason})
	a.publish("certificates.changed", map[string]any{"serial": serial, "action": "revoked"})
	writeJSON(w, http.StatusOK, map[string]any{"serial": serial, "revoked": true, "reason": req.Reason})
}

func (a *API) revokeNodeCertificates(w http.ResponseWriter, r *http.Request) {
	nodeID := r.PathValue("id")
	count, err := a.store.RevokeNodeCertificates(r.Context(), nodeID, "cessation_of_operation")
	if err != nil {
		writeError(w, http.StatusInternalServerError, "database_error", "could not revoke node certificates")
		return
	}
	actor, _ := a.actor(r)
	_ = a.store.RecordAudit(r.Context(), actor, "user", "certificate.node_revoked", "node", nodeID,
		clientIP(r), map[string]any{"count": count})
	writeJSON(w, http.StatusOK, map[string]any{"node_id": nodeID, "revoked": count})
}

func (a *API) pkiStatus(w http.ResponseWriter, r *http.Request) {
	payload := map[string]any{
		"mtls_enabled":       a.ca != nil,
		"rotation_supported": true,
		"crl_path":           "/api/v1/pki/crl.pem",
	}
	if a.ca != nil {
		payload["root_fingerprint"] = a.ca.RootFingerprint()
		payload["root_expires_at"] = a.ca.RootExpiresAt()
		payload["root_pem"] = string(a.ca.RootPEM)
		active, err := a.store.ListCertificates(r.Context(), "", "active", 1000)
		if err == nil {
			payload["active_certificates"] = len(active)
		}
		revoked, err := a.store.ListCertificates(r.Context(), "", "revoked", 1000)
		if err == nil {
			payload["revoked_certificates"] = len(revoked)
		}
	}
	writeJSON(w, http.StatusOK, payload)
}

// crl serves a signed CRL so agents can verify peers without calling the API.
// The CRL contains serials and reasons only, no personal data.
func (a *API) crl(w http.ResponseWriter, r *http.Request) {
	if a.ca == nil {
		writeError(w, http.StatusConflict, "mtls_disabled", "internal CA is disabled")
		return
	}
	rows, err := a.store.RevokedSerials(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "database_error", "could not read revoked serials")
		return
	}
	entries := make([]pki.RevokedEntry, 0, len(rows))
	for _, row := range rows {
		entries = append(entries, pki.RevokedEntry{Serial: row.Serial, RevokedAt: row.RevokedAt, Reason: row.Reason})
	}
	pem, err := a.ca.BuildCRL(entries)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "crl_error", "could not sign the CRL")
		return
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Cache-Control", "public, max-age=300")
	_, _ = w.Write(pem)
}

// ---------------------------------------------------------------------------
// Directory configuration, test and sync
// ---------------------------------------------------------------------------

func (a *API) testDirectory(w http.ResponseWriter, r *http.Request) {
	probe, err := readDirectoryProbe(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	cfg, _, err := a.directoryConfigFor(r.Context(), probe)
	if err != nil {
		writeError(w, http.StatusBadRequest, "directory_config", err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	info, err := directory.Test(ctx, *cfg)
	if err != nil {
		writeError(w, http.StatusBadGateway, "directory_unreachable", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"host":    cfg.Host,
		"port":    cfg.Port,
		"details": info,
	})
}

func (a *API) discoverDirectory(w http.ResponseWriter, r *http.Request) {
	probe, err := readDirectoryProbe(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	cfg, _, err := a.directoryConfigFor(r.Context(), probe)
	if err != nil {
		writeError(w, http.StatusBadRequest, "directory_config", err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 75*time.Second)
	defer cancel()
	result, err := directory.Discover(ctx, *cfg)
	if err != nil {
		actor, _ := a.actor(r)
		if a.log != nil {
			a.log.Warn("directory discovery failed",
				"host", cfg.Host, "port", cfg.Port, "base_dn", cfg.BaseDN,
				"filter", cfg.ComputerFilter, "error", err)
		}
		_ = a.store.RecordAudit(r.Context(), actor, "user", "integrations.directory_discovery_failed",
			"directory_integration", "", clientIP(r),
			map[string]any{"host": cfg.Host, "base_dn": cfg.BaseDN, "filter": cfg.ComputerFilter, "error": err.Error()})
		writeError(w, http.StatusBadGateway, "directory_discovery_failed", err.Error())
		return
	}
	out := model.DirectoryDiscovery{
		OK:        true,
		BaseDN:    result.BaseDN,
		Filter:    result.Filter,
		Count:     len(result.Computers),
		Computers: make([]model.DirectoryComputer, 0, len(result.Computers)),
		Warnings:  result.Warnings,
		Details:   result.Details,
	}
	for _, computer := range result.Computers {
		out.Computers = append(out.Computers, model.DirectoryComputer{
			Hostname: computer.Hostname, FQDN: computer.FQDN, DN: computer.DN, OU: computer.OU,
			OS: computer.OS, OSVersion: computer.OSVersion, OSServicePack: computer.OSServicePack,
			Description: computer.Description, Enabled: computer.Enabled, LastLogon: computer.LastLogon,
			Groups: computer.Groups, Ring: computer.Ring, Tags: computer.Tags,
		})
	}
	// Discovery answers "does AD know this computer?". The enrollment overlay
	// answers "is it managed right now?". Keeping them separate stops a healthy
	// domain-joined LAN computer from looking like a network outage simply
	// because the OpenPatch agent has not been installed yet.
	hosts := make([]string, 0, len(out.Computers)*2)
	for _, computer := range out.Computers {
		hosts = append(hosts, computer.Hostname, computer.FQDN)
	}
	if states, err := a.store.NodeEnrollmentStates(r.Context(), hosts); err != nil {
		out.Warnings = append(out.Warnings, "agent enrollment state could not be read: "+err.Error())
	} else {
		for i := range out.Computers {
			computer := &out.Computers[i]
			state, ok := states[strings.ToLower(computer.Hostname)]
			if !ok && computer.FQDN != "" {
				state, ok = states[strings.ToLower(computer.FQDN)]
			}
			if !ok {
				computer.NodeStatus = "pending_enrollment"
				out.PendingCount++
				continue
			}
			computer.NodeID = state.NodeID
			computer.Enrolled = state.Enrolled
			computer.NodeStatus = state.Status
			computer.AgentVersion = state.AgentVersion
			computer.LastSeen = state.LastSeen
			computer.LastSeenAgo = state.LastSeenAgo
			if computer.Ring == "" {
				computer.Ring = state.RingID
			}
			if !state.Enrolled {
				computer.NodeStatus = "pending_enrollment"
				out.PendingCount++
				continue
			}
			out.EnrolledCount++
			if strings.EqualFold(state.Status, "online") || strings.EqualFold(state.Status, "patching") ||
				strings.EqualFold(state.Status, "reboot_required") {
				out.OnlineCount++
			}
		}
	}
	if a.log != nil {
		a.log.Info("directory discovery",
			"host", cfg.Host, "port", cfg.Port, "base_dn", out.BaseDN,
			"filter", out.Filter, "computers", out.Count, "warnings", len(out.Warnings))
	}
	actor, _ := a.actor(r)
	_ = a.store.RecordAudit(r.Context(), actor, "user", "integrations.directory_discovered", "directory_integration", "",
		clientIP(r), map[string]any{
			"host": cfg.Host, "computers": out.Count, "base_dn": out.BaseDN,
			"filter": out.Filter, "warnings": out.Warnings,
		})
	writeJSON(w, http.StatusOK, out)
}

func (a *API) syncDirectory(w http.ResponseWriter, r *http.Request) {
	cfg, enabled, err := a.directoryConfig(r.Context())
	if err != nil {
		writeError(w, http.StatusBadRequest, "directory_config", err.Error())
		return
	}
	if !enabled {
		writeError(w, http.StatusConflict, "directory_disabled", "enable the directory integration first")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	started := time.Now().UTC()
	result, err := directory.Sync(ctx, *cfg)
	if err != nil {
		_ = a.store.MarkDirectorySync(r.Context(), err.Error())
		writeError(w, http.StatusBadGateway, "directory_sync_failed", err.Error())
		return
	}

	out := model.DirectorySyncResult{
		StartedAt: started, FinishedAt: time.Now().UTC(),
		ComputersSeen: len(result.Computers), UsersSeen: len(result.Users),
		GroupsSeen: len(result.Groups), Warnings: result.Warnings,
	}
	for _, computer := range result.Computers {
		created, err := a.store.UpsertDirectoryComputer(r.Context(), computer.Hostname, computer.FQDN,
			computer.OU, computer.Ring, computer.Tags)
		if err != nil {
			out.Warnings = append(out.Warnings, "computer "+computer.Hostname+": "+err.Error())
			continue
		}
		if created {
			out.ComputersMapped++
		}
	}
	for _, account := range result.Users {
		if account.Role == "" {
			continue
		}
		if err := a.store.MapUserFromDirectory(r.Context(), account.Email, account.DisplayName,
			account.DN, account.Role, account.Groups); err != nil {
			out.Warnings = append(out.Warnings, "user "+account.Email+": "+err.Error())
			continue
		}
		out.UsersMapped++
	}
	warning := ""
	if len(out.Warnings) > 0 {
		warning = strings.Join(out.Warnings, "; ")
	}
	_ = a.store.MarkDirectorySync(r.Context(), warning)
	actor, _ := a.actor(r)
	_ = a.store.RecordAudit(r.Context(), actor, "user", "integrations.directory_synced", "directory_integration", "",
		clientIP(r), map[string]any{"computers": out.ComputersSeen, "users": out.UsersSeen, "warnings": len(out.Warnings)})
	a.publish("directory.changed", map[string]any{"computers": out.ComputersSeen, "users": out.UsersSeen})
	writeJSON(w, http.StatusOK, out)
}

// readDirectoryProbe accepts an optional JSON body. An empty body means "use
// the saved integration", which keeps curl and older console builds working.
func readDirectoryProbe(r *http.Request) (*model.DirectoryProbe, error) {
	if r.Body == nil {
		return &model.DirectoryProbe{}, nil
	}
	probe := &model.DirectoryProbe{}
	err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(probe)
	if errors.Is(err, io.EOF) {
		return probe, nil
	}
	if err != nil {
		return nil, err
	}
	return probe, nil
}

// directoryConfig loads the saved, enabled integration for sync and sign-in.
func (a *API) directoryConfig(ctx context.Context) (*directory.Config, bool, error) {
	cfg, enabled, err := a.directoryConfigFor(ctx, nil)
	if err != nil || cfg == nil {
		return cfg, enabled, err
	}
	if !enabled {
		return nil, false, nil
	}
	return cfg, true, nil
}

// directoryConfigFor merges a saved integration, an optional probe body and
// the server's environment defaults. It does not require the integration to be
// enabled, so an operator can test 192.0.2.10 (or another host) before
// saving it. The sealed password is reused only when the probe leaves the
// password empty.
func (a *API) directoryConfigFor(ctx context.Context, probe *model.DirectoryProbe) (*directory.Config, bool, error) {
	cfg := &directory.Config{
		Host:              a.cfg.DirectoryHost,
		Port:              a.cfg.DirectoryPort,
		BaseDN:            a.cfg.DirectoryBaseDN,
		ComputerFilter:    directory.DefaultComputerFilter,
		UserFilter:        "(sAMAccountName=*)",
		UsernameAttribute: "sAMAccountName",
		Timeout:           10 * time.Second,
		OURingMappings:    []model.DirectoryMapping{},
		GroupRoleMappings: []model.GroupRoleMapping{},
	}
	if cfg.Host == "" {
		cfg.Host = "192.0.2.10"
	}
	if cfg.Port <= 0 {
		cfg.Port = directory.DefaultPort
	}

	enabled := false
	item, err := a.store.GetDirectoryIntegration(ctx)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, false, err
	}
	storedPassword := ""
	if err == nil && item != nil {
		enabled = item.Enabled
		cfg.Host = item.Host
		cfg.Port = item.Port
		cfg.UseTLS = item.UseTLS
		cfg.BindDN = item.BindDN
		cfg.BaseDN = item.BaseDN
		if strings.TrimSpace(item.UserFilter) != "" {
			cfg.UserFilter = item.UserFilter
		}
		if strings.TrimSpace(item.ComputerFilter) != "" {
			cfg.ComputerFilter = strings.TrimSpace(item.ComputerFilter)
		}
		if strings.TrimSpace(item.UsernameAttribute) != "" {
			cfg.UsernameAttribute = item.UsernameAttribute
		}
		cfg.CAPEM = item.TLSCAPEM
		if len(item.OURingMappings) > 0 {
			_ = json.Unmarshal(item.OURingMappings, &cfg.OURingMappings)
		}
		if len(item.GroupRoleMappings) > 0 {
			_ = json.Unmarshal(item.GroupRoleMappings, &cfg.GroupRoleMappings)
		}
		if item.SecretSet {
			if a.secrets == nil {
				return nil, false, errors.New("OPENPATCH_MASTER_KEY is required to decrypt the bind password")
			}
			encrypted, readErr := a.store.DirectoryBindPassword(ctx)
			if readErr != nil {
				return nil, false, readErr
			}
			storedPassword, err = a.secrets.Decrypt(encrypted)
			if err != nil {
				return nil, false, errors.New("the directory bind password could not be decrypted")
			}
		}
	}

	if probe != nil {
		if strings.TrimSpace(probe.Host) != "" {
			cfg.Host = strings.TrimSpace(probe.Host)
		}
		if probe.Port > 0 {
			cfg.Port = probe.Port
		}
		if probe.UseTLS != nil {
			cfg.UseTLS = *probe.UseTLS
		}
		// An empty field in a probe means "use the saved setting", never
		// "clear it". Clearing the bind DN while a sealed password exists
		// would silently turn discovery into an anonymous search, and a blank
		// base DN from an older client must not discard the saved context.
		// Changes are persisted through PUT /integrations/directory.
		if probe.BindDN != nil && strings.TrimSpace(*probe.BindDN) != "" {
			cfg.BindDN = strings.TrimSpace(*probe.BindDN)
		}
		if probe.BaseDN != nil && strings.TrimSpace(*probe.BaseDN) != "" {
			cfg.BaseDN = strings.TrimSpace(*probe.BaseDN)
		}
		if strings.TrimSpace(probe.ComputerFilter) != "" {
			cfg.ComputerFilter = strings.TrimSpace(probe.ComputerFilter)
		}
		if strings.TrimSpace(probe.UserFilter) != "" {
			cfg.UserFilter = strings.TrimSpace(probe.UserFilter)
		}
		if strings.TrimSpace(probe.UsernameAttribute) != "" {
			cfg.UsernameAttribute = strings.TrimSpace(probe.UsernameAttribute)
		}
		if strings.TrimSpace(probe.TLSCAPEM) != "" {
			cfg.CAPEM = probe.TLSCAPEM
		}
		if probe.BindPassword != "" {
			cfg.BindPassword = probe.BindPassword
		}
	}
	if cfg.BindPassword == "" {
		cfg.BindPassword = storedPassword
	}
	if strings.TrimSpace(cfg.Host) == "" {
		return nil, false, errors.New("directory host is required")
	}
	if cfg.Port <= 0 {
		if cfg.UseTLS {
			cfg.Port = directory.DefaultLDAPSPort
		} else {
			cfg.Port = directory.DefaultPort
		}
	}
	return cfg, enabled, nil
}
