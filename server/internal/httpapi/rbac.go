package httpapi

import (
	"context"
	"crypto/subtle"
	"errors"
	"net/http"
	"strings"

	"github.com/openpatch/server/internal/model"
	"github.com/openpatch/server/internal/store"
)

// Principal is the authenticated caller for an admin request. The API token
// path keeps working for automation, while browser/desktop operators sign in
// and receive a short-lived session bound to their role.
type Principal struct {
	UserID      string
	Email       string
	Role        string
	Via         string
	SessionID   string
	Permissions []string
}

type principalKey struct{}

func withPrincipal(r *http.Request, p *Principal) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), principalKey{}, p))
}

func principalFrom(r *http.Request) *Principal {
	if p, ok := r.Context().Value(principalKey{}).(*Principal); ok {
		return p
	}
	return nil
}

// actor returns a stable identifier for audit rows.
func (a *API) actor(r *http.Request) (string, string) {
	if p := principalFrom(r); p != nil {
		if p.Email != "" {
			return p.Email, "user"
		}
		return p.Role, "user"
	}
	return "admin", "user"
}

// requireAdmin keeps its historical meaning: full administrative access. It is
// now implemented on top of requirePerm so there is one authorizer.
func (a *API) requireAdmin(next http.Handler) http.Handler {
	return a.requirePerm("*", next)
}

// requirePerm resolves the caller and checks a single permission. The wildcard
// permission on super_admin matches everything. When no admin token is
// configured and no users exist, the server keeps the original local
// development behaviour of accepting unauthenticated local requests.
func (a *API) requirePerm(permission string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, status, message := a.resolvePrincipal(r)
		if status != 0 {
			writeError(w, status, "unauthorized", message)
			return
		}
		if !allowed(p, permission) {
			writeError(w, http.StatusForbidden, "forbidden",
				"role "+p.Role+" cannot perform "+permission)
			return
		}
		next.ServeHTTP(w, withPrincipal(r, p))
	})
}

func allowed(p *Principal, permission string) bool {
	if permission == "" {
		return true // authentication is enough; used by /auth/me and logout
	}
	for _, granted := range p.Permissions {
		if granted == "*" || granted == permission {
			return true
		}
	}
	return false
}

func (a *API) resolvePrincipal(r *http.Request) (*Principal, int, string) {
	presented := bearerToken(r)
	headerToken := strings.TrimSpace(r.Header.Get("X-Admin-Token"))
	if headerToken != "" {
		if a.cfg.AdminToken == "" || subtle.ConstantTimeCompare([]byte(headerToken), []byte(a.cfg.AdminToken)) == 1 {
			presented = headerToken
		} else {
			return nil, http.StatusUnauthorized, "a valid admin token is required"
		}
	}

	if a.cfg.AdminToken != "" && presented != "" &&
		subtle.ConstantTimeCompare([]byte(presented), []byte(a.cfg.AdminToken)) == 1 {
		return &Principal{Role: "super_admin", Via: "admin_token", Permissions: []string{"*"}}, 0, ""
	}

	if strings.HasPrefix(presented, "op_sess_") {
		user, sessionID, err := a.store.SessionUser(r.Context(), presented)
		if err != nil {
			if errors.Is(err, store.ErrInvalidCredentials) {
				return nil, http.StatusUnauthorized, "session is invalid or has expired"
			}
			a.log.Error("resolve session", "error", err)
			return nil, http.StatusInternalServerError, "could not verify the session"
		}
		return a.principalFor(r, user, "session", sessionID)
	}

	if presented == "" && a.cfg.AdminToken == "" {
		// Development default: no token configured means the local console is
		// trusted. Operators should always set OPENPATCH_ADMIN_TOKEN or create
		// a user account before exposing the server.
		count, err := a.store.CountUsers(r.Context())
		if err == nil && count == 0 {
			return &Principal{Role: "super_admin", Via: "local_dev", Permissions: []string{"*"}}, 0, ""
		}
	}

	if presented == "" {
		return nil, http.StatusUnauthorized, "sign in or provide an admin token"
	}
	return nil, http.StatusUnauthorized, "a valid admin token or session is required"
}

func (a *API) principalFor(r *http.Request, user *model.User, via, sessionID string) (*Principal, int, string) {
	permissions, err := a.store.RolePermissions(r.Context(), user.Role)
	if err != nil {
		if errors.Is(err, store.ErrRoleUnknown) {
			return nil, http.StatusForbidden, "this account has no valid role"
		}
		a.log.Error("load role permissions", "error", err)
		return nil, http.StatusInternalServerError, "could not load role permissions"
	}
	return &Principal{
		UserID:      user.ID,
		Email:       user.Email,
		Role:        user.Role,
		Via:         via,
		SessionID:   sessionID,
		Permissions: permissions,
	}, 0, ""
}
