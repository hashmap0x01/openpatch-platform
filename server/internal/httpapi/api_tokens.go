package httpapi

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/openpatch/server/internal/model"
	"github.com/openpatch/server/internal/store"
)

// ---------------------------------------------------------------------------
// Scoped API tokens (roadmap T0.4)
// ---------------------------------------------------------------------------

const maxAPITokenDays = 730

func (a *API) createAPIToken(w http.ResponseWriter, r *http.Request) {
	var req model.CreateAPITokenRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	req.Scope = strings.TrimSpace(req.Scope)
	if req.Name == "" {
		writeError(w, http.StatusBadRequest, "missing_fields", "name is required")
		return
	}
	if len(req.Name) > 120 {
		writeError(w, http.StatusBadRequest, "invalid_fields", "name must be 120 characters or fewer")
		return
	}
	if _, ok := model.APITokenScopeRole(req.Scope); !ok {
		writeError(w, http.StatusBadRequest, "invalid_scope",
			"scope must be "+strings.Join(model.APITokenScopeNames(), " or "))
		return
	}
	if req.ExpiresInDays < 0 || req.ExpiresInDays > maxAPITokenDays {
		writeError(w, http.StatusBadRequest, "invalid_expiry",
			"expires_in_days must be between 1 and 730, or 0 for a token that does not expire")
		return
	}
	var expiresAt *time.Time
	if req.ExpiresInDays > 0 {
		value := time.Now().Add(time.Duration(req.ExpiresInDays) * 24 * time.Hour)
		expiresAt = &value
	}

	actor, _ := a.actor(r)
	issued, err := a.store.CreateAPIToken(r.Context(), req.Name, req.Scope, actor, expiresAt)
	if err != nil {
		a.log.Error("create API token", "error", err)
		writeError(w, http.StatusInternalServerError, "database_error", "could not create API token")
		return
	}
	_ = a.store.RecordAudit(r.Context(), actor, "user", "api_token.created", "api_token", issued.ID,
		clientIP(r), map[string]any{
			"name": issued.Name, "scope": issued.Scope,
			"token_prefix": issued.TokenPrefix, "expires_at": issued.ExpiresAt,
		})
	a.publish("api_tokens.changed", map[string]any{"token_id": issued.ID, "action": "created"})
	writeJSON(w, http.StatusCreated, issued)
}

func (a *API) listAPITokens(w http.ResponseWriter, r *http.Request) {
	tokens, err := a.store.ListAPITokens(r.Context(), queryInt(r, "limit", 100))
	if err != nil {
		a.log.Error("list API tokens", "error", err)
		writeError(w, http.StatusInternalServerError, "database_error", "could not list API tokens")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"api_tokens": tokens,
		"total":      len(tokens),
		"scopes":     model.APITokenScopeNames(),
	})
}

func (a *API) revokeAPIToken(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	actor, _ := a.actor(r)
	if err := a.store.RevokeAPIToken(r.Context(), id, actor); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "API token not found")
			return
		}
		a.log.Error("revoke API token", "error", err)
		writeError(w, http.StatusInternalServerError, "database_error", "could not revoke API token")
		return
	}
	_ = a.store.RecordAudit(r.Context(), actor, "user", "api_token.revoked", "api_token", id, clientIP(r), nil)
	a.publish("api_tokens.changed", map[string]any{"token_id": id, "action": "revoked"})
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "revoked": true})
}
