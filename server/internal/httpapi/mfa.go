package httpapi

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/openpatch/server/internal/mfa"
	"github.com/openpatch/server/internal/model"
	"github.com/openpatch/server/internal/store"
)

const mfaChallengeTTL = 5 * time.Minute

// startMFAChallenge returns true when the account requires a second factor and
// the challenge response has been written. The session is only created after
// /auth/mfa/verify succeeds, so a stolen password alone never yields a token.
func (a *API) startMFAChallenge(w http.ResponseWriter, r *http.Request, user *model.User, via string) bool {
	state, err := a.store.MFAState(r.Context(), user.ID)
	if err != nil {
		a.log.Error("read mfa state", "error", err)
		writeError(w, http.StatusInternalServerError, "database_error", "could not read two-step sign-in state")
		return true
	}
	if !state.Enabled {
		return false
	}
	id, err := mfa.NewChallengeID()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "challenge_error", "could not start two-step sign-in")
		return true
	}
	expires, err := a.store.CreateMFAChallenge(r.Context(), id, user.ID, mfaChallengeTTL)
	if err != nil {
		a.log.Error("create mfa challenge", "error", err)
		writeError(w, http.StatusInternalServerError, "database_error", "could not start two-step sign-in")
		return true
	}
	a.store.CleanupMFAChallenges(r.Context())
	_ = a.store.RecordAudit(r.Context(), user.Email, "user", "auth.mfa_challenged", "user", user.ID,
		clientIP(r), map[string]any{"via": via})
	writeJSON(w, http.StatusOK, model.LoginResult{
		MfaRequired: true,
		Challenge:   id,
		ChallengeAt: expires,
		Via:         via,
		User:        *user,
	})
	return true
}

// verifyMFA completes a challenged sign-in with a TOTP or recovery code.
func (a *API) verifyMFA(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Challenge string `json:"challenge"`
		Code      string `json:"code"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	req.Challenge = strings.TrimSpace(req.Challenge)
	req.Code = strings.TrimSpace(req.Code)
	if req.Challenge == "" || req.Code == "" {
		writeError(w, http.StatusBadRequest, "missing_fields", "challenge and code are required")
		return
	}
	key := loginKey(clientIP(r), "mfa")
	if wait, limited := a.loginLimiter.blocked(key); limited {
		w.Header().Set("Retry-After", strings.TrimSpace(wait.String()))
		writeError(w, http.StatusTooManyRequests, "mfa_rate_limited",
			"too many incorrect verification attempts; wait a moment and try again")
		return
	}

	userID, _, attempts, consumed, err := a.store.MFAChallenge(r.Context(), req.Challenge)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusUnauthorized, "challenge_expired",
			"this sign-in attempt expired; enter your password again")
		return
	}
	if err != nil {
		a.log.Error("read mfa challenge", "error", err)
		writeError(w, http.StatusInternalServerError, "database_error", "could not read the sign-in challenge")
		return
	}
	if consumed || attempts >= 5 {
		writeError(w, http.StatusUnauthorized, "challenge_used",
			"this sign-in attempt was already used; start again")
		return
	}
	if a.secrets == nil {
		writeError(w, http.StatusConflict, "master_key_missing",
			"OPENPATCH_MASTER_KEY is not configured, so stored two-step secrets cannot be read")
		return
	}
	ciphertext, confirmed, err := a.store.MFASecret(r.Context(), userID)
	if err != nil || !confirmed {
		writeError(w, http.StatusUnauthorized, "mfa_unavailable",
			"two-step sign-in is no longer configured for this account")
		return
	}
	secret, err := a.secrets.Decrypt(ciphertext)
	if err != nil {
		a.log.Error("decrypt mfa secret", "error", err)
		writeError(w, http.StatusInternalServerError, "secret_error", "stored two-step secret could not be read")
		return
	}

	accepted := false
	if len(req.Code) == mfa.Digits {
		accepted = mfa.Verify(secret, req.Code, time.Now())
	} else {
		accepted, err = a.store.ConsumeRecoveryCode(r.Context(), userID, mfa.HashRecoveryCode(req.Code))
		if err != nil {
			a.log.Error("consume recovery code", "error", err)
			writeError(w, http.StatusInternalServerError, "database_error", "could not check the recovery code")
			return
		}
	}
	if !accepted {
		a.store.FailMFAChallenge(r.Context(), req.Challenge)
		a.loginLimiter.fail(key)
		writeError(w, http.StatusUnauthorized, "mfa_invalid",
			"that code was not accepted. Use the current six-digit code or an unused recovery code.")
		return
	}
	a.loginLimiter.reset(key)
	a.store.ConsumeMFAChallenge(r.Context(), req.Challenge)
	a.store.TouchMFA(r.Context(), userID)

	user, err := a.store.GetUserByID(r.Context(), userID)
	if err != nil || user.Disabled {
		writeError(w, http.StatusForbidden, "account_disabled", "this account is disabled")
		return
	}
	token, expires, err := a.store.CreateSession(r.Context(), user.ID, clientIP(r), r.UserAgent(), a.cfg.SessionTTL)
	if err != nil {
		a.log.Error("create session", "error", err)
		writeError(w, http.StatusInternalServerError, "session_error", "could not create a session")
		return
	}
	_ = a.store.RecordAudit(r.Context(), user.Email, "user", "auth.login", "user", user.ID,
		clientIP(r), map[string]any{"via": "mfa", "role": user.Role})
	writeJSON(w, http.StatusOK, model.LoginResult{
		Token: token, ExpiresAt: expires, User: *user, Role: user.Role, Via: "mfa",
	})
}

// mfaStatus describes the signed-in account's enrollment.
func (a *API) mfaStatus(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r)
	if p == nil || p.UserID == "" {
		writeJSON(w, http.StatusOK, map[string]any{
			"enabled": false, "can_enroll": false,
			"reason": "sign in with a user account to manage two-step sign-in; the shared admin token is a break-glass credential",
		})
		return
	}
	state, err := a.store.MFAState(r.Context(), p.UserID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "database_error", "could not read two-step sign-in state")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"enabled": state.Enabled, "pending": state.Pending,
		"confirmed_at": state.ConfirmedAt, "last_used_at": state.LastUsedAt,
		"recovery_codes_remaining": state.RecoveryCodesRemaining,
		"can_enroll":               a.secrets != nil,
		"reason": func() string {
			if a.secrets == nil {
				return "set OPENPATCH_MASTER_KEY on the server to encrypt authenticator secrets"
			}
			return ""
		}(),
	})
}

// enrollMFA creates a new unconfirmed TOTP secret for the signed-in user.
func (a *API) enrollMFA(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r)
	if p == nil || p.UserID == "" {
		writeError(w, http.StatusConflict, "requires_user",
			"sign in with a user account to enroll an authenticator; the admin token cannot hold a second factor")
		return
	}
	if a.secrets == nil {
		writeError(w, http.StatusConflict, "master_key_missing",
			"OPENPATCH_MASTER_KEY must be configured before authenticator secrets can be stored")
		return
	}
	secret, err := mfa.GenerateSecret()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "secret_error", "could not generate a secret")
		return
	}
	ciphertext, err := a.secrets.Encrypt(secret)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "secret_error", "could not seal the secret")
		return
	}
	if err := a.store.SaveMFAEnrollment(r.Context(), p.UserID, ciphertext); err != nil {
		writeError(w, http.StatusConflict, "already_enabled", err.Error())
		return
	}
	_ = a.store.RecordAudit(r.Context(), p.Email, "user", "auth.mfa_enroll_started", "user", p.UserID,
		clientIP(r), nil)
	writeJSON(w, http.StatusOK, map[string]any{
		"secret":      secret,
		"otpauth_url": mfa.OtpauthURL(p.Email, secret),
		"digits":      mfa.Digits,
		"period":      int(mfa.Period / time.Second),
		"issuer":      mfa.Issuer,
	})
}

// confirmMFA activates the enrollment after one valid code and returns the
// recovery codes exactly once.
func (a *API) confirmMFA(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r)
	if p == nil || p.UserID == "" {
		writeError(w, http.StatusConflict, "requires_user", "sign in with a user account first")
		return
	}
	if a.secrets == nil {
		writeError(w, http.StatusConflict, "master_key_missing", "OPENPATCH_MASTER_KEY must be configured")
		return
	}
	var req struct {
		Code string `json:"code"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	ciphertext, confirmed, err := a.store.MFASecret(r.Context(), p.UserID)
	if errors.Is(err, store.ErrNotFound) || confirmed {
		writeError(w, http.StatusConflict, "no_pending_enrollment", "start enrollment before confirming a code")
		return
	}
	secret, err := a.secrets.Decrypt(ciphertext)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "secret_error", "stored secret could not be read")
		return
	}
	if !mfa.Verify(secret, strings.TrimSpace(req.Code), time.Now()) {
		writeError(w, http.StatusUnauthorized, "mfa_invalid", "that code was not accepted; check the clock on this device and try again")
		return
	}
	if err := a.store.ConfirmMFA(r.Context(), p.UserID); err != nil {
		writeError(w, http.StatusConflict, "confirm_failed", "the enrollment could not be confirmed")
		return
	}
	codes, hashes, err := mfa.NewRecoveryCodes(10)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "recovery_error", "two-step sign-in is on, but recovery codes could not be generated")
		return
	}
	if err := a.store.ReplaceRecoveryCodes(r.Context(), p.UserID, hashes); err != nil {
		a.log.Error("store recovery codes", "error", err)
	}
	_ = a.store.RecordAudit(r.Context(), p.Email, "user", "auth.mfa_enabled", "user", p.UserID,
		clientIP(r), nil)
	writeJSON(w, http.StatusOK, map[string]any{
		"enabled":        true,
		"recovery_codes": codes,
		"notice":         "Store these codes somewhere safe. Each works once and they will not be shown again.",
	})
}

// disableMFA requires a current code (or recovery code), so a borrowed browser
// session cannot remove the second factor on its own.
func (a *API) disableMFA(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r)
	if p == nil || p.UserID == "" {
		writeError(w, http.StatusConflict, "requires_user", "sign in with a user account first")
		return
	}
	var req struct {
		Code string `json:"code"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if a.secrets == nil {
		writeError(w, http.StatusConflict, "master_key_missing", "OPENPATCH_MASTER_KEY must be configured")
		return
	}
	ciphertext, confirmed, err := a.store.MFASecret(r.Context(), p.UserID)
	if errors.Is(err, store.ErrNotFound) || !confirmed {
		writeJSON(w, http.StatusOK, map[string]any{"enabled": false})
		return
	}
	secret, err := a.secrets.Decrypt(ciphertext)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "secret_error", "stored secret could not be read")
		return
	}
	accepted := mfa.Verify(secret, strings.TrimSpace(req.Code), time.Now())
	if !accepted {
		accepted, _ = a.store.ConsumeRecoveryCode(r.Context(), p.UserID, mfa.HashRecoveryCode(req.Code))
	}
	if !accepted {
		writeError(w, http.StatusUnauthorized, "mfa_invalid", "enter a current authenticator code or an unused recovery code to turn this off")
		return
	}
	if err := a.store.DisableMFA(r.Context(), p.UserID); err != nil {
		writeError(w, http.StatusInternalServerError, "database_error", "could not disable two-step sign-in")
		return
	}
	_ = a.store.RecordAudit(r.Context(), p.Email, "user", "auth.mfa_disabled", "user", p.UserID,
		clientIP(r), nil)
	writeJSON(w, http.StatusOK, map[string]any{"enabled": false})
}
