package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"golang.org/x/crypto/bcrypt"

	"github.com/openpatch/server/internal/model"
)

var (
	ErrInvalidCredentials = errors.New("email or password is incorrect")
	ErrUserDisabled       = errors.New("this account is disabled")
	ErrRoleUnknown        = errors.New("unknown role")
)

const bcryptCost = 12

func HashPassword(password string) (string, error) {
	if len(password) < 10 {
		return "", errors.New("password must be at least 10 characters")
	}
	if len(password) > 256 {
		return "", errors.New("password is too long")
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcryptCost)
	if err != nil {
		return "", err
	}
	return string(hash), nil
}

// EnsureBootstrapAdmin creates the first super_admin when both bootstrap
// variables are configured. It never overwrites an existing account.
func (s *Store) EnsureBootstrapAdmin(ctx context.Context, email, displayName, password string) (bool, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	if email == "" || password == "" {
		return false, nil
	}
	hash, err := HashPassword(password)
	if err != nil {
		return false, err
	}
	if displayName == "" {
		displayName = email
	}
	tag, err := s.pool.Exec(ctx, `
		INSERT INTO users (email, display_name, password_hash, role, source, password_changed_at)
		VALUES ($1, $2, $3, 'super_admin', 'local', now())
		ON CONFLICT (email) DO NOTHING`, email, displayName, hash)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}

func (s *Store) AuthenticateLocal(ctx context.Context, email, password string) (*model.User, error) {
	user, hash, err := s.userWithHash(ctx, email)
	if err != nil {
		return nil, err
	}
	if user.Disabled {
		return nil, ErrUserDisabled
	}
	if hash == "" {
		// LDAP-only account: refuse a local password even when one was typed.
		return nil, ErrInvalidCredentials
	}
	if bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) != nil {
		return nil, ErrInvalidCredentials
	}
	return user, nil
}

func (s *Store) userWithHash(ctx context.Context, email string) (*model.User, string, error) {
	var u model.User
	var hash *string
	var groups []byte
	err := s.pool.QueryRow(ctx, `
		SELECT id::text, email, display_name, COALESCE(password_hash,''), role, source,
		       COALESCE(ldap_dn,''), ldap_groups, disabled, last_login_at, created_at
		FROM users WHERE lower(email) = lower($1)`,
		strings.TrimSpace(email)).Scan(&u.ID, &u.Email, &u.DisplayName, &hash, &u.Role, &u.Source,
		&u.LDAPDN, &groups, &u.Disabled, &u.LastLoginAt, &u.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, "", ErrInvalidCredentials
	}
	if err != nil {
		return nil, "", err
	}
	u.PasswordSet = hash != nil && *hash != ""
	u.LDAPGroups = jsonOrEmpty(groups)
	if hash != nil {
		return &u, *hash, nil
	}
	return &u, "", nil
}

func (s *Store) GetUserByEmail(ctx context.Context, email string) (*model.User, error) {
	user, _, err := s.userWithHash(ctx, email)
	if err != nil {
		if errors.Is(err, ErrInvalidCredentials) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return user, nil
}

func (s *Store) GetUserByID(ctx context.Context, id string) (*model.User, error) {
	var u model.User
	var hash *string
	var groups []byte
	err := s.pool.QueryRow(ctx, `
		SELECT id::text, email, display_name, COALESCE(password_hash,''), role, source,
		       COALESCE(ldap_dn,''), ldap_groups, disabled, last_login_at, created_at
		FROM users WHERE id::text = $1`, id).Scan(&u.ID, &u.Email, &u.DisplayName, &hash, &u.Role,
		&u.Source, &u.LDAPDN, &groups, &u.Disabled, &u.LastLoginAt, &u.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	u.PasswordSet = hash != nil && *hash != ""
	u.LDAPGroups = jsonOrEmpty(groups)
	return &u, nil
}

func (s *Store) CountUsers(ctx context.Context) (int, error) {
	var count int
	err := s.pool.QueryRow(ctx, `SELECT count(*)::int FROM users`).Scan(&count)
	return count, err
}

func (s *Store) ListUsers(ctx context.Context) ([]model.User, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id::text, email, display_name, role, source, COALESCE(ldap_dn,''),
		       ldap_groups, disabled, (password_hash IS NOT NULL), last_login_at, created_at
		FROM users ORDER BY created_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	users := []model.User{}
	for rows.Next() {
		var u model.User
		var groups []byte
		if err := rows.Scan(&u.ID, &u.Email, &u.DisplayName, &u.Role, &u.Source, &u.LDAPDN,
			&groups, &u.Disabled, &u.PasswordSet, &u.LastLoginAt, &u.CreatedAt); err != nil {
			return nil, err
		}
		u.LDAPGroups = jsonOrEmpty(groups)
		users = append(users, u)
	}
	return users, rows.Err()
}

func (s *Store) ListRoles(ctx context.Context) ([]model.Role, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT r.name, r.description, r.permissions,
		       (SELECT count(*)::int FROM users u WHERE u.role = r.name)
		FROM roles r ORDER BY CASE r.name
			WHEN 'super_admin' THEN 1 WHEN 'patch_operator' THEN 2 ELSE 3 END`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	roles := []model.Role{}
	for rows.Next() {
		var r model.Role
		var permissions []byte
		if err := rows.Scan(&r.Name, &r.Description, &permissions, &r.UserCount); err != nil {
			return nil, err
		}
		r.Permissions = jsonOrEmpty(permissions)
		roles = append(roles, r)
	}
	return roles, rows.Err()
}

func (s *Store) RolePermissions(ctx context.Context, role string) ([]string, error) {
	var raw []byte
	err := s.pool.QueryRow(ctx, `SELECT permissions FROM roles WHERE name = $1`, role).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrRoleUnknown
	}
	if err != nil {
		return nil, err
	}
	var permissions []string
	if err := json.Unmarshal(raw, &permissions); err != nil {
		return nil, err
	}
	return permissions, nil
}

func (s *Store) CreateUser(ctx context.Context, req model.CreateUserRequest) (*model.User, error) {
	email := strings.ToLower(strings.TrimSpace(req.Email))
	if email == "" {
		return nil, errors.New("email is required")
	}
	hash, err := HashPassword(req.Password)
	if err != nil {
		return nil, err
	}
	var id string
	err = s.pool.QueryRow(ctx, `
		INSERT INTO users (email, display_name, password_hash, role, source, password_changed_at)
		VALUES ($1, $2, $3, $4, 'local', now())
		RETURNING id::text`, email, strings.TrimSpace(req.DisplayName), hash, req.Role).Scan(&id)
	if err != nil {
		return nil, err
	}
	return s.GetUserByID(ctx, id)
}

func (s *Store) UpdateUser(ctx context.Context, id string, req model.UpdateUserRequest) (*model.User, error) {
	if req.Role != "" {
		if _, err := s.RolePermissions(ctx, req.Role); err != nil {
			return nil, err
		}
	}
	var hash *string
	if req.Password != "" {
		value, err := HashPassword(req.Password)
		if err != nil {
			return nil, err
		}
		hash = &value
	}
	tag, err := s.pool.Exec(ctx, `
		UPDATE users SET
			role = CASE WHEN $2 = '' THEN role ELSE $2 END,
			disabled = COALESCE($3, disabled),
			password_hash = COALESCE($4, password_hash),
			password_changed_at = CASE WHEN $4 IS NULL THEN password_changed_at ELSE now() END
		WHERE id::text = $1`, id, req.Role, req.Disabled, hash)
	if err != nil {
		return nil, err
	}
	if tag.RowsAffected() == 0 {
		return nil, ErrNotFound
	}
	if hash != nil {
		_, _ = s.pool.Exec(ctx, `UPDATE user_sessions SET revoked_at = now() WHERE user_id::text = $1 AND revoked_at IS NULL`, id)
	}
	return s.GetUserByID(ctx, id)
}

// ---------------------------------------------------------------------------
// Sessions
// ---------------------------------------------------------------------------

func hashSessionToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func (s *Store) CreateSession(ctx context.Context, userID, ip, userAgent string, ttl time.Duration) (string, time.Time, error) {
	if ttl <= 0 {
		ttl = 12 * time.Hour
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", time.Time{}, err
	}
	token := "op_sess_" + base64.RawURLEncoding.EncodeToString(raw)
	expires := time.Now().Add(ttl)
	_, err := s.pool.Exec(ctx, `
		INSERT INTO user_sessions (user_id, token_hash, ip_address, user_agent, expires_at)
		VALUES ($1::uuid, $2, NULLIF($3,''), NULLIF($4,''), $5)`,
		userID, hashSessionToken(token), ip, truncate(userAgent, 300), expires)
	if err != nil {
		return "", time.Time{}, err
	}
	_, _ = s.pool.Exec(ctx, `UPDATE users SET last_login_at = now() WHERE id::text = $1`, userID)
	return token, expires, nil
}

// SessionUser resolves a bearer token to an active user. Expired, revoked and
// disabled accounts are rejected.
func (s *Store) SessionUser(ctx context.Context, token string) (*model.User, string, error) {
	var u model.User
	var sessionID string
	var groups []byte
	var hash string
	err := s.pool.QueryRow(ctx, `
		UPDATE user_sessions s SET last_seen_at = now()
		FROM users u
		WHERE s.token_hash = $1 AND u.id = s.user_id
		  AND s.revoked_at IS NULL AND s.expires_at > now() AND NOT u.disabled
		RETURNING s.id::text, u.id::text, u.email, u.display_name, u.role, u.source,
		          COALESCE(u.ldap_dn,''), u.ldap_groups, COALESCE(u.password_hash,''),
		          u.last_login_at, u.created_at`,
		hashSessionToken(token)).Scan(&sessionID, &u.ID, &u.Email, &u.DisplayName, &u.Role,
		&u.Source, &u.LDAPDN, &groups, &hash, &u.LastLoginAt, &u.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, "", ErrInvalidCredentials
	}
	if err != nil {
		return nil, "", err
	}
	u.LDAPGroups = jsonOrEmpty(groups)
	u.PasswordSet = hash != ""
	return &u, sessionID, nil
}

func (s *Store) RevokeSession(ctx context.Context, token string) error {
	tag, err := s.pool.Exec(ctx, `UPDATE user_sessions SET revoked_at = now()
		WHERE token_hash = $1 AND revoked_at IS NULL`, hashSessionToken(token))
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) RevokeUserSessions(ctx context.Context, userID string) error {
	_, err := s.pool.Exec(ctx, `UPDATE user_sessions SET revoked_at = now()
		WHERE user_id::text = $1 AND revoked_at IS NULL`, userID)
	return err
}

func (s *Store) ListUserSessions(ctx context.Context, userID, currentID string) ([]model.SessionInfo, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id::text, COALESCE(ip_address,''), created_at, last_seen_at, expires_at
		FROM user_sessions
		WHERE user_id::text = $1 AND revoked_at IS NULL AND expires_at > now()
		ORDER BY last_seen_at DESC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.SessionInfo{}
	for rows.Next() {
		var item model.SessionInfo
		if err := rows.Scan(&item.ID, &item.IPAddress, &item.CreatedAt, &item.LastSeenAt, &item.ExpiresAt); err != nil {
			return nil, err
		}
		item.Current = item.ID == currentID
		out = append(out, item)
	}
	return out, rows.Err()
}

// UpsertDirectoryUser stores a user authenticated by LDAP. Existing local
// passwords are left untouched, while role and group membership follow the
// directory.
func (s *Store) UpsertDirectoryUser(ctx context.Context, email, displayName, dn, role string, groups []string) (*model.User, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	encoded, _ := json.Marshal(groups)
	var id string
	err := s.pool.QueryRow(ctx, `
		INSERT INTO users (email, display_name, role, source, ldap_dn, ldap_groups, external_id)
		VALUES ($1, $2, $3, 'ldap', $4, $5::jsonb, $4)
		ON CONFLICT (email) DO UPDATE SET
			display_name = EXCLUDED.display_name,
			role = EXCLUDED.role,
			ldap_dn = EXCLUDED.ldap_dn,
			ldap_groups = EXCLUDED.ldap_groups,
			source = 'ldap',
			external_id = EXCLUDED.external_id,
			last_login_at = now()
		RETURNING id::text`,
		email, displayName, role, dn, string(encoded)).Scan(&id)
	if err != nil {
		return nil, fmt.Errorf("upsert directory user: %w", err)
	}
	return s.GetUserByID(ctx, id)
}
