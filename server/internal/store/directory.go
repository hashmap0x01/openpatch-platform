package store

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"github.com/jackc/pgx/v5"
)

// DirectoryBindPassword returns the encrypted bind password. The API layer
// decrypts it with the AES-256-GCM box; this package never sees plaintext.
func (s *Store) DirectoryBindPassword(ctx context.Context) (string, error) {
	var encrypted string
	err := s.pool.QueryRow(ctx, `
		SELECT COALESCE(encrypted_bind_password,'') FROM directory_integrations
		ORDER BY created_at LIMIT 1`).Scan(&encrypted)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrNotFound
	}
	return encrypted, err
}

func (s *Store) MarkDirectorySync(ctx context.Context, syncErr string) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE directory_integrations SET
			last_sync_at = now(),
			last_error = $1
		WHERE id = (SELECT id FROM directory_integrations ORDER BY created_at LIMIT 1)`,
		truncate(syncErr, 500))
	return err
}

func mergeTags(existing []string, extra []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(existing)+len(extra))
	for _, tag := range append(existing, extra...) {
		tag = strings.TrimSpace(tag)
		if tag == "" || seen[strings.ToLower(tag)] {
			continue
		}
		seen[strings.ToLower(tag)] = true
		out = append(out, tag)
	}
	return out
}

// UpsertDirectoryComputer imports a discovered AD computer or refreshes the
// directory context of a node that already enrolled.
func (s *Store) UpsertDirectoryComputer(ctx context.Context, hostname, fqdn, ou, ring string, tags []string) (bool, error) {
	hostname = strings.TrimSpace(hostname)
	fqdn = strings.TrimSpace(fqdn)
	if hostname == "" && fqdn == "" {
		return false, nil
	}
	if hostname == "" {
		hostname = strings.Split(fqdn, ".")[0]
	}
	// Mappings may use a ring id ("canary") or a display name ("Canary").
	// Resolve to the stored id so ring counters and rollouts see the node.
	ring = s.resolveRingID(ctx, ring)
	var id string
	var existingTags []byte
	err := s.pool.QueryRow(ctx, `
		SELECT id::text, tags FROM nodes
		WHERE lower(hostname) = lower($1) OR ($2 <> '' AND lower(COALESCE(fqdn,'')) = lower($2))
		LIMIT 1`, hostname, fqdn).Scan(&id, &existingTags)
	created := false
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		created = true
		payload, _ := json.Marshal(tags)
		err = s.pool.QueryRow(ctx, `
			INSERT INTO nodes (hostname, fqdn, ad_ou, ring_id, tags, status, os_type)
			VALUES ($1, NULLIF($2,''), NULLIF($3,''), NULLIF($4,''), $5::jsonb, 'offline', 'unknown')
			RETURNING id::text`, hostname, fqdn, ou, ring, string(payload)).Scan(&id)
	case err != nil:
		return false, err
	default:
		var current []string
		_ = json.Unmarshal(existingTags, &current)
		merged := mergeTags(current, tags)
		payload, _ := json.Marshal(merged)
		_, err = s.pool.Exec(ctx, `
			UPDATE nodes SET
				ad_ou = COALESCE(NULLIF($2,''), ad_ou),
				ring_id = COALESCE(NULLIF($3,''), ring_id),
				fqdn = COALESCE(NULLIF($4,''), fqdn),
				tags = $5::jsonb
			WHERE id::text = $1`, id, ou, ring, fqdn, string(payload))
	}
	return created, err
}

// resolveRingID maps a configured ring label to patch_rings.id. Unknown values
// are dropped rather than written as a dangling text id.
func (s *Store) resolveRingID(ctx context.Context, ring string) string {
	ring = strings.TrimSpace(ring)
	if ring == "" {
		return ""
	}
	var id string
	err := s.pool.QueryRow(ctx, `
		SELECT id FROM patch_rings
		WHERE id = $1 OR lower(name) = lower($1)
		LIMIT 1`, ring).Scan(&id)
	if err != nil {
		return ""
	}
	return id
}

// MapUserFromDirectory applies a group-to-role mapping to a synced account.
// Accounts without a mapping are not created, so sync cannot accidentally
// grant admin access.
func (s *Store) MapUserFromDirectory(ctx context.Context, email, display, dn, role string, groups []string) error {
	if strings.TrimSpace(role) == "" {
		return nil
	}
	_, err := s.UpsertDirectoryUser(ctx, email, display, dn, role, groups)
	return err
}

// NodeDirectoryTags is a small read helper used by tests and the admin API.
func (s *Store) NodeDirectoryTags(ctx context.Context, nodeID string) (string, string, []string, error) {
	var ou, ring string
	var raw []byte
	err := s.pool.QueryRow(ctx, `
		SELECT COALESCE(ad_ou,''), COALESCE(ring_id,''), tags FROM nodes WHERE id::text = $1`,
		nodeID).Scan(&ou, &ring, &raw)
	if err != nil {
		return "", "", nil, err
	}
	var tags []string
	_ = json.Unmarshal(raw, &tags)
	return ou, ring, tags, nil
}
