package store

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/openpatch/server/internal/model"
)

// Hypervisor adapter errors mapped to HTTP 409 by the handler.
var (
	ErrHypervisorNotConfigured = errors.New("no enabled hypervisor adapter is configured")
	ErrHostRebootNotContainer  = errors.New("this endpoint is not a container; use the normal agent reboot")
	ErrHostRebootNotMapped     = errors.New("this endpoint is not mapped to a hypervisor guest; run Discover in the Proxmox integration")
)

// HypervisorCredentials is the internal record used only to build an adapter
// client. EncryptedTokenSecret stays sealed until the API decrypts it in memory.
type HypervisorCredentials struct {
	Provider             string
	BaseURL              string
	TokenID              string
	EncryptedTokenSecret string
	TLSCAPEM             string
	TLSInsecure          bool
	Enabled              bool
}

// HostRebootTarget is the validated node + hypervisor mapping for an operator
// host-side restart request.
type HostRebootTarget struct {
	NodeID         string
	Hostname       string
	OSType         string
	Virtualization string
	PendingReboot  bool
	RingID         string
	Policy         string
	Link           model.HypervisorLink
}

func (s *Store) GetHypervisorIntegration(ctx context.Context, provider string) (*model.HypervisorIntegration, error) {
	var item model.HypervisorIntegration
	err := s.pool.QueryRow(ctx, `
		SELECT id::text, provider, base_url, token_id, (encrypted_token_secret <> ''),
		       tls_ca_pem, tls_insecure, enabled, last_tested_at, last_test_ok,
		       last_test_error, updated_at
		FROM hypervisor_connections WHERE provider = $1`, provider).Scan(
		&item.ID, &item.Provider, &item.BaseURL, &item.TokenID, &item.SecretSet,
		&item.TLSCAPEM, &item.TLSInsecure, &item.Enabled, &item.LastTestedAt,
		&item.LastTestOK, &item.LastTestError, &item.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &item, nil
}

func (s *Store) GetHypervisorCredentials(ctx context.Context, provider string) (*HypervisorCredentials, error) {
	var item HypervisorCredentials
	err := s.pool.QueryRow(ctx, `
		SELECT provider, base_url, token_id, encrypted_token_secret,
		       tls_ca_pem, tls_insecure, enabled
		FROM hypervisor_connections WHERE provider = $1`, provider).Scan(
		&item.Provider, &item.BaseURL, &item.TokenID, &item.EncryptedTokenSecret,
		&item.TLSCAPEM, &item.TLSInsecure, &item.Enabled)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &item, nil
}

func (s *Store) SaveHypervisorIntegration(ctx context.Context, provider string, update model.ProxmoxUpdate, encryptedSecret, actor string) (*model.HypervisorIntegration, error) {
	existing, err := s.GetHypervisorIntegration(ctx, provider)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return nil, err
	}
	update.BaseURL = strings.TrimSpace(update.BaseURL)
	update.TokenID = strings.TrimSpace(update.TokenID)
	if update.TokenID == "" && existing != nil {
		update.TokenID = existing.TokenID
	}
	if strings.TrimSpace(update.TLSCAPEM) == "" && existing != nil && strings.TrimSpace(update.BaseURL) == strings.TrimSpace(existing.BaseURL) {
		update.TLSCAPEM = existing.TLSCAPEM
	}
	if actor == "" {
		actor = "system"
	}
	_, err = s.pool.Exec(ctx, `
		INSERT INTO hypervisor_connections (
			provider, base_url, token_id, encrypted_token_secret, tls_ca_pem,
			tls_insecure, enabled, updated_by, updated_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, now())
		ON CONFLICT (provider) DO UPDATE SET
			base_url = EXCLUDED.base_url,
			token_id = EXCLUDED.token_id,
			encrypted_token_secret = CASE WHEN $4 = '' THEN hypervisor_connections.encrypted_token_secret ELSE $4 END,
			tls_ca_pem = EXCLUDED.tls_ca_pem,
			tls_insecure = EXCLUDED.tls_insecure,
			enabled = EXCLUDED.enabled,
			updated_by = EXCLUDED.updated_by,
			updated_at = now()`,
		provider, update.BaseURL, update.TokenID, encryptedSecret, update.TLSCAPEM,
		update.TLSInsecure, update.Enabled, actor)
	if err != nil {
		return nil, err
	}
	return s.GetHypervisorIntegration(ctx, provider)
}

func (s *Store) UpdateHypervisorTestResult(ctx context.Context, provider string, ok bool, errMsg string) error {
	if len(errMsg) > 500 {
		errMsg = errMsg[:500]
	}
	_, err := s.pool.Exec(ctx, `
		UPDATE hypervisor_connections
		SET last_tested_at = now(), last_test_ok = $2, last_test_error = $3, updated_at = now()
		WHERE provider = $1`, provider, ok, errMsg)
	return err
}

// ReplaceHypervisorLinks replaces the provider's endpoint mappings with the
// latest discovery result in one transaction.
func (s *Store) ReplaceHypervisorLinks(ctx context.Context, provider string, links []model.HypervisorLink) (int, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `DELETE FROM node_hypervisor_links WHERE provider = $1`, provider); err != nil {
		return 0, err
	}
	inserted := 0
	seenGuest := map[string]struct{}{}
	for _, link := range links {
		if link.NodeID == "" || link.HostNode == "" || link.VMID <= 0 {
			continue
		}
		if link.GuestType != "lxc" && link.GuestType != "qemu" {
			continue
		}
		key := link.GuestType + ":" + link.HostNode + ":" + itoa(link.VMID)
		if _, exists := seenGuest[key]; exists {
			continue
		}
		seenGuest[key] = struct{}{}
		if link.MatchedBy == "" {
			link.MatchedBy = "mac"
		}
		if link.Provider == "" {
			link.Provider = provider
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO node_hypervisor_links (
				node_id, provider, host_node, guest_type, vmid, guest_name,
				matched_by, mac_address, last_seen_at, updated_at
			) VALUES ($1::uuid, $2, $3, $4, $5, $6, $7, $8, now(), now())
			ON CONFLICT (node_id) DO UPDATE SET
				provider = EXCLUDED.provider,
				host_node = EXCLUDED.host_node,
				guest_type = EXCLUDED.guest_type,
				vmid = EXCLUDED.vmid,
				guest_name = EXCLUDED.guest_name,
				matched_by = EXCLUDED.matched_by,
				mac_address = EXCLUDED.mac_address,
				last_seen_at = now(),
				updated_at = now()`,
			link.NodeID, provider, link.HostNode, link.GuestType, link.VMID,
			link.GuestName, link.MatchedBy, link.MACAddress); err != nil {
			return 0, err
		}
		inserted++
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, err
	}
	return inserted, nil
}

func (s *Store) ListHypervisorLinks(ctx context.Context, provider string) ([]model.HypervisorLink, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT l.node_id::text, n.hostname, l.provider, l.host_node, l.guest_type,
		       l.vmid, l.guest_name, l.matched_by, l.mac_address, l.last_seen_at
		FROM node_hypervisor_links l JOIN nodes n ON n.id = l.node_id
		WHERE l.provider = $1
		ORDER BY n.hostname`, provider)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	links := []model.HypervisorLink{}
	for rows.Next() {
		var link model.HypervisorLink
		if err := rows.Scan(&link.NodeID, &link.Hostname, &link.Provider, &link.HostNode,
			&link.GuestType, &link.VMID, &link.GuestName, &link.MatchedBy, &link.MACAddress,
			&link.LastSeenAt); err != nil {
			return nil, err
		}
		links = append(links, link)
	}
	return links, rows.Err()
}

// GetHostRebootTarget loads and validates the node, ring policy and hypervisor
// mapping for a host-side restart. Every check returns a typed error so the
// handler can explain exactly why the request was refused.
func (s *Store) GetHostRebootTarget(ctx context.Context, nodeID string) (*HostRebootTarget, error) {
	var target HostRebootTarget
	var linkProvider, hostNode, guestType, guestName, matchedBy, macAddress string
	var vmid int
	var lastSeen *time.Time
	err := s.pool.QueryRow(ctx, `
		SELECT n.id::text, n.hostname, n.os_type, COALESCE(n.virtualization, ''),
		       n.pending_reboot, COALESCE(n.ring_id, ''), COALESCE(r.reboot_policy, ''),
		       COALESCE(l.provider, ''), COALESCE(l.host_node, ''), COALESCE(l.guest_type, ''),
		       COALESCE(l.vmid, 0), COALESCE(l.guest_name, ''), COALESCE(l.matched_by, ''),
		       COALESCE(l.mac_address, ''), l.last_seen_at
		FROM nodes n
		LEFT JOIN patch_rings r ON r.id = n.ring_id
		LEFT JOIN node_hypervisor_links l ON l.node_id = n.id AND l.provider = 'proxmox'
		WHERE n.id::text = $1`, nodeID).Scan(
		&target.NodeID, &target.Hostname, &target.OSType, &target.Virtualization,
		&target.PendingReboot, &target.RingID, &target.Policy,
		&linkProvider, &hostNode, &guestType, &vmid, &guestName, &matchedBy, &macAddress, &lastSeen)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if strings.EqualFold(target.OSType, "android") || strings.EqualFold(target.OSType, "unknown") {
		return nil, ErrRebootUnsupported
	}
	if !target.PendingReboot {
		return nil, ErrRebootNotRequired
	}
	if !IsContainerVirtualization(target.Virtualization) {
		return nil, ErrHostRebootNotContainer
	}
	if target.Policy == "never" {
		return nil, ErrRebootPolicyNever
	}
	if linkProvider == "" || hostNode == "" || (guestType != "lxc" && guestType != "qemu") || vmid <= 0 {
		return nil, ErrHostRebootNotMapped
	}
	target.Link = model.HypervisorLink{
		NodeID: target.NodeID, Hostname: target.Hostname, Provider: linkProvider,
		HostNode: hostNode, GuestType: guestType, VMID: vmid, GuestName: guestName,
		MatchedBy: matchedBy, MACAddress: macAddress,
	}
	if lastSeen != nil {
		target.Link.LastSeenAt = *lastSeen
	}
	return &target, nil
}

// NodeHypervisorCandidate is the small endpoint fact set used to match nodes
// against hypervisor guest MAC addresses.
type NodeHypervisorCandidate struct {
	ID             string
	Hostname       string
	MACAddress     string
	Virtualization string
	OSType         string
}

func (s *Store) HypervisorNodeCandidates(ctx context.Context) ([]NodeHypervisorCandidate, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id::text, hostname, COALESCE(mac_address, ''), COALESCE(virtualization, ''), os_type
		FROM nodes
		WHERE os_type <> 'android' AND COALESCE(mac_address, '') <> ''
		ORDER BY hostname`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	candidates := []NodeHypervisorCandidate{}
	for rows.Next() {
		var item NodeHypervisorCandidate
		if err := rows.Scan(&item.ID, &item.Hostname, &item.MACAddress, &item.Virtualization, &item.OSType); err != nil {
			return nil, err
		}
		candidates = append(candidates, item)
	}
	return candidates, rows.Err()
}

// GetHypervisorCredentialsForReboot returns the enabled Proxmox connection and
// credentials for a host reboot request.
func (s *Store) GetHypervisorCredentialsForReboot(ctx context.Context, provider string) (*HypervisorCredentials, error) {
	creds, err := s.GetHypervisorCredentials(ctx, provider)
	if errors.Is(err, ErrNotFound) {
		return nil, ErrHypervisorNotConfigured
	}
	if err != nil {
		return nil, err
	}
	if !creds.Enabled || creds.BaseURL == "" || creds.EncryptedTokenSecret == "" {
		return nil, ErrHypervisorNotConfigured
	}
	return creds, nil
}

func itoa(value int) string {
	if value == 0 {
		return "0"
	}
	digits := []byte{}
	for value > 0 {
		digits = append([]byte{byte('0' + value%10)}, digits...)
		value /= 10
	}
	return string(digits)
}
