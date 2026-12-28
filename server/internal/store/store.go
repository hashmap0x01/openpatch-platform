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
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/openpatch/server/internal/model"
)

var (
	ErrNotFound       = errors.New("not found")
	ErrInvalidToken   = errors.New("enrollment token is invalid")
	ErrTokenExpired   = errors.New("enrollment token has expired")
	ErrTokenRevoked   = errors.New("enrollment token has been revoked")
	ErrTokenExhausted = errors.New("enrollment token has no uses left")
	ErrUnauthorized   = errors.New("agent credentials are invalid")
)

type Store struct {
	pool       *pgxpool.Pool
	staleAfter time.Duration
	alerts     AlertSink
	alertsMu   sync.RWMutex
}

func New(ctx context.Context, databaseURL string, staleAfter time.Duration, maxConns ...int) (*Store, error) {
	if staleAfter <= 0 {
		staleAfter = 5 * time.Minute
	}
	poolMax := 40
	if len(maxConns) > 0 && maxConns[0] > 0 {
		poolMax = maxConns[0]
	}
	// Pass the pool size through the pgx connection string so pgx owns the
	// parsing and bounds; it accepts pool_max_conns as a URL query parameter.
	if parsed, parseErr := url.Parse(databaseURL); parseErr == nil && parsed.Scheme != "" {
		query := parsed.Query()
		if query.Get("pool_max_conns") == "" {
			query.Set("pool_max_conns", strconv.Itoa(poolMax))
			parsed.RawQuery = query.Encode()
			databaseURL = parsed.String()
		}
	}
	cfg, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		return nil, fmt.Errorf("parse database url: %w", err)
	}
	cfg.MinConns = 2
	cfg.MaxConnLifetime = time.Hour
	cfg.MaxConnIdleTime = 15 * time.Minute

	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("connect database: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping database: %w", err)
	}
	return &Store{pool: pool, staleAfter: staleAfter}, nil
}

func (s *Store) Close() { s.pool.Close() }

func (s *Store) Ping(ctx context.Context) error { return s.pool.Ping(ctx) }

func (s *Store) Pool() *pgxpool.Pool { return s.pool }

type querier interface {
	Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
	Query(context.Context, string, ...any) (pgx.Rows, error)
	QueryRow(context.Context, string, ...any) pgx.Row
}

// ---------------------------------------------------------------------------
// Enrollment tokens
// ---------------------------------------------------------------------------

func generateToken() (plain, hash, prefix string) {
	raw := make([]byte, 24)
	if _, err := rand.Read(raw); err != nil {
		panic("crypto/rand unavailable: " + err.Error())
	}
	plain = "op_enroll_" + base64.RawURLEncoding.EncodeToString(raw)
	hash = hashSecret(plain)
	prefix = plain[:18] + "…"
	return plain, hash, prefix
}

func hashSecret(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

func randomSecret() string {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		panic("crypto/rand unavailable: " + err.Error())
	}
	return base64.RawURLEncoding.EncodeToString(raw)
}

func (s *Store) CreateToken(ctx context.Context, note string, ttl time.Duration, maxUses int) (*model.TokenIssued, error) {
	plain, hash, prefix := generateToken()
	expires := time.Now().Add(ttl)

	var out model.TokenIssued
	err := s.pool.QueryRow(ctx, `
		INSERT INTO enrollment_tokens (token_hash, token_prefix, note, max_uses, expires_at)
		VALUES ($1, $2, $3, $4, $5)
		RETURNING id::text, token_prefix, note, max_uses, uses, revoked, expires_at, created_at`,
		hash, prefix, note, maxUses, expires,
	).Scan(&out.ID, &out.TokenPrefix, &out.Note, &out.MaxUses, &out.Uses, &out.Revoked, &out.ExpiresAt, &out.CreatedAt)
	if err != nil {
		return nil, fmt.Errorf("insert enrollment token: %w", err)
	}
	out.Token = plain
	out.ComputeState(time.Now())
	return &out, nil
}

func (s *Store) ListTokens(ctx context.Context, limit int) ([]model.EnrollmentToken, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id::text, token_prefix, note, max_uses, uses, revoked, expires_at, used_at, created_at
		FROM enrollment_tokens
		ORDER BY created_at DESC
		LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	tokens := []model.EnrollmentToken{}
	for rows.Next() {
		var t model.EnrollmentToken
		if err := rows.Scan(&t.ID, &t.TokenPrefix, &t.Note, &t.MaxUses, &t.Uses, &t.Revoked, &t.ExpiresAt, &t.UsedAt, &t.CreatedAt); err != nil {
			return nil, err
		}
		t.State = ""
		t.ComputeState(time.Now())
		tokens = append(tokens, t)
	}
	return tokens, rows.Err()
}

func (s *Store) RevokeToken(ctx context.Context, id string) error {
	tag, err := s.pool.Exec(ctx, `UPDATE enrollment_tokens SET revoked = TRUE WHERE id::text = $1`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// ---------------------------------------------------------------------------
// Agent enrollment and heartbeats
// ---------------------------------------------------------------------------

func (s *Store) RegisterAgent(ctx context.Context, req model.RegisterRequest, heartbeat time.Duration) (*model.RegisterResult, error) {
	// An installer may send a display ring ("Canary") or an id ("canary").
	// Resolve it so enrollment and ring counters refer to the same record. An
	// unknown value is dropped instead of becoming a dangling ring id.
	if ring := strings.TrimSpace(req.RingID); ring != "" {
		if resolved := s.resolveRingID(ctx, ring); resolved != "" {
			req.RingID = resolved
		} else {
			req.RingID = ""
		}
	}
	// A fresh endpoint starts in the earliest ring (Canary by default). This is
	// the whole point of a staged rollout: an unknown machine is exercised by
	// the smallest group first. Re-enrolling an existing node without naming a
	// ring keeps the ring it already has.
	defaultRing := s.DefaultRingID(ctx)
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)

	tokenHash := hashSecret(req.Token)
	var tokenID string
	var expiresAt time.Time
	var maxUses, uses int
	var revoked bool
	err = tx.QueryRow(ctx, `
		SELECT id::text, expires_at, max_uses, uses, revoked
		FROM enrollment_tokens
		WHERE token_hash = $1
		FOR UPDATE`, tokenHash).Scan(&tokenID, &expiresAt, &maxUses, &uses, &revoked)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrInvalidToken
	}
	if err != nil {
		return nil, err
	}
	if revoked {
		return nil, ErrTokenRevoked
	}
	if time.Now().After(expiresAt) {
		return nil, ErrTokenExpired
	}
	if uses >= maxUses {
		return nil, ErrTokenExhausted
	}

	if _, err := tx.Exec(ctx, `
		UPDATE enrollment_tokens
		SET uses = uses + 1, used_at = now()
		WHERE id = $1::uuid`, tokenID); err != nil {
		return nil, err
	}

	secret := randomSecret()
	secretHash := hashSecret(secret)

	tags := req.Tags
	if tags == nil {
		tags = []string{}
	}
	tagJSON, _ := json.Marshal(tags)
	networkMode := normaliseNetworkMode(req.NetworkMode)
	osType := normaliseOSType(req.OSType)

	var nodeID string
	err = tx.QueryRow(ctx, `
		INSERT INTO nodes (
			hostname, fqdn, ad_ou, os_type, os_version, os_build, kernel_version, arch,
			ip_address, mac_address, agent_version, agent_privilege, network_mode, ring_id, status,
			last_seen, tags, agent_secret_hash, enrollment_token_id
		) VALUES (
			$1, NULLIF($2, ''), NULLIF($3, ''), $4, NULLIF($5, ''), NULLIF($6, ''), NULLIF($7, ''), NULLIF($8, ''),
			NULLIF($9, ''), NULLIF($10, ''), NULLIF($11, ''), COALESCE(NULLIF($17, ''), ''), $12, COALESCE(NULLIF($13, ''), $18), 'online',
			now(), $14, $15, $16::uuid
		)
		ON CONFLICT (hostname) DO UPDATE SET
			fqdn = EXCLUDED.fqdn,
			ad_ou = COALESCE(EXCLUDED.ad_ou, nodes.ad_ou),
			os_type = EXCLUDED.os_type,
			os_version = EXCLUDED.os_version,
			os_build = EXCLUDED.os_build,
			kernel_version = EXCLUDED.kernel_version,
			arch = EXCLUDED.arch,
			ip_address = EXCLUDED.ip_address,
			mac_address = EXCLUDED.mac_address,
			agent_version = EXCLUDED.agent_version,
			agent_privilege = EXCLUDED.agent_privilege,
			network_mode = EXCLUDED.network_mode,
			ring_id = COALESCE(NULLIF($13, ''), nodes.ring_id, $18),
			status = 'online',
			last_seen = now(),
			tags = EXCLUDED.tags,
			agent_secret_hash = EXCLUDED.agent_secret_hash,
			enrollment_token_id = EXCLUDED.enrollment_token_id,
			updated_at = now()
		RETURNING id::text`,
		req.Hostname, req.FQDN, req.ADOU, osType, req.OSVersion, req.OSBuild, req.KernelVersion, req.Arch,
		req.IPAddress, req.MACAddress, req.AgentVersion, networkMode, req.RingID,
		string(tagJSON), secretHash, tokenID, req.AgentPrivilege, defaultRing,
	).Scan(&nodeID)
	if err != nil {
		return nil, fmt.Errorf("upsert node: %w", err)
	}

	metadata, _ := json.Marshal(map[string]any{
		"hostname": req.Hostname,
		"os_type":  osType,
		"token_id": tokenID,
	})
	if err := insertAudit(ctx, tx, "system", "agent.registered", "node", nodeID, metadata); err != nil {
		return nil, err
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}

	return &model.RegisterResult{
		NodeID:                nodeID,
		AgentSecret:           secret,
		HeartbeatIntervalSecs: int(heartbeat.Seconds()),
		ServerTime:            time.Now().UTC(),
	}, nil
}

func (s *Store) Heartbeat(ctx context.Context, agentSecret string, req model.HeartbeatRequest, interval time.Duration) (*model.HeartbeatResult, error) {
	secretHash := hashSecret(agentSecret)

	status := ""
	switch req.Status {
	case "online", "offline", "patching", "reboot_required":
		status = req.Status
	}

	var tagsArg any
	if req.Tags != nil {
		encoded, _ := json.Marshal(req.Tags)
		tagsArg = string(encoded)
	}

	var nodeID string
	err := s.pool.QueryRow(ctx, `
		UPDATE nodes SET
			last_seen = now(),
			status = CASE WHEN $2 = '' THEN 'online' ELSE $2 END,
			pending_reboot = COALESCE($3, pending_reboot),
			ip_address = COALESCE($4, ip_address),
			os_build = COALESCE($5, os_build),
			agent_version = COALESCE($6, agent_version),
			agent_privilege = COALESCE($10, agent_privilege),
			kernel_version = COALESCE($7, kernel_version),
			network_mode = COALESCE($8, network_mode),
			tags = COALESCE($9::jsonb, tags),
			updated_at = now()
		WHERE agent_secret_hash = $1
		RETURNING id::text`,
		secretHash, status, req.PendingReboot, req.IPAddress, req.OSBuild, req.AgentVersion,
		req.KernelVersion, req.NetworkMode, tagsArg, req.AgentPrivilege,
	).Scan(&nodeID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrUnauthorized
	}
	if err != nil {
		return nil, err
	}
	if req.NodeID != "" && req.NodeID != nodeID {
		return nil, ErrUnauthorized
	}

	var pending int
	var reboot bool
	if err := s.pool.QueryRow(ctx, `
		SELECT
			(SELECT count(*)::int FROM available_patches
			 WHERE node_id = $1::uuid AND status IN ('pending','approved','caching','cached_ready','scheduled')
			   AND advisory_id <> 'OPENPATCH-SELFTEST'),
			pending_reboot
		FROM nodes WHERE id = $1::uuid`, nodeID).Scan(&pending, &reboot); err != nil {
		return nil, err
	}

	return &model.HeartbeatResult{
		NodeID:               nodeID,
		ServerTime:           time.Now().UTC(),
		PendingPatches:       pending,
		PendingReboot:        reboot,
		NextHeartbeatSeconds: int(interval.Seconds()),
	}, nil
}

// ---------------------------------------------------------------------------
// Read models
// ---------------------------------------------------------------------------

const nodeColumns = `
	n.id::text, n.hostname, COALESCE(n.fqdn, ''), COALESCE(n.ad_ou, ''),
	n.os_type, COALESCE(n.os_version, ''), COALESCE(n.os_build, ''),
	COALESCE(n.kernel_version, ''), COALESCE(n.arch, ''),
	COALESCE(n.ip_address, ''), COALESCE(n.mac_address, ''), COALESCE(n.agent_version, ''),
	COALESCE(n.agent_privilege, ''), COALESCE(n.virtualization, ''),
	(n.agent_secret_hash IS NOT NULL OR COALESCE(n.agent_version, '') <> ''),
	n.network_mode, COALESCE(n.ring_id, ''),
	CASE WHEN n.status <> 'offline' AND (n.last_seen IS NULL OR n.last_seen < now() - $STALE$) THEN 'offline' ELSE n.status END,
	n.pending_reboot, n.last_seen,
	CASE WHEN n.last_seen IS NULL THEN NULL ELSE GREATEST(0, EXTRACT(EPOCH FROM (now() - n.last_seen))::bigint) END,
	n.tags, n.created_at, n.updated_at,
	(SELECT count(*)::int FROM installed_apps ia WHERE ia.node_id = n.id),
	(SELECT count(*)::int FROM available_patches p WHERE p.node_id = n.id
	 AND p.status IN ('pending','approved','caching','cached_ready','scheduled')
	 AND p.advisory_id <> 'OPENPATCH-SELFTEST'),
	(SELECT count(*)::int FROM node_vulnerabilities nv WHERE nv.node_id = n.id AND nv.status = 'open'),
	(SELECT count(*)::int FROM node_vulnerabilities nv JOIN vulnerabilities v ON v.cve_id = nv.cve_id
	 WHERE nv.node_id = n.id AND nv.status = 'open' AND v.severity = 'critical'),
	COALESCE((
		SELECT jsonb_build_object(
			'provider', l.provider, 'host_node', l.host_node, 'guest_type', l.guest_type,
			'vmid', l.vmid, 'guest_name', l.guest_name, 'matched_by', l.matched_by,
			'mac_address', l.mac_address, 'last_seen_at', l.last_seen_at
		)::text
		FROM node_hypervisor_links l WHERE l.node_id = n.id LIMIT 1
	), ''),
	COALESCE(n.kernel_before, ''), n.rebooted_at, COALESCE(n.boot_id, ''),
	n.pending_reboot_since, n.reboot_deferrals, n.reboot_deferred_until,
	n.snapshot_providers`

func scanNode(row pgx.Row) (*model.Node, error) {
	var n model.Node
	var tags []byte
	var hypervisorJSON string
	err := row.Scan(
		&n.ID, &n.Hostname, &n.FQDN, &n.ADOU, &n.OSType, &n.OSVersion, &n.OSBuild,
		&n.KernelVersion, &n.Arch, &n.IPAddress, &n.MACAddress, &n.AgentVersion,
		&n.AgentPrivilege, &n.Virtualization, &n.Enrolled, &n.NetworkMode, &n.RingID, &n.Status, &n.PendingReboot, &n.LastSeen,
		&n.LastSeenSecondsAgo, &tags, &n.CreatedAt, &n.UpdatedAt,
		&n.InstalledAppsCount, &n.PendingPatchesCount, &n.OpenVulnerabilities, &n.CriticalVulnerabilities,
		&hypervisorJSON, &n.KernelBefore, &n.RebootedAt, &n.BootID,
		&n.PendingRebootSince, &n.RebootDeferrals, &n.RebootDeferredUntil,
		&n.SnapshotProviders,
	)
	if err != nil {
		return nil, err
	}
	if len(tags) == 0 {
		tags = []byte("[]")
	}
	n.Tags = json.RawMessage(tags)
	if strings.TrimSpace(hypervisorJSON) != "" {
		var link model.HypervisorLink
		if err := json.Unmarshal([]byte(hypervisorJSON), &link); err == nil {
			n.Hypervisor = &link
		}
	}
	return &n, nil
}

func staleLiteral(d time.Duration) string {
	seconds := int(d.Seconds())
	if seconds < 1 {
		seconds = 1
	}
	return fmt.Sprintf("interval '%d seconds'", seconds)
}

type NodeFilter struct {
	Search         string
	Status         string
	OSType         string
	IncludeDetails bool
	Limit          int
	Offset         int
}

func (s *Store) ListNodes(ctx context.Context, f NodeFilter) ([]model.Node, error) {
	if f.Limit <= 0 || f.Limit > 500 {
		f.Limit = 100
	}
	if f.Offset < 0 {
		f.Offset = 0
	}

	var where []string
	var args []any
	add := func(clause string, value any) {
		args = append(args, value)
		where = append(where, fmt.Sprintf(clause, len(args)))
	}
	if f.Status != "" {
		add("n.status = $%d", f.Status)
	}
	if f.OSType != "" {
		add("n.os_type = $%d", f.OSType)
	}
	if s := strings.TrimSpace(f.Search); s != "" {
		args = append(args, "%"+s+"%")
		idx := len(args)
		where = append(where, fmt.Sprintf(
			"(n.hostname ILIKE $%d OR COALESCE(n.fqdn,'') ILIKE $%d OR COALESCE(n.ip_address,'') ILIKE $%d OR COALESCE(n.ring_id,'') ILIKE $%d)",
			idx, idx, idx, idx))
	}

	query := fmt.Sprintf(`SELECT %s FROM nodes n`, strings.ReplaceAll(nodeColumns, "$STALE$", staleLiteral(s.staleAfter)))
	if len(where) > 0 {
		query += " WHERE " + strings.Join(where, " AND ")
	}
	args = append(args, f.Limit, f.Offset)
	query += fmt.Sprintf(" ORDER BY n.hostname LIMIT $%d OFFSET $%d", len(args)-1, len(args))

	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	nodes := []model.Node{}
	for rows.Next() {
		n, err := scanNode(rows)
		if err != nil {
			return nil, err
		}
		nodes = append(nodes, *n)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if f.IncludeDetails {
		if err := s.loadDetails(ctx, s.pool, nodes); err != nil {
			return nil, err
		}
	}
	return nodes, nil
}

func (s *Store) GetNode(ctx context.Context, id string) (*model.Node, error) {
	query := fmt.Sprintf(`SELECT %s FROM nodes n WHERE n.id::text = $1`,
		strings.ReplaceAll(nodeColumns, "$STALE$", staleLiteral(s.staleAfter)))
	node, err := scanNode(s.pool.QueryRow(ctx, query, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	nodes := []model.Node{*node}
	if err := s.loadDetails(ctx, s.pool, nodes); err != nil {
		return nil, err
	}
	return &nodes[0], nil
}

func (s *Store) loadDetails(ctx context.Context, q querier, nodes []model.Node) error {
	if len(nodes) == 0 {
		return nil
	}
	byID := make(map[string]*model.Node, len(nodes))
	ids := make([]string, 0, len(nodes))
	for i := range nodes {
		byID[nodes[i].ID] = &nodes[i]
		ids = append(ids, nodes[i].ID)
	}

	appRows, err := q.Query(ctx, `
		SELECT node_id::text, id::text, name, version,
		       COALESCE(publisher, ''), COALESCE(source_manager, ''), COALESCE(cpe_string, ''),
		       COALESCE(ecosystem, ''), install_date::timestamptz, last_scanned
		FROM installed_apps
		WHERE node_id::text = ANY($1::text[])
		ORDER BY name`, ids)
	if err != nil {
		return err
	}
	for appRows.Next() {
		var app model.InstalledApp
		if err := appRows.Scan(&app.NodeID, &app.ID, &app.Name, &app.Version, &app.Publisher,
			&app.SourceManager, &app.CPE, &app.Ecosystem, &app.InstallDate, &app.LastScanned); err != nil {
			appRows.Close()
			return err
		}
		if node := byID[app.NodeID]; node != nil {
			node.InstalledApps = append(node.InstalledApps, app)
		}
	}
	appRows.Close()
	if err := appRows.Err(); err != nil {
		return err
	}

	patchRows, err := q.Query(ctx, `
		SELECT node_id::text, id::text, COALESCE(patch_cache_id::text, ''), package_name,
		       COALESCE(current_version, ''), COALESCE(target_version, ''), severity,
		       COALESCE(advisory_id, ''), is_security, status, exit_code,
		       COALESCE(error_log, ''), installed_at, created_at, updated_at
		FROM available_patches
		WHERE node_id::text = ANY($1::text[])
		ORDER BY severity DESC, package_name`, ids)
	if err != nil {
		return err
	}
	for patchRows.Next() {
		var p model.Patch
		var cacheID string
		if err := patchRows.Scan(&p.NodeID, &p.ID, &cacheID, &p.PackageName, &p.CurrentVersion,
			&p.TargetVersion, &p.Severity, &p.AdvisoryID, &p.IsSecurity, &p.Status,
			&p.ExitCode, &p.ErrorLog, &p.InstalledAt, &p.CreatedAt, &p.UpdatedAt); err != nil {
			patchRows.Close()
			return err
		}
		if cacheID != "" {
			p.PatchCacheID = &cacheID
		}
		if node := byID[p.NodeID]; node != nil {
			node.Patches = append(node.Patches, p)
		}
	}
	patchRows.Close()
	if err := patchRows.Err(); err != nil {
		return err
	}

	vulnRows, err := q.Query(ctx, `
		SELECT nv.node_id::text, nv.cve_id, COALESCE(v.cvss_v3_score, 0)::float8,
		       COALESCE(v.epss_score, 0)::float8, v.severity, COALESCE(v.description, ''),
		       v.is_cisa_kev, nv.status, nv.detected_at, nv.remediated_at
		FROM node_vulnerabilities nv
		JOIN vulnerabilities v ON v.cve_id = nv.cve_id
		WHERE nv.node_id::text = ANY($1::text[]) AND nv.status <> 'remediated'
		ORDER BY v.cvss_v3_score DESC NULLS LAST`, ids)
	if err != nil {
		return err
	}
	for vulnRows.Next() {
		var v model.NodeVuln
		var nodeID string
		if err := vulnRows.Scan(&nodeID, &v.CVEID, &v.CVSSV3Score, &v.EPSSScore, &v.Severity,
			&v.Description, &v.IsCisaKEV, &v.Status, &v.DetectedAt, &v.RemediatedAt); err != nil {
			vulnRows.Close()
			return err
		}
		if node := byID[nodeID]; node != nil {
			node.Vulnerabilities = append(node.Vulnerabilities, v)
		}
	}
	vulnRows.Close()
	if err := vulnRows.Err(); err != nil {
		return err
	}

	checkRows, err := q.Query(ctx, `
		SELECT node_id::text, check_id, category, title, status, evidence,
		       remediation_hint, checked_at
		FROM compliance_checks
		WHERE node_id::text = ANY($1::text[])
		ORDER BY status DESC, category, title`, ids)
	if err != nil {
		return err
	}
	defer checkRows.Close()
	for checkRows.Next() {
		var c model.ComplianceCheck
		var nodeID string
		if err := checkRows.Scan(&nodeID, &c.CheckID, &c.Category, &c.Title, &c.Status,
			&c.Evidence, &c.RemediationHint, &c.CheckedAt); err != nil {
			return err
		}
		if node := byID[nodeID]; node != nil {
			node.ComplianceChecks = append(node.ComplianceChecks, c)
		}
	}
	return checkRows.Err()
}

type PatchFilter struct {
	NodeID   string
	Status   string
	Severity string
	Search   string
	Limit    int
	Offset   int
}

func (s *Store) ListPatches(ctx context.Context, f PatchFilter) ([]model.Patch, error) {
	if f.Limit <= 0 || f.Limit > 1000 {
		f.Limit = 200
	}
	where := []string{"TRUE"}
	args := []any{}
	if f.NodeID != "" {
		args = append(args, f.NodeID)
		where = append(where, fmt.Sprintf("node_id::text = $%d", len(args)))
	}
	if f.Status != "" {
		args = append(args, f.Status)
		where = append(where, fmt.Sprintf("status = $%d", len(args)))
	}
	if f.Severity != "" {
		args = append(args, f.Severity)
		where = append(where, fmt.Sprintf("severity = $%d", len(args)))
	}
	if f.Search != "" {
		args = append(args, "%"+f.Search+"%")
		where = append(where, fmt.Sprintf("(package_name ILIKE $%d OR COALESCE(advisory_id,'') ILIKE $%d)", len(args), len(args)))
	}
	args = append(args, f.Limit, f.Offset)
	query := fmt.Sprintf(`
		SELECT id::text, node_id::text, COALESCE(patch_cache_id::text, ''), package_name,
		       COALESCE(current_version, ''), COALESCE(target_version, ''), severity,
		       COALESCE(advisory_id, ''), is_security, status, exit_code,
		       COALESCE(error_log, ''), installed_at, created_at, updated_at
		FROM available_patches
		WHERE %s
		ORDER BY
			CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END,
			package_name
		LIMIT $%d OFFSET $%d`, strings.Join(where, " AND "), len(args)-1, len(args))

	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	patches := []model.Patch{}
	for rows.Next() {
		var p model.Patch
		var cacheID string
		if err := rows.Scan(&p.ID, &p.NodeID, &cacheID, &p.PackageName, &p.CurrentVersion,
			&p.TargetVersion, &p.Severity, &p.AdvisoryID, &p.IsSecurity, &p.Status,
			&p.ExitCode, &p.ErrorLog, &p.InstalledAt, &p.CreatedAt, &p.UpdatedAt); err != nil {
			return nil, err
		}
		if cacheID != "" {
			p.PatchCacheID = &cacheID
		}
		patches = append(patches, p)
	}
	return patches, rows.Err()
}

func (s *Store) ListPatchCache(ctx context.Context, status, search string, limit int) ([]model.PatchCache, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	where := []string{"TRUE"}
	args := []any{}
	if status != "" {
		args = append(args, status)
		where = append(where, fmt.Sprintf("download_status = $%d", len(args)))
	}
	if search != "" {
		args = append(args, "%"+search+"%")
		where = append(where, fmt.Sprintf("(package_name ILIKE $%d OR COALESCE(advisory_or_kb_id,'') ILIKE $%d)", len(args), len(args)))
	}
	args = append(args, limit)
	query := fmt.Sprintf(`
		SELECT id::text, os_type, package_name, version, COALESCE(advisory_or_kb_id, ''),
		       minio_object_key, sha256_hash, file_size_bytes, download_status,
		       last_accessed_at, cached_at, created_at
		FROM patch_cache
		WHERE %s
		ORDER BY created_at DESC
		LIMIT $%d`, strings.Join(where, " AND "), len(args))

	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	items := []model.PatchCache{}
	for rows.Next() {
		var c model.PatchCache
		if err := rows.Scan(&c.ID, &c.OSType, &c.PackageName, &c.Version, &c.AdvisoryOrKBID,
			&c.MinioObjectKey, &c.SHA256Hash, &c.FileSizeBytes, &c.DownloadStatus,
			&c.LastAccessedAt, &c.CachedAt, &c.CreatedAt); err != nil {
			return nil, err
		}
		items = append(items, c)
	}
	return items, rows.Err()
}

type VulnFilter struct {
	Severity string
	KEV      *bool
	Search   string
	Limit    int
	Offset   int
}

func (s *Store) ListVulnerabilities(ctx context.Context, f VulnFilter) ([]model.Vulnerability, error) {
	if f.Limit <= 0 || f.Limit > 1000 {
		f.Limit = 200
	}
	where := []string{"TRUE"}
	args := []any{}
	if f.Severity != "" {
		args = append(args, f.Severity)
		where = append(where, fmt.Sprintf("severity = $%d", len(args)))
	}
	if f.KEV != nil {
		args = append(args, *f.KEV)
		where = append(where, fmt.Sprintf("is_cisa_kev = $%d", len(args)))
	}
	if f.Search != "" {
		args = append(args, "%"+f.Search+"%")
		where = append(where, fmt.Sprintf("(cve_id ILIKE $%d OR COALESCE(description,'') ILIKE $%d)", len(args), len(args)))
	}
	args = append(args, f.Limit, f.Offset)
	query := fmt.Sprintf(`
		SELECT cve_id, COALESCE(cvss_v3_score, 0)::float8, COALESCE(epss_score, 0)::float8,
		       severity, COALESCE(description, ''), COALESCE(affected_cpe, ''),
		       COALESCE(fixed_version, ''), is_cisa_kev, published_at, created_at, updated_at
		FROM vulnerabilities
		WHERE %s
		ORDER BY
			CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END,
			cvss_v3_score DESC NULLS LAST
		LIMIT $%d OFFSET $%d`, strings.Join(where, " AND "), len(args)-1, len(args))

	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	vulns := []model.Vulnerability{}
	for rows.Next() {
		var v model.Vulnerability
		if err := rows.Scan(&v.CVEID, &v.CVSSV3Score, &v.EPSSScore, &v.Severity, &v.Description,
			&v.AffectedCPE, &v.FixedVersion, &v.IsCisaKEV, &v.PublishedAt, &v.CreatedAt, &v.UpdatedAt); err != nil {
			return nil, err
		}
		vulns = append(vulns, v)
	}
	return vulns, rows.Err()
}

func (s *Store) ListAuditLogs(ctx context.Context, search, actorType string, limit int) ([]model.AuditLog, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	where := []string{"TRUE"}
	args := []any{}
	if actorType != "" {
		args = append(args, actorType)
		where = append(where, fmt.Sprintf("actor_type = $%d", len(args)))
	}
	if search != "" {
		args = append(args, "%"+search+"%")
		where = append(where, fmt.Sprintf("(action ILIKE $%d OR COALESCE(target_id,'') ILIKE $%d OR COALESCE(actor_id,'') ILIKE $%d)", len(args), len(args), len(args)))
	}
	args = append(args, limit)
	query := fmt.Sprintf(`
		SELECT id, COALESCE(actor_id, ''), actor_type, action, COALESCE(target_type, ''),
		       COALESCE(target_id, ''), metadata, COALESCE(ip_address, ''), created_at
		FROM audit_logs
		WHERE %s
		ORDER BY created_at DESC
		LIMIT $%d`, strings.Join(where, " AND "), len(args))

	rows, err := s.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	logs := []model.AuditLog{}
	for rows.Next() {
		var a model.AuditLog
		var meta []byte
		if err := rows.Scan(&a.ID, &a.ActorID, &a.ActorType, &a.Action, &a.TargetType,
			&a.TargetID, &meta, &a.IPAddress, &a.CreatedAt); err != nil {
			return nil, err
		}
		if len(meta) == 0 {
			meta = []byte("{}")
		}
		a.Metadata = json.RawMessage(meta)
		logs = append(logs, a)
	}
	return logs, rows.Err()
}

// MarkStaleNodesOffline keeps the fleet honest even when an agent disappears.
func (s *Store) MarkStaleNodesOffline(ctx context.Context, olderThan time.Duration) (int64, error) {
	tag, err := s.pool.Exec(ctx, `
		UPDATE nodes
		SET status = 'offline', updated_at = now()
		WHERE status <> 'offline' AND (last_seen IS NULL OR last_seen < now() - $1::interval)`,
		fmt.Sprintf("%d seconds", int(olderThan.Seconds())))
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

func insertAudit(ctx context.Context, q querier, actorType, action, targetType, targetID string, metadata []byte) error {
	_, err := q.Exec(ctx, `
		INSERT INTO audit_logs (actor_id, actor_type, action, target_type, target_id, metadata)
		VALUES ('system', $1, $2, $3, $4, $5::jsonb)`,
		actorType, action, targetType, targetID, string(metadata))
	return err
}

// RecordAudit writes an operator action to the append-only trail.
func (s *Store) RecordAudit(ctx context.Context, actorID, actorType, action, targetType, targetID, ip string, metadata map[string]any) error {
	payload, err := json.Marshal(metadata)
	if err != nil || metadata == nil {
		payload = []byte("{}")
	}
	_, err = s.pool.Exec(ctx, `
		INSERT INTO audit_logs (actor_id, actor_type, action, target_type, target_id, metadata, ip_address)
		VALUES ($1, $2, $3, NULLIF($4, ''), NULLIF($5, ''), $6::jsonb, NULLIF($7, ''))`,
		actorID, actorType, action, targetType, targetID, string(payload), ip)
	return err
}

func normaliseOSType(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "windows", "linux", "macos", "android":
		return strings.ToLower(strings.TrimSpace(value))
	case "darwin", "osx", "mac":
		return "macos"
	default:
		return "unknown"
	}
}

func normaliseNetworkMode(value string) string {
	if strings.EqualFold(strings.TrimSpace(value), "offline_lan") {
		return "offline_lan"
	}
	return "online"
}
