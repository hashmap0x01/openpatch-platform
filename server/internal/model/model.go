package model

import (
	"encoding/json"
	"time"
)

// Node is the fleet record returned by the read API. Count fields are computed
// on read so the desktop console can render a summary without extra calls.
type Node struct {
	ID            string `json:"id"`
	Hostname      string `json:"hostname"`
	FQDN          string `json:"fqdn"`
	ADOU          string `json:"ad_ou"`
	OSType        string `json:"os_type"`
	OSVersion     string `json:"os_version"`
	OSBuild       string `json:"os_build"`
	KernelVersion string `json:"kernel_version"`
	Arch          string `json:"arch"`
	IPAddress     string `json:"ip_address"`
	MACAddress    string `json:"mac_address"`
	AgentVersion  string `json:"agent_version"`
	// AgentPrivilege is root (Linux/macOS), admin (Windows) or user. A patch
	// agent needs administrator rights to install system package updates.
	AgentPrivilege string `json:"agent_privilege"`
	// Enrolled is true once an agent has registered an agent secret (or sent a
	// heartbeat). Directory sync creates an unenrolled node row for every
	// discovered computer, which is why a physically reachable LAN host can be
	// "offline" with no heartbeat until the agent is installed.
	Enrolled            bool       `json:"enrolled"`
	NetworkMode         string     `json:"network_mode"`
	RingID              string     `json:"ring_id"`
	Status              string     `json:"status"`
	PendingReboot       bool       `json:"pending_reboot"`
	PendingRebootSince  *time.Time `json:"pending_reboot_since,omitempty"`
	RebootDeferrals     int        `json:"reboot_deferrals"`
	RebootDeferredUntil *time.Time `json:"reboot_deferred_until,omitempty"`
	// Virtualization is reported by the Linux agent (kvm, lxc, ...), empty on
	// bare metal/other OSes or older agents. Container endpoints cannot reboot
	// themselves; the console hides the action and the API rejects it.
	Virtualization string `json:"virtualization,omitempty"`
	// SnapshotProviders lists the rollback-point kinds reported at the last
	// inventory. Empty means the endpoint cannot take a rollback point.
	SnapshotProviders []string   `json:"snapshot_providers"`
	KernelBefore      string     `json:"kernel_before,omitempty"`
	RebootedAt        *time.Time `json:"rebooted_at,omitempty"`
	BootID            string     `json:"boot_id,omitempty"`
	// Hypervisor is the server-side host power mapping (for example a Proxmox
	// LXC guest) used to restart container endpoints from their host.
	Hypervisor              *HypervisorLink   `json:"hypervisor,omitempty"`
	LastSeen                *time.Time        `json:"last_seen"`
	LastSeenSecondsAgo      *int64            `json:"last_seen_seconds_ago"`
	Tags                    json.RawMessage   `json:"tags"`
	CreatedAt               time.Time         `json:"created_at"`
	UpdatedAt               time.Time         `json:"updated_at"`
	InstalledAppsCount      int               `json:"installed_apps_count"`
	PendingPatchesCount     int               `json:"pending_patches_count"`
	OpenVulnerabilities     int               `json:"open_vulnerabilities_count"`
	CriticalVulnerabilities int               `json:"critical_vulnerabilities_count"`
	InstalledApps           []InstalledApp    `json:"installed_apps,omitempty"`
	Patches                 []Patch           `json:"patches,omitempty"`
	Vulnerabilities         []NodeVuln        `json:"vulnerabilities,omitempty"`
	ComplianceChecks        []ComplianceCheck `json:"compliance_checks,omitempty"`
}

type InstalledApp struct {
	ID            string     `json:"id"`
	NodeID        string     `json:"node_id"`
	Name          string     `json:"name"`
	Version       string     `json:"version"`
	Publisher     string     `json:"publisher"`
	SourceManager string     `json:"source_manager"`
	CPE           string     `json:"cpe_string"`
	Ecosystem     string     `json:"ecosystem"`
	InstallDate   *time.Time `json:"install_date"`
	LastScanned   *time.Time `json:"last_scanned"`
}

type Patch struct {
	ID             string     `json:"id"`
	NodeID         string     `json:"node_id"`
	PatchCacheID   *string    `json:"patch_cache_id"`
	PackageName    string     `json:"package_name"`
	CurrentVersion string     `json:"current_version"`
	TargetVersion  string     `json:"target_version"`
	Severity       string     `json:"severity"`
	AdvisoryID     string     `json:"advisory_id"`
	IsSecurity     bool       `json:"is_security"`
	Status         string     `json:"status"`
	ExitCode       *int       `json:"exit_code"`
	ErrorLog       string     `json:"error_log"`
	InstalledAt    *time.Time `json:"installed_at"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
}

type NodeVuln struct {
	CVEID        string     `json:"cve_id"`
	CVSSV3Score  float64    `json:"cvss_v3_score"`
	EPSSScore    float64    `json:"epss_score"`
	Severity     string     `json:"severity"`
	Description  string     `json:"description"`
	IsCisaKEV    bool       `json:"is_cisa_kev"`
	Status       string     `json:"status"`
	DetectedAt   *time.Time `json:"detected_at"`
	RemediatedAt *time.Time `json:"remediated_at"`
}

type Vulnerability struct {
	CVEID        string  `json:"cve_id"`
	CVSSV3Score  float64 `json:"cvss_v3_score"`
	EPSSScore    float64 `json:"epss_score"`
	Severity     string  `json:"severity"`
	Description  string  `json:"description"`
	AffectedCPE  string  `json:"affected_cpe"`
	FixedVersion string  `json:"fixed_version"`
	IsCisaKEV    bool    `json:"is_cisa_kev"`
	// Source records where a catalog row came from. Only 'osv' (queried for an
	// exact package@version) and 'imported' rows with a fixed_version may
	// create a finding; 'cisa_kev' is exploitation context, not a version match.
	Source      string     `json:"source"`
	PublishedAt *time.Time `json:"published_at"`
	CreatedAt   time.Time  `json:"created_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
}

type PatchCache struct {
	ID             string     `json:"id"`
	OSType         string     `json:"os_type"`
	PackageName    string     `json:"package_name"`
	Version        string     `json:"version"`
	AdvisoryOrKBID string     `json:"advisory_or_kb_id"`
	MinioObjectKey string     `json:"minio_object_key"`
	SHA256Hash     string     `json:"sha256_hash"`
	FileSizeBytes  int64      `json:"file_size_bytes"`
	DownloadStatus string     `json:"download_status"`
	LastAccessedAt *time.Time `json:"last_accessed_at"`
	CachedAt       *time.Time `json:"cached_at"`
	CreatedAt      time.Time  `json:"created_at"`
}

type EnrollmentToken struct {
	ID          string     `json:"id"`
	TokenPrefix string     `json:"token_prefix"`
	Note        string     `json:"note"`
	MaxUses     int        `json:"max_uses"`
	Uses        int        `json:"uses"`
	Revoked     bool       `json:"revoked"`
	ExpiresAt   time.Time  `json:"expires_at"`
	UsedAt      *time.Time `json:"used_at"`
	CreatedAt   time.Time  `json:"created_at"`
	State       string     `json:"state"`
}

func (t *EnrollmentToken) ComputeState(now time.Time) {
	switch {
	case t.Revoked:
		t.State = "revoked"
	case t.Uses >= t.MaxUses:
		t.State = "used"
	case now.After(t.ExpiresAt):
		t.State = "expired"
	default:
		t.State = "active"
	}
}

// APITokenScopes maps a scoped API token to the role whose permissions it
// grants. Tokens never receive the wildcard super_admin permission; the
// shared admin token remains the break-glass credential.
var APITokenScopes = map[string]string{
	"read-only":      "security_auditor",
	"patch-operator": "patch_operator",
}

// APITokenScopeNames returns the supported scopes in a stable order for docs
// and error messages.
func APITokenScopeNames() []string {
	return []string{"read-only", "patch-operator"}
}

// APITokenScopeRole resolves an API token scope to its role name.
func APITokenScopeRole(scope string) (string, bool) {
	role, ok := APITokenScopes[scope]
	return role, ok
}

// APIToken is a scoped automation credential. Only the prefix and metadata
// are readable after creation; the token itself is returned exactly once.
type APIToken struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	TokenPrefix string     `json:"token_prefix"`
	Scope       string     `json:"scope"`
	CreatedBy   string     `json:"created_by"`
	ExpiresAt   *time.Time `json:"expires_at"`
	RevokedAt   *time.Time `json:"revoked_at"`
	RevokedBy   string     `json:"revoked_by"`
	LastUsedAt  *time.Time `json:"last_used_at"`
	LastUsedIP  string     `json:"last_used_ip"`
	CreatedAt   time.Time  `json:"created_at"`
	State       string     `json:"state"`
}

func (t *APIToken) ComputeState(now time.Time) {
	switch {
	case t.RevokedAt != nil:
		t.State = "revoked"
	case t.ExpiresAt != nil && now.After(*t.ExpiresAt):
		t.State = "expired"
	default:
		t.State = "active"
	}
}

type APITokenIssued struct {
	APIToken
	Token string `json:"token"`
}

type CreateAPITokenRequest struct {
	Name          string `json:"name"`
	Scope         string `json:"scope"`
	ExpiresInDays int    `json:"expires_in_days"`
}

type TokenIssued struct {
	EnrollmentToken
	Token string `json:"token"`
}

type AuditLog struct {
	ID         int64           `json:"id"`
	ActorID    string          `json:"actor_id"`
	ActorType  string          `json:"actor_type"`
	Action     string          `json:"action"`
	TargetType string          `json:"target_type"`
	TargetID   string          `json:"target_id"`
	Metadata   json.RawMessage `json:"metadata"`
	IPAddress  string          `json:"ip_address"`
	CreatedAt  time.Time       `json:"created_at"`
}

type RegisterRequest struct {
	Token          string   `json:"token"`
	Hostname       string   `json:"hostname"`
	FQDN           string   `json:"fqdn"`
	ADOU           string   `json:"ad_ou"`
	OSType         string   `json:"os_type"`
	OSVersion      string   `json:"os_version"`
	OSBuild        string   `json:"os_build"`
	KernelVersion  string   `json:"kernel_version"`
	Arch           string   `json:"arch"`
	IPAddress      string   `json:"ip_address"`
	MACAddress     string   `json:"mac_address"`
	AgentVersion   string   `json:"agent_version"`
	AgentPrivilege string   `json:"agent_privilege"`
	NetworkMode    string   `json:"network_mode"`
	RingID         string   `json:"ring_id"`
	Tags           []string `json:"tags"`
}

type RegisterResult struct {
	NodeID                string       `json:"node_id"`
	AgentSecret           string       `json:"agent_secret"`
	HeartbeatIntervalSecs int          `json:"heartbeat_interval_seconds"`
	ServerTime            time.Time    `json:"server_time"`
	Certificate           *Certificate `json:"certificate,omitempty"`
	RootCA                string       `json:"root_ca,omitempty"`
}

// Certificate is returned exactly once at enrollment or rotation.
type Certificate struct {
	CertPEM     string    `json:"certificate"`
	KeyPEM      string    `json:"private_key"`
	RootCAPEM   string    `json:"root_ca"`
	Serial      string    `json:"serial"`
	Fingerprint string    `json:"fingerprint"`
	ExpiresAt   time.Time `json:"expires_at"`
}

type HeartbeatRequest struct {
	NodeID         string   `json:"node_id"`
	Status         string   `json:"status"`
	PendingReboot  *bool    `json:"pending_reboot"`
	Arch           *string  `json:"arch"`
	OSType         *string  `json:"os_type"`
	IPAddress      *string  `json:"ip_address"`
	OSBuild        *string  `json:"os_build"`
	AgentVersion   *string  `json:"agent_version"`
	AgentPrivilege *string  `json:"agent_privilege"`
	KernelVersion  *string  `json:"kernel_version"`
	NetworkMode    *string  `json:"network_mode"`
	Tags           []string `json:"tags"`
}

type HeartbeatResult struct {
	NodeID               string    `json:"node_id"`
	ServerTime           time.Time `json:"server_time"`
	PendingPatches       int       `json:"pending_patches"`
	PendingReboot        bool      `json:"pending_reboot"`
	NextHeartbeatSeconds int       `json:"next_heartbeat_seconds"`
}

type ComplianceCheck struct {
	CheckID         string     `json:"check_id"`
	Category        string     `json:"category"`
	Title           string     `json:"title"`
	Status          string     `json:"status"`
	Evidence        string     `json:"evidence"`
	RemediationHint string     `json:"remediation_hint"`
	CheckedAt       *time.Time `json:"checked_at,omitempty"`
}

type InventoryRequest struct {
	NodeID  string            `json:"node_id,omitempty"`
	OS      *InventoryHost    `json:"host,omitempty"`
	Apps    []InventoryApp    `json:"apps"`
	Checks  []ComplianceCheck `json:"checks"`
	Updates []InventoryUpdate `json:"updates"`
	// UpdatesComplete is false when the endpoint's package manager failed to
	// report its current upgrade list. New agents always send it; nil means an
	// older agent and keeps the legacy pending-update cleanup behavior.
	UpdatesComplete *bool `json:"updates_complete,omitempty"`
}

// InventoryUpdate is a package upgrade reported by the endpoint's own update
// source (apt, dnf, pacman, apk, softwareupdate or Windows Update).
type InventoryUpdate struct {
	PackageName    string `json:"package_name"`
	CurrentVersion string `json:"current_version"`
	TargetVersion  string `json:"target_version"`
	Severity       string `json:"severity"`
	AdvisoryID     string `json:"advisory_id"`
	IsSecurity     bool   `json:"is_security"`
	SourceManager  string `json:"source_manager"`
}

type InventoryHost struct {
	Hostname       string `json:"hostname"`
	FQDN           string `json:"fqdn"`
	ADOU           string `json:"ad_ou"`
	OSType         string `json:"os_type"`
	OSVersion      string `json:"os_version"`
	OSBuild        string `json:"os_build"`
	OSEcosystem    string `json:"os_ecosystem"`
	KernelVersion  string `json:"kernel_version"`
	Arch           string `json:"arch"`
	IPAddress      string `json:"ip_address"`
	MACAddress     string `json:"mac_address"`
	AgentVersion   string `json:"agent_version"`
	AgentPrivilege string `json:"agent_privilege"`
	NetworkMode    string `json:"network_mode"`
	PendingReboot  bool   `json:"pending_reboot"`
	Virtualization string `json:"virtualization"`
	BootID         string `json:"boot_id"`
	// SnapshotProviders are the rollback-point kinds the endpoint can use.
	SnapshotProviders []string `json:"snapshot_providers,omitempty"`
}

type InventoryApp struct {
	Name          string     `json:"name"`
	Version       string     `json:"version"`
	Publisher     string     `json:"publisher"`
	SourceManager string     `json:"source_manager"`
	CPE           string     `json:"cpe_string"`
	Ecosystem     string     `json:"ecosystem"`
	InstallDate   *time.Time `json:"install_date,omitempty"`
}

type AgentTask struct {
	ID             string          `json:"id"`
	PatchID        string          `json:"patch_id"`
	Kind           string          `json:"kind"`
	Status         string          `json:"status"`
	PackageName    string          `json:"package_name"`
	CurrentVersion string          `json:"current_version"`
	TargetVersion  string          `json:"target_version"`
	AdvisoryID     string          `json:"advisory_id"`
	SHA256         string          `json:"sha256,omitempty"`
	FileSize       int64           `json:"file_size_bytes,omitempty"`
	CacheID        string          `json:"cache_id,omitempty"`
	DownloadURL    string          `json:"download_url,omitempty"`
	FileName       string          `json:"file_name,omitempty"`
	Payload        json.RawMessage `json:"payload,omitempty"`
	CreatedAt      time.Time       `json:"created_at"`
	ClaimedAt      *time.Time      `json:"claimed_at,omitempty"`
}

type TaskResultRequest struct {
	Status   string `json:"status"`
	ExitCode *int   `json:"exit_code"`
	Output   string `json:"output"`
}

type FeedState struct {
	Feed          string     `json:"feed"`
	Status        string     `json:"status"`
	Records       int        `json:"records"`
	Error         string     `json:"error"`
	LastAttemptAt *time.Time `json:"last_attempt_at"`
	LastSuccessAt *time.Time `json:"last_success_at"`
}

type Ring struct {
	ID                    string     `json:"id"`
	Name                  string     `json:"name"`
	PriorityOrder         int        `json:"priority_order"`
	AutoApproveSeverity   string     `json:"auto_approve_severity"`
	MaintenanceWindowCron string     `json:"maintenance_window_cron"`
	Timezone              string     `json:"timezone"`
	MaxFailurePercent     float64    `json:"max_failure_percent_threshold"`
	RebootPolicy          string     `json:"reboot_policy"`
	RequireSecondApproval bool       `json:"require_second_approval"`
	RequireChangeTicket   bool       `json:"require_change_ticket"`
	RebootWindowCron      string     `json:"reboot_window_cron"`
	RebootSLAHours        int        `json:"reboot_sla_hours"`
	Transactional         bool       `json:"transactional"`
	AutoRollback          bool       `json:"auto_rollback"`
	NodeCount             int        `json:"node_count"`
	State                 string     `json:"state"`
	PauseReason           string     `json:"pause_reason"`
	Total                 int        `json:"total_patches"`
	Completed             int        `json:"completed_patches"`
	Failures              int        `json:"failures"`
	Progress              float64    `json:"progress"`
	WithinWindow          bool       `json:"within_window"`
	NextWindow            *time.Time `json:"next_window,omitempty"`
	StartedAt             *time.Time `json:"started_at,omitempty"`
	UpdatedAt             *time.Time `json:"updated_at,omitempty"`
	PendingTasks          int        `json:"pending_tasks"`
	RunningTasks          int        `json:"running_tasks"`
	SucceededTasks        int        `json:"succeeded_tasks"`
	FailedTasks           int        `json:"failed_tasks"`
	LastError             string     `json:"last_error,omitempty"`
	LastErrorAt           *time.Time `json:"last_error_at,omitempty"`
	LastTaskAt            *time.Time `json:"last_task_at,omitempty"`
}

// RingActivity is one agent task on the live rollout timeline. Output is the
// agent's own exit text, truncated at the store boundary, so a failed install
// can be diagnosed from the dashboard without opening the database.
type RingActivity struct {
	ID             string     `json:"id"`
	PatchID        string     `json:"patch_id,omitempty"`
	RingID         string     `json:"ring_id"`
	RingName       string     `json:"ring_name"`
	NodeID         string     `json:"node_id"`
	Hostname       string     `json:"hostname"`
	OSType         string     `json:"os_type"`
	PackageName    string     `json:"package_name"`
	CurrentVersion string     `json:"current_version"`
	TargetVersion  string     `json:"target_version"`
	AdvisoryID     string     `json:"advisory_id"`
	Severity       string     `json:"severity,omitempty"`
	Kind           string     `json:"kind"`
	Status         string     `json:"status"`
	ExitCode       *int       `json:"exit_code,omitempty"`
	Output         string     `json:"output,omitempty"`
	AvailableAt    time.Time  `json:"available_at"`
	CreatedAt      time.Time  `json:"created_at"`
	ClaimedAt      *time.Time `json:"claimed_at,omitempty"`
	FinishedAt     *time.Time `json:"finished_at,omitempty"`
}

// RolloutCounts is the fleet-wide task summary shown above the activity table.
type RolloutCounts struct {
	Pending    int        `json:"pending"`
	Running    int        `json:"running"`
	Succeeded  int        `json:"succeeded"`
	Failed     int        `json:"failed"`
	ServerTime time.Time  `json:"server_time"`
	LastTaskAt *time.Time `json:"last_task_at,omitempty"`
}

// PatchActionOutcome is returned after an operator approves, caches, pushes or
// rolls back patches on one endpoint.
type PatchActionOutcome struct {
	Action       string     `json:"action"`
	NodeID       string     `json:"node_id"`
	Updated      int        `json:"updated"`
	Blocked      bool       `json:"blocked"`
	Queued       bool       `json:"queued"`
	WithinWindow bool       `json:"within_window"`
	NextWindow   *time.Time `json:"next_window,omitempty"`
	Reason       string     `json:"reason,omitempty"`
}

// RingActionOutcome is returned after a rollout is started, paused, resumed,
// retried or rolled back.
type RingActionOutcome struct {
	RingID  string `json:"ring_id"`
	Name    string `json:"name"`
	Action  string `json:"action"`
	State   string `json:"state"`
	Updated int    `json:"updated"`
	Reason  string `json:"reason,omitempty"`
}

// RingUpdate creates or edits a staged rollout ring. Empty optional fields keep
// the existing value on PATCH and take the database default on create.
type RingUpdate struct {
	Name                  string  `json:"name"`
	PriorityOrder         int     `json:"priority_order"`
	AutoApproveSeverity   string  `json:"auto_approve_severity"`
	MaintenanceWindowCron string  `json:"maintenance_window_cron"`
	Timezone              string  `json:"timezone"`
	MaxFailurePercent     float64 `json:"max_failure_percent_threshold"`
	RebootPolicy          string  `json:"reboot_policy"`
	RequireSecondApproval *bool   `json:"require_second_approval"`
	RequireChangeTicket   *bool   `json:"require_change_ticket"`
	RebootWindowCron      string  `json:"reboot_window_cron"`
	RebootSLAHours        int     `json:"reboot_sla_hours"`
	Transactional         *bool   `json:"transactional"`
	AutoRollback          *bool   `json:"auto_rollback"`
}

// HealthProbe is an operator-defined post-install check. Kinds are typed so
// the server never stores or runs free-form shell text.
type HealthProbe struct {
	ID             string    `json:"id"`
	RingID         string    `json:"ring_id"`
	Name           string    `json:"name"`
	Kind           string    `json:"kind"`
	Target         string    `json:"target"`
	Expected       string    `json:"expected,omitempty"`
	TimeoutSeconds int       `json:"timeout_seconds"`
	Retries        int       `json:"retries"`
	Enabled        bool      `json:"enabled"`
	CreatedBy      string    `json:"created_by,omitempty"`
	CreatedAt      time.Time `json:"created_at"`
}

// ApprovalRequest is a gated operator action awaiting a second approver.
// RequestedBy and DecidedBy must differ; the store enforces four-eyes by
// rejecting self-approval even for super_admin. ChangeTicket holds the
// optional or ring-required Jira/ServiceNow reference.
type ApprovalRequest struct {
	ID           string          `json:"id"`
	Action       string          `json:"action"`
	TargetType   string          `json:"target_type"`
	TargetID     string          `json:"target_id"`
	TargetName   string          `json:"target_name"`
	RingID       string          `json:"ring_id,omitempty"`
	Payload      json.RawMessage `json:"payload,omitempty"`
	Summary      string          `json:"summary"`
	ChangeTicket string          `json:"change_ticket,omitempty"`
	Reason       string          `json:"reason,omitempty"`
	Status       string          `json:"status"`
	RequestedBy  string          `json:"requested_by"`
	RequestedIP  string          `json:"requested_ip,omitempty"`
	DecidedBy    string          `json:"decided_by,omitempty"`
	DecidedIP    string          `json:"decided_ip,omitempty"`
	DecisionNote string          `json:"decision_note,omitempty"`
	CreatedAt    time.Time       `json:"created_at"`
	DecidedAt    *time.Time      `json:"decided_at,omitempty"`
	ExecutedAt   *time.Time      `json:"executed_at,omitempty"`
	Result       json.RawMessage `json:"result,omitempty"`
	Error        string          `json:"error,omitempty"`
}

// EvidencePackRecord is the stored signed evidence pack metadata plus the
// immutable signed JSON download payload.
type EvidencePackRecord struct {
	ID           string    `json:"id"`
	NodeID       string    `json:"node_id"`
	NodeHostname string    `json:"node_hostname,omitempty"`
	Scope        string    `json:"scope"`
	Framework    string    `json:"framework"`
	GeneratedBy  string    `json:"generated_by"`
	Note         string    `json:"note,omitempty"`
	SignerKeyID  string    `json:"signer_key_id"`
	SHA256       string    `json:"sha256"`
	GeneratedAt  time.Time `json:"generated_at"`
	ExpiresAt    time.Time `json:"expires_at"`
	PayloadJSON  string    `json:"-"`
}

// HypervisorLink maps an enrolled endpoint to a hypervisor guest (for example
// a Proxmox LXC container or QEMU VM) discovered by MAC address.
type HypervisorLink struct {
	NodeID     string    `json:"node_id,omitempty"`
	Hostname   string    `json:"hostname,omitempty"`
	Provider   string    `json:"provider"`
	HostNode   string    `json:"host_node"`
	GuestType  string    `json:"guest_type"`
	VMID       int       `json:"vmid"`
	GuestName  string    `json:"guest_name"`
	MatchedBy  string    `json:"matched_by"`
	MACAddress string    `json:"mac_address,omitempty"`
	LastSeenAt time.Time `json:"last_seen_at,omitempty"`
}

// ProxmoxUpdate is the operator-editable Proxmox connection settings payload.
// TokenSecret is write-only: blank preserves the stored sealed secret.
type ProxmoxUpdate struct {
	BaseURL     string `json:"base_url"`
	TokenID     string `json:"token_id"`
	TokenSecret string `json:"token_secret"`
	TLSCAPEM    string `json:"tls_ca_pem"`
	TLSInsecure bool   `json:"tls_insecure"`
	Enabled     bool   `json:"enabled"`
}

// HypervisorIntegration is the non-secret view returned by the API.
type HypervisorIntegration struct {
	ID            string     `json:"id"`
	Provider      string     `json:"provider"`
	BaseURL       string     `json:"base_url"`
	TokenID       string     `json:"token_id"`
	SecretSet     bool       `json:"secret_set"`
	TLSCAPEM      string     `json:"tls_ca_pem"`
	TLSInsecure   bool       `json:"tls_insecure"`
	Enabled       bool       `json:"enabled"`
	LastTestedAt  *time.Time `json:"last_tested_at"`
	LastTestOK    *bool      `json:"last_test_ok"`
	LastTestError string     `json:"last_test_error"`
	UpdatedAt     time.Time  `json:"updated_at"`
}

type DirectoryIntegration struct {
	ID                string          `json:"id"`
	Host              string          `json:"host"`
	Port              int             `json:"port"`
	UseTLS            bool            `json:"use_tls"`
	BindDN            string          `json:"bind_dn"`
	BaseDN            string          `json:"base_dn"`
	OURingMappings    json.RawMessage `json:"ou_ring_mappings"`
	GroupRoleMappings json.RawMessage `json:"group_role_mappings"`
	UserFilter        string          `json:"user_filter"`
	ComputerFilter    string          `json:"computer_filter"`
	UsernameAttribute string          `json:"username_attribute"`
	SyncInterval      int             `json:"sync_interval_seconds"`
	Enabled           bool            `json:"enabled"`
	SecretSet         bool            `json:"secret_set"`
	TLSVerify         bool            `json:"tls_verify"`
	TLSCAPEM          string          `json:"tls_ca_pem"`
	LastSyncAt        *time.Time      `json:"last_sync_at"`
	LastError         string          `json:"last_error"`
}

type DirectoryUpdate struct {
	Host              string          `json:"host"`
	Port              int             `json:"port"`
	UseTLS            bool            `json:"use_tls"`
	BindDN            string          `json:"bind_dn"`
	BindPassword      string          `json:"bind_password"`
	BaseDN            string          `json:"base_dn"`
	OURingMappings    json.RawMessage `json:"ou_ring_mappings"`
	GroupRoleMappings json.RawMessage `json:"group_role_mappings"`
	UserFilter        string          `json:"user_filter"`
	ComputerFilter    string          `json:"computer_filter"`
	UsernameAttribute string          `json:"username_attribute"`
	SyncInterval      int             `json:"sync_interval_seconds"`
	Enabled           bool            `json:"enabled"`
	TLSCAPEM          string          `json:"tls_ca_pem"`
}

// DirectoryMapping maps an OU (kind=ou) or an AD group (kind=group) to a patch
// ring and optional node tag. It is stored as JSON on the integration row.
type DirectoryMapping struct {
	Match string `json:"match"`
	Kind  string `json:"kind"`
	Ring  string `json:"ring"`
	Tag   string `json:"tag"`
}

// GroupRoleMapping grants a local role to members of an LDAP/AD group.
type GroupRoleMapping struct {
	Group string `json:"group"`
	Role  string `json:"role"`
}

type CertificateRecord struct {
	Serial      string     `json:"serial"`
	NodeID      string     `json:"node_id"`
	Hostname    string     `json:"hostname"`
	Fingerprint string     `json:"fingerprint"`
	ExpiresAt   time.Time  `json:"expires_at"`
	RevokedAt   *time.Time `json:"revoked_at"`
	RevokedBy   string     `json:"revoked_by"`
	Reason      string     `json:"reason"`
	CreatedAt   time.Time  `json:"created_at"`
	State       string     `json:"state"`
}

type User struct {
	ID          string          `json:"id"`
	Email       string          `json:"email"`
	DisplayName string          `json:"display_name"`
	Role        string          `json:"role"`
	Source      string          `json:"source"`
	LDAPDN      string          `json:"ldap_dn"`
	LDAPGroups  json.RawMessage `json:"ldap_groups"`
	Disabled    bool            `json:"disabled"`
	PasswordSet bool            `json:"password_set"`
	LastLoginAt *time.Time      `json:"last_login_at"`
	CreatedAt   time.Time       `json:"created_at"`
}

type Role struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	Permissions json.RawMessage `json:"permissions"`
	UserCount   int             `json:"user_count"`
}

type LoginRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

type LoginResult struct {
	Token       string    `json:"token,omitempty"`
	ExpiresAt   time.Time `json:"expires_at,omitzero"`
	User        User      `json:"user,omitzero"`
	Role        string    `json:"role,omitempty"`
	Via         string    `json:"via,omitempty"`
	MfaRequired bool      `json:"mfa_required,omitempty"`
	Challenge   string    `json:"challenge,omitempty"`
	ChallengeAt time.Time `json:"challenge_expires_at,omitzero"`
}

type SessionInfo struct {
	ID         string    `json:"id"`
	IPAddress  string    `json:"ip_address"`
	CreatedAt  time.Time `json:"created_at"`
	LastSeenAt time.Time `json:"last_seen_at"`
	ExpiresAt  time.Time `json:"expires_at"`
	Current    bool      `json:"current"`
}

type CreateUserRequest struct {
	Email       string `json:"email"`
	DisplayName string `json:"display_name"`
	Password    string `json:"password"`
	Role        string `json:"role"`
}

type UpdateUserRequest struct {
	Role     string `json:"role"`
	Disabled *bool  `json:"disabled"`
	Password string `json:"password"`
}

type DirectorySyncResult struct {
	StartedAt       time.Time `json:"started_at"`
	FinishedAt      time.Time `json:"finished_at"`
	ComputersSeen   int       `json:"computers_seen"`
	ComputersMapped int       `json:"computers_mapped"`
	UsersSeen       int       `json:"users_seen"`
	UsersMapped     int       `json:"users_mapped"`
	GroupsSeen      int       `json:"groups_seen"`
	Warnings        []string  `json:"warnings"`
}

// DirectoryProbe is the optional body posted to the test/discover endpoints.
// Empty fields fall back to the stored integration and then to the environment
// defaults, so the console can probe an unsaved host without losing the sealed
// password that is already on the server.
type DirectoryProbe struct {
	Host              string  `json:"host"`
	Port              int     `json:"port"`
	UseTLS            *bool   `json:"use_tls"`
	BindDN            *string `json:"bind_dn"`
	BindPassword      string  `json:"bind_password"`
	BaseDN            *string `json:"base_dn"`
	ComputerFilter    string  `json:"computer_filter"`
	UserFilter        string  `json:"user_filter"`
	UsernameAttribute string  `json:"username_attribute"`
	TLSCAPEM          string  `json:"tls_ca_pem"`
}

// DirectoryComputer is one AD computer object returned by discovery.
type DirectoryComputer struct {
	Hostname      string   `json:"hostname"`
	FQDN          string   `json:"fqdn"`
	DN            string   `json:"dn"`
	OU            string   `json:"ou"`
	OS            string   `json:"os"`
	OSVersion     string   `json:"os_version"`
	OSServicePack string   `json:"os_service_pack"`
	Description   string   `json:"description"`
	Enabled       bool     `json:"enabled"`
	LastLogon     string   `json:"last_logon"`
	Groups        []string `json:"groups"`
	Ring          string   `json:"ring"`
	Tags          []string `json:"tags"`
	// Enrollment overlay: a discovered object is not a managed endpoint until
	// the agent registers. These fields separate "AD says the computer exists"
	// from "the agent is heartbeating right now".
	NodeID       string     `json:"node_id,omitempty"`
	Enrolled     bool       `json:"enrolled"`
	NodeStatus   string     `json:"node_status,omitempty"`
	AgentVersion string     `json:"agent_version,omitempty"`
	LastSeen     *time.Time `json:"last_seen,omitempty"`
	LastSeenAgo  *int64     `json:"last_seen_seconds_ago,omitempty"`
}

// DeploymentTarget is one selected AD computer with its live enrollment
// overlay. The static fields are stored with the job; the overlay is computed
// on every read so progress cannot go stale.
type DeploymentTarget struct {
	Hostname     string     `json:"hostname"`
	FQDN         string     `json:"fqdn,omitempty"`
	OU           string     `json:"ou,omitempty"`
	OS           string     `json:"os,omitempty"`
	Ring         string     `json:"ring,omitempty"`
	NodeID       string     `json:"node_id,omitempty"`
	Enrolled     bool       `json:"enrolled"`
	AgentState   string     `json:"agent_state"`
	AgentVersion string     `json:"agent_version,omitempty"`
	LastSeen     *time.Time `json:"last_seen,omitempty"`
	LastSeenAgo  *int64     `json:"last_seen_seconds_ago,omitempty"`
}

// DeploymentJob is the auditable deployment ledger row. It stores the selected
// targets and ring; commands and the one-use token are only returned once at
// creation (the token is also sealed inside the artifact archive).
type DeploymentJob struct {
	ID            string             `json:"id"`
	Method        string             `json:"method"`
	RingID        string             `json:"ring_id"`
	Status        string             `json:"status"`
	CreatedBy     string             `json:"created_by"`
	TokenID       string             `json:"-"`
	TokensPrefix  string             `json:"token_prefix"`
	ArtifactName  string             `json:"artifact_name"`
	Targets       []DeploymentTarget `json:"targets"`
	TargetCount   int                `json:"target_count"`
	EnrolledCount int                `json:"enrolled_count"`
	OnlineCount   int                `json:"online_count"`
	PendingCount  int                `json:"pending_count"`
	Progress      int                `json:"progress_percent"`
	DispatchedAt  *time.Time         `json:"dispatched_at,omitempty"`
	LastError     string             `json:"last_error,omitempty"`
	CreatedAt     time.Time          `json:"created_at"`
	UpdatedAt     time.Time          `json:"updated_at"`
}

// NodeEnrollmentState is the small lookup used to overlay live agent state on
// discovered computers and deployment targets.
type NodeEnrollmentState struct {
	NodeID       string     `json:"node_id"`
	Hostname     string     `json:"hostname"`
	Enrolled     bool       `json:"enrolled"`
	Status       string     `json:"status"`
	AgentVersion string     `json:"agent_version"`
	RingID       string     `json:"ring_id"`
	LastSeen     *time.Time `json:"last_seen"`
	LastSeenAgo  *int64     `json:"last_seen_seconds_ago"`
}

// DirectoryDiscovery is the response for a live computer/OU browser.
type DirectoryDiscovery struct {
	OK            bool                `json:"ok"`
	BaseDN        string              `json:"base_dn"`
	Filter        string              `json:"filter"`
	Count         int                 `json:"count"`
	EnrolledCount int                 `json:"enrolled_count"`
	OnlineCount   int                 `json:"online_count"`
	PendingCount  int                 `json:"pending_count"`
	Computers     []DirectoryComputer `json:"computers"`
	Warnings      []string            `json:"warnings"`
	Details       map[string]string   `json:"details"`
}

// BundleTransfer is one row in the air-gap transfer ledger. The archive
// itself is a signed .tar.zst on the bundle volume.
type BundleTransfer struct {
	ID                string    `json:"id"`
	Filename          string    `json:"filename"`
	Direction         string    `json:"direction"`
	SizeBytes         int64     `json:"size_bytes"`
	SHA256            string    `json:"sha256"`
	Status            string    `json:"status"`
	FileCount         int       `json:"file_count"`
	ArtifactCount     int       `json:"artifact_count"`
	SignerFingerprint string    `json:"signer_fingerprint"`
	CreatedBy         string    `json:"created_by"`
	Error             string    `json:"error"`
	CreatedAt         time.Time `json:"created_at"`
}

type DistributionTotals struct {
	Nodes       int   `json:"nodes"`
	Online      int   `json:"online"`
	CacheBytes  int64 `json:"cache_bytes"`
	OpenVulns   int   `json:"open_vulnerabilities"`
	KEVVulns    int   `json:"kev_vulnerabilities"`
	Enrolled24h int   `json:"enrolled_last_24h"`
}

// AISettings is the non-secret view of the optional model endpoint. The API
// key is never serialised; api_key_set only says whether one is stored.
type AISettings struct {
	Enabled   bool       `json:"enabled"`
	BaseURL   string     `json:"base_url"`
	Model     string     `json:"model"`
	APIKeySet bool       `json:"api_key_set"`
	Source    string     `json:"source"` // database, environment or disabled
	UpdatedBy string     `json:"updated_by,omitempty"`
	UpdatedAt *time.Time `json:"updated_at,omitempty"`
}

// AIUpdate is the operator-supplied settings payload. An empty APIKey keeps
// the stored key; ClearAPIKey removes it.
type AIUpdate struct {
	Enabled     bool   `json:"enabled"`
	BaseURL     string `json:"base_url"`
	Model       string `json:"model"`
	APIKey      string `json:"api_key"`
	ClearAPIKey bool   `json:"clear_api_key"`
}

// AIHistoryMessage is one prior turn supplied by the browser. The server never
// persists the text; only a length is written to the audit trail.
type AIHistoryMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

// AIChatRequest is the single copilot entry point used by the dashboard.
type AIChatRequest struct {
	Prompt    string             `json:"prompt"`
	Mode      string             `json:"mode"`
	NodeID    string             `json:"node_id"`
	Stderr    string             `json:"stderr"`
	AppName   string             `json:"app_name"`
	AppOS     string             `json:"app_os"`
	Installer string             `json:"installer"`
	History   []AIHistoryMessage `json:"history"`
}

// AIChatResponse distinguishes a real model completion from the built-in
// deterministic analysis so the console can label the answer honestly.
type AIChatResponse struct {
	Answer      string `json:"answer"`
	Model       string `json:"model"`
	Source      string `json:"source"` // model or local
	Configured  bool   `json:"configured"`
	Mode        string `json:"mode"`
	LatencyMS   int64  `json:"latency_ms"`
	ContextNote string `json:"context_note,omitempty"`
}

// TrendPoint is one day of exposure history for the overview chart.
type TrendPoint struct {
	Date            string `json:"date"`
	Vulnerabilities int    `json:"vulnerabilities"`
	Patches         int    `json:"patches"`
}

// NodePresence is one debounced agent presence record. It is kept in Redis
// per heartbeat and flushed to nodes in batches.
type NodePresence struct {
	NodeID         string
	Status         string
	PendingReboot  *bool
	Arch           string
	OSType         string
	IPAddress      string
	OSBuild        string
	AgentVersion   string
	KernelVersion  string
	AgentPrivilege string
	NetworkMode    string
}

// AgentSyncRequest is the v2 sync payload an agent sends on every cycle. It
// carries presence, metadata updates and the results of finished tasks in one
// request; the response carries any newly claimed tasks.
type AgentSyncRequest struct {
	NodeID         string            `json:"node_id,omitempty"`
	Status         string            `json:"status,omitempty"`
	PendingReboot  *bool             `json:"pending_reboot,omitempty"`
	Arch           string            `json:"arch,omitempty"`
	OSType         string            `json:"os_type,omitempty"`
	IPAddress      string            `json:"ip_address,omitempty"`
	OSBuild        string            `json:"os_build,omitempty"`
	AgentVersion   string            `json:"agent_version,omitempty"`
	KernelVersion  string            `json:"kernel_version,omitempty"`
	AgentPrivilege string            `json:"agent_privilege,omitempty"`
	NetworkMode    string            `json:"network_mode,omitempty"`
	Protocol       string            `json:"protocol,omitempty"`
	LongPoll       bool              `json:"long_poll,omitempty"`
	Results        []AgentSyncResult `json:"results,omitempty"`
}

// AgentSyncResult reports one finished task inside a sync request.
type AgentSyncResult struct {
	TaskID   string `json:"task_id"`
	Status   string `json:"status"`
	ExitCode *int   `json:"exit_code,omitempty"`
	Output   string `json:"output,omitempty"`
}

// AgentSyncResponse is the v2 sync reply: newly claimed tasks plus the cadence
// and long-poll settings the agent should use for its next cycle.
type AgentSyncResponse struct {
	Protocol                 string      `json:"protocol"`
	ServerTime               time.Time   `json:"server_time"`
	Tasks                    []AgentTask `json:"tasks"`
	HeartbeatIntervalSeconds int         `json:"heartbeat_interval_seconds"`
	JitterSeconds            int         `json:"jitter_seconds"`
	LongPollSeconds          int         `json:"long_poll_seconds"`
	ResultsAccepted          int         `json:"results_accepted"`
}
