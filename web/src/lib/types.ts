export type ViewId =
  | "overview"
  | "guide"
  | "endpoints"
  | "vulnerabilities"
  | "rings"
  | "cache"
  | "catalogue"
  | "deploy"
  | "security"
  | "approvals"
  | "alerts"
  | "audit"
  | "copilot";

export interface InstalledApp {
  id: string;
  node_id: string;
  name: string;
  version: string;
  publisher: string;
  source_manager: string;
  cpe_string: string;
  ecosystem?: string;
  install_date?: string | null;
  last_scanned?: string | null;
}

export interface Patch {
  id: string;
  node_id: string;
  patch_cache_id?: string | null;
  package_name: string;
  current_version: string;
  target_version: string;
  severity: string;
  advisory_id: string;
  is_security: boolean;
  status: string;
  exit_code?: number | null;
  error_log?: string;
  installed_at?: string | null;
  created_at?: string;
  updated_at?: string;
}

export interface NodeVuln {
  cve_id: string;
  cvss_v3_score: number;
  epss_score: number;
  severity: string;
  description: string;
  is_cisa_kev: boolean;
  status: string;
  detected_at?: string | null;
  remediated_at?: string | null;
}

export interface ComplianceCheck {
  node_id?: string;
  check_id: string;
  category: string;
  title: string;
  status: "pass" | "fail" | string;
  evidence: string;
  remediation_hint?: string;
  checked_at?: string;
}

export interface Node {
  id: string;
  hostname: string;
  fqdn: string;
  ad_ou: string;
  os_type: string;
  os_version: string;
  os_build: string;
  kernel_version: string;
  arch: string;
  ip_address: string;
  mac_address: string;
  agent_version: string;
  agent_privilege?: string;
  enrolled: boolean;
  network_mode: string;
  ring_id: string;
  status: string;
  pending_reboot: boolean;
  pending_reboot_since?: string | null;
  reboot_deferrals?: number;
  reboot_deferred_until?: string | null;
  virtualization?: string;
  kernel_before?: string;
  rebooted_at?: string | null;
  boot_id?: string;
  snapshot_providers?: string[];
  hypervisor?: HypervisorLink;
  last_seen?: string | null;
  last_seen_seconds_ago?: number | null;
  tags?: unknown;
  created_at?: string;
  updated_at?: string;
  installed_apps_count: number;
  pending_patches_count: number;
  open_vulnerabilities_count: number;
  critical_vulnerabilities_count: number;
  installed_apps?: InstalledApp[];
  patches?: Patch[];
  vulnerabilities?: NodeVuln[];
  compliance_checks?: ComplianceCheck[];
}

export interface Vulnerability {
  cve_id: string;
  cvss_v3_score: number;
  epss_score: number;
  severity: string;
  description: string;
  affected_cpe: string;
  fixed_version: string;
  is_cisa_kev: boolean;
  published_at?: string | null;
  created_at?: string;
  updated_at?: string;
}

export interface AppRelease {
  id: string;
  app_key: string;
  app_name?: string;
  platform: string;
  version: string;
  cache_id: string;
  file_name: string;
  sha256: string;
  silent_args: string[];
  uninstall_args: string[];
  rollback_mode: string;
  published: boolean;
  published_by: string;
  created_at: string;
  updated_at: string;
}

export interface CatalogueApp {
  app_key: string;
  name: string;
  vendor: string;
  category: string;
  description: string;
  homepage: string;
  platforms: string[];
  detect_names: string[];
  releases: AppRelease[];
  created_at: string;
  updated_at: string;
}

export interface AppCatalogueResponse {
  apps: CatalogueApp[];
  total: number;
  release_count: number;
  key_id: string;
  public_key_base64: string;
  manifest_url: string;
  signing_key_url: string;
  note: string;
}

export interface AppReleaseInput {
  app_key: string;
  platform: string;
  version: string;
  cache_id: string;
  silent_args: string[];
  uninstall_args: string[];
  rollback_mode: string;
}

export interface PatchCacheItem {
  id: string;
  os_type: string;
  package_name: string;
  version: string;
  advisory_or_kb_id: string;
  minio_object_key: string;
  sha256_hash: string;
  file_size_bytes: number;
  download_status: string;
  last_accessed_at?: string | null;
  cached_at?: string | null;
  created_at?: string;
}

export interface Ring {
  id: string;
  name: string;
  priority_order: number;
  auto_approve_severity: string;
  maintenance_window_cron: string;
  timezone: string;
  max_failure_percent_threshold: number;
  reboot_policy: string;
  require_second_approval: boolean;
  require_change_ticket: boolean;
  reboot_window_cron: string;
  reboot_sla_hours: number;
  transactional: boolean;
  auto_rollback: boolean;
  node_count: number;
  state: string;
  pause_reason: string;
  total_patches: number;
  completed_patches: number;
  failures: number;
  progress: number;
  within_window: boolean;
  next_window?: string | null;
  started_at?: string | null;
  updated_at?: string | null;
  pending_tasks: number;
  running_tasks: number;
  succeeded_tasks: number;
  failed_tasks: number;
  last_error?: string;
  last_error_at?: string | null;
  last_task_at?: string | null;
}

export interface RingActivity {
  patch_id?: string;
  id: string;
  ring_id: string;
  ring_name: string;
  node_id: string;
  hostname: string;
  os_type: string;
  package_name: string;
  current_version: string;
  target_version: string;
  advisory_id: string;
  severity?: string;
  kind: string;
  status: string;
  exit_code?: number | null;
  output?: string;
  available_at: string;
  created_at: string;
  claimed_at?: string | null;
  finished_at?: string | null;
}

export interface RolloutCounts {
  pending: number;
  running: number;
  succeeded: number;
  failed: number;
  server_time: string;
  last_task_at?: string | null;
}

export interface RingActivityResponse {
  activity: RingActivity[];
  summary: RolloutCounts;
  total: number;
}

export interface EnrollmentToken {
  id: string;
  token_prefix: string;
  note: string;
  max_uses: number;
  uses: number;
  revoked: boolean;
  expires_at: string;
  used_at?: string | null;
  created_at: string;
  state: string;
  token?: string;
}

export interface APIToken {
  id: string;
  name: string;
  token_prefix: string;
  scope: "read-only" | "patch-operator" | string;
  created_by: string;
  expires_at?: string | null;
  revoked_at?: string | null;
  revoked_by?: string;
  last_used_at?: string | null;
  last_used_ip?: string;
  created_at: string;
  state: string;
  token?: string;
}

export interface APITokenList {
  api_tokens: APIToken[];
  total: number;
  scopes: string[];
}

export interface AuditLog {
  id: number;
  actor_id: string;
  actor_type: string;
  action: string;
  target_type: string;
  target_id: string;
  metadata?: unknown;
  ip_address: string;
  created_at: string;
}

export interface CertificateRecord {
  serial: string;
  node_id: string;
  hostname: string;
  fingerprint: string;
  expires_at: string;
  revoked_at?: string | null;
  revoked_by: string;
  reason: string;
  created_at: string;
  state: string;
}

export interface DeploymentTarget {
  hostname: string;
  fqdn?: string;
  ou?: string;
  os?: string;
  ring?: string;
  node_id?: string;
  enrolled: boolean;
  agent_state: string;
  agent_version?: string;
  last_seen?: string | null;
  last_seen_seconds_ago?: number | null;
}

export interface DeploymentJob {
  id: string;
  method: string;
  ring_id: string;
  status: string;
  created_by: string;
  token_prefix: string;
  artifact_name: string;
  targets: DeploymentTarget[];
  target_count: number;
  enrolled_count: number;
  online_count: number;
  pending_count: number;
  progress_percent: number;
  dispatched_at?: string | null;
  last_error?: string;
  created_at: string;
  updated_at: string;
}

export interface BundleTransfer {
  id: string;
  filename: string;
  direction: string;
  size_bytes: number;
  sha256: string;
  status: string;
  file_count: number;
  artifact_count: number;
  signer_fingerprint: string;
  created_by: string;
  error: string;
  created_at: string;
}

export interface FeedState {
  feed: string;
  status: string;
  records: number;
  error: string;
  last_attempt_at?: string | null;
  last_success_at?: string | null;
}

export interface DirectoryIntegration {
  id: string;
  host: string;
  port: number;
  use_tls: boolean;
  bind_dn: string;
  base_dn: string;
  ou_ring_mappings?: unknown;
  group_role_mappings?: unknown;
  user_filter?: string;
  computer_filter?: string;
  username_attribute?: string;
  sync_interval_seconds: number;
  enabled: boolean;
  secret_set: boolean;
  tls_verify?: boolean;
  tls_ca_pem?: string;
  last_sync_at?: string | null;
  last_error?: string;
}

export interface EvidencePackRecord {
  id: string;
  node_id: string;
  node_hostname?: string;
  scope: string;
  framework: string;
  generated_by: string;
  note?: string;
  signer_key_id: string;
  sha256: string;
  generated_at: string;
  expires_at: string;
}

export interface ProxmoxIntegration {
  id: string;
  provider: string;
  base_url: string;
  token_id: string;
  secret_set: boolean;
  tls_ca_pem: string;
  tls_insecure: boolean;
  enabled: boolean;
  last_tested_at?: string | null;
  last_test_ok?: boolean | null;
  last_test_error?: string;
  updated_at?: string;
}

export interface HypervisorLink {
  node_id?: string;
  hostname?: string;
  provider: string;
  host_node: string;
  guest_type: "lxc" | "qemu" | string;
  vmid: number;
  guest_name?: string;
  matched_by?: string;
  mac_address?: string;
  last_seen_at?: string;
}

export interface ProxmoxIntegrationState {
  integration: ProxmoxIntegration | null;
  links: HypervisorLink[];
}

export interface DistributionTotals {
  nodes: number;
  online: number;
  cache_bytes: number;
  open_vulnerabilities: number;
  kev_vulnerabilities: number;
  enrolled_last_24h: number;
}

export interface PkiStatus {
  root_ca_configured?: boolean;
  root_ca_pem?: string;
  root_ca_fingerprint?: string;
  root_ca_expires_at?: string;
  revoked_serials?: number;
  issued_serials?: number;
  note?: string;
}

export interface SessionInfo {
  id: string;
  ip_address: string;
  created_at: string;
  last_seen_at: string;
  expires_at: string;
  current: boolean;
}

export interface AISettings {
  enabled: boolean;
  base_url: string;
  model: string;
  api_key_set: boolean;
  source: "database" | "environment" | "disabled" | string;
  updated_by?: string;
  updated_at?: string | null;
}

export interface AIChatResponse {
  answer: string;
  model: string;
  source: "model" | "local" | string;
  configured: boolean;
  mode: string;
  latency_ms: number;
  context_note?: string;
}

export interface UserRecord {
  id: string;
  email: string;
  display_name: string;
  role: string;
  source: string;
  ldap_dn: string;
  ldap_groups?: unknown;
  disabled: boolean;
  password_set: boolean;
  last_login_at?: string | null;
  created_at: string;
}

export interface RoleRecord {
  name: string;
  description: string;
  permissions: string[];
  user_count: number;
}

export interface MfaStatus {
  enabled: boolean;
  pending?: boolean;
  can_enroll?: boolean;
  reason?: string;
  confirmed_at?: string | null;
  last_used_at?: string | null;
  recovery_codes_remaining?: number;
}

export interface MfaEnrollment {
  secret: string;
  otpauth_url: string;
  digits: number;
  period: number;
  issuer: string;
}

export interface MfaConfirmResult {
  enabled: boolean;
  recovery_codes: string[];
  notice: string;
}

export interface NotificationChannel {
  id: string;
  name: string;
  kind: string;
  chat_id?: string;
  url: string;
  events: string[];
  enabled: boolean;
  secret_set: boolean;
  created_at: string;
  updated_at: string;
}

export interface NotificationDelivery {
  id: number;
  channel_id?: string;
  channel_name: string;
  event: string;
  subject: string;
  status: "delivered" | "failed";
  attempts: number;
  response_code?: number | null;
  error: string;
  payload: unknown;
  created_at: string;
  delivered_at?: string | null;
}

export interface AlertSettings {
  channels: NotificationChannel[];
  deliveries: NotificationDelivery[];
  events: string[];
}

export interface AlertChannelInput {
  name: string;
  kind: string;
  url: string;
  chat_id?: string;
  secret?: string;
  events: string[];
  enabled?: boolean;
}

export interface AlertChannelCreateResult {
  channel: NotificationChannel;
  signing_secret?: string;
  notice?: string;
}

export interface NotificationTestResult {
  delivered: boolean;
  status_code?: number;
  attempts: number;
  duration_ms?: number;
  error?: string;
}

export interface TrendPoint {
  date: string;
  vulnerabilities: number;
  patches: number;
}

export interface FleetSnapshot {
  serverVersion: string;
  totals: DistributionTotals;
  nodes: Node[];
  vulnerabilities: Vulnerability[];
  cache: PatchCacheItem[];
  rings: Ring[];
  tokens: EnrollmentToken[];
  audit: AuditLog[];
  certificates: CertificateRecord[];
  deployments: DeploymentJob[];
  bundles: BundleTransfer[];
  feeds: FeedState[];
  directory: DirectoryIntegration | null;
  proxmox?: ProxmoxIntegrationState;
  pki: PkiStatus | null;
  sessions: SessionInfo[];
  trend?: TrendPoint[];
  role: string;
  permissions: string[];
}

export type Mode = "live";


export type ApprovalStatus = "pending" | "approved" | "rejected" | "executed" | "failed";

export interface ApprovalRequest {
  id: string;
  action: "patch.push" | "node.reboot" | "node.host_reboot" | string;
  target_type: string;
  target_id: string;
  target_name: string;
  ring_id?: string;
  payload?: Record<string, unknown>;
  summary: string;
  change_ticket?: string;
  reason?: string;
  status: ApprovalStatus | string;
  requested_by: string;
  requested_ip?: string;
  decided_by?: string;
  decided_ip?: string;
  decision_note?: string;
  created_at: string;
  decided_at?: string | null;
  executed_at?: string | null;
  result?: Record<string, unknown>;
  error?: string;
}

export interface ApprovalListResponse {
  requests: ApprovalRequest[];
  approvals: ApprovalRequest[];
  pending: number;
  total: number;
}

export interface HealthProbe {
  id: string;
  ring_id: string;
  name: string;
  kind: "systemd-active" | "tcp-port" | "http-get" | "process-alive";
  target: string;
  expected?: string;
  timeout_seconds: number;
  retries: number;
  enabled: boolean;
  created_by?: string;
  created_at: string;
}
