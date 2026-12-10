#![allow(dead_code)]

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Severity::Critical => "Critical",
            Severity::High => "High",
            Severity::Medium => "Medium",
            Severity::Low => "Low",
        }
    }
    pub fn rank(self) -> u8 {
        match self {
            Severity::Critical => 4,
            Severity::High => 3,
            Severity::Medium => 2,
            Severity::Low => 1,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum NodeStatus {
    Online,
    Offline,
    Patching,
}

impl NodeStatus {
    pub fn label(self) -> &'static str {
        match self {
            NodeStatus::Online => "Online",
            NodeStatus::Offline => "Offline",
            NodeStatus::Patching => "Patching",
        }
    }
}

/// The agent's actual management state. A discovered AD computer is not the
/// same thing as an offline agent: it has no installed agent and has never
/// sent a heartbeat, even when the computer itself is switched on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AgentState {
    Online,
    Offline,
    PendingEnrollment,
    AdDisabled,
}

impl AgentState {
    pub fn label(self) -> &'static str {
        match self {
            AgentState::Online => "Online",
            AgentState::Offline => "Offline",
            AgentState::PendingEnrollment => "Pending enrollment",
            AgentState::AdDisabled => "AD disabled",
        }
    }
    pub fn short(self) -> &'static str {
        match self {
            AgentState::Online => "ONLINE",
            AgentState::Offline => "OFFLINE",
            AgentState::PendingEnrollment => "PENDING AGENT",
            AgentState::AdDisabled => "AD DISABLED",
        }
    }
    pub fn is_managed(self) -> bool {
        matches!(self, AgentState::Online | AgentState::Offline)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PatchStatus {
    Pending,
    Approved,
    Caching,
    Ready,
    Installing,
    Installed,
    Failed,
    RolledBack,
}

impl PatchStatus {
    pub fn label(self) -> &'static str {
        match self {
            PatchStatus::Pending => "Pending",
            PatchStatus::Approved => "Approved",
            PatchStatus::Caching => "Caching",
            PatchStatus::Ready => "Cached ready",
            PatchStatus::Installing => "Installing",
            PatchStatus::Installed => "Installed",
            PatchStatus::Failed => "Failed",
            PatchStatus::RolledBack => "Rolled back",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum VulnStatus {
    Open,
    Remediated,
    AcceptedRisk,
}

impl VulnStatus {
    pub fn label(self) -> &'static str {
        match self {
            VulnStatus::Open => "Open",
            VulnStatus::Remediated => "Remediated",
            VulnStatus::AcceptedRisk => "Accepted risk",
        }
    }
}

#[derive(Clone)]
pub struct Patch {
    pub kb: String,
    pub title: String,
    pub severity: Severity,
    pub size_mb: f32,
    pub status: PatchStatus,
    pub security: bool,
    pub cve: Option<String>,
}

#[derive(Clone)]
pub struct InstalledApp {
    pub name: String,
    pub version: String,
    pub publisher: String,
    pub cpe: String,
}

#[derive(Clone)]
pub struct CheckState {
    pub id: String,
    pub category: String,
    pub title: String,
    pub pass: bool,
    pub evidence: String,
    pub hint: String,
}

#[derive(Clone)]
pub struct Node {
    pub id: String,
    pub hostname: String,
    pub fqdn: String,
    pub ou: String,
    pub os: String,
    pub os_label: String,
    pub os_version: String,
    pub build: String,
    pub kernel: String,
    pub arch: String,
    pub ip: String,
    pub mac: String,
    pub agent_version: String,
    pub enrolled: bool,
    pub mode: String,
    pub ring: String,
    pub status: NodeStatus,
    pub reboot: bool,
    pub last_seen: String,
    pub tags: Vec<String>,
    pub patches: Vec<Patch>,
    pub apps: Vec<InstalledApp>,
    pub cves: Vec<String>,
    pub checks: Vec<CheckState>,
    pub risk: u8,
    pub cpu: f32,
    pub memory: f32,
    pub disk: f32,
    pub uptime: String,
}

impl Node {
    /// A directory import without an agent secret is "pending enrollment", not
    /// an offline heartbeat. This is the single definition used by the fleet
    /// table, filters, drawer and dashboard counters.
    pub fn agent_state(&self) -> AgentState {
        if !self.enrolled {
            AgentState::PendingEnrollment
        } else {
            match self.status {
                NodeStatus::Online | NodeStatus::Patching => AgentState::Online,
                NodeStatus::Offline => AgentState::Offline,
            }
        }
    }

    pub fn heartbeat_label(&self) -> &str {
        if !self.enrolled {
            "Never"
        } else if self.last_seen.trim().is_empty() {
            "—"
        } else {
            &self.last_seen
        }
    }

    pub fn pending_patches(&self) -> usize {
        self.patches
            .iter()
            .filter(|p| {
                matches!(
                    p.status,
                    PatchStatus::Pending
                        | PatchStatus::Approved
                        | PatchStatus::Caching
                        | PatchStatus::Ready
                )
            })
            .count()
    }
    pub fn failed_checks(&self) -> usize {
        self.checks.iter().filter(|c| !c.pass).count()
    }
    pub fn compliance(&self) -> u8 {
        if self.checks.is_empty() {
            return 0;
        }
        ((self.checks.iter().filter(|c| c.pass).count() as f32 / self.checks.len() as f32)
            * 100.0)
            .round() as u8
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum RingState {
    Complete,
    InProgress,
    Scheduled,
    Paused,
    RolledBack,
}

impl RingState {
    pub fn label(self) -> &'static str {
        match self {
            RingState::Complete => "Complete",
            RingState::InProgress => "In progress",
            RingState::Scheduled => "Scheduled",
            RingState::Paused => "Paused",
            RingState::RolledBack => "Rolled back",
        }
    }
}

#[derive(Clone)]
pub struct Ring {
    pub id: String,
    pub name: String,
    pub priority: u8,
    pub auto_approve: String,
    pub window: String,
    pub threshold: f32,
    pub reboot_policy: String,
    pub nodes: u32,
    pub progress: f32,
    pub state: RingState,
    pub failures: u32,
    pub total: u32,
    pub logs: Vec<String>,
}

#[derive(Clone)]
pub struct CacheItem {
    pub name: String,
    pub platform: String,
    pub version: String,
    pub size: String,
    pub object: String,
    pub sha: String,
    pub status: String,
    pub progress: f32,
    pub last_access: String,
}

#[derive(Clone)]
pub struct Upstream {
    pub name: String,
    pub detail: String,
    pub last_sync: String,
    pub item_count: String,
    pub ok: bool,
}

#[derive(Clone)]
pub struct Vuln {
    pub cve: String,
    pub title: String,
    pub cvss: f32,
    pub epss: f32,
    pub kev: bool,
    pub severity: Severity,
    pub affected: String,
    pub fixed: String,
    pub status: VulnStatus,
    pub nodes: u32,
}

#[derive(Clone)]
pub struct AuditEntry {
    pub time: String,
    pub actor: String,
    pub actor_type: String,
    pub action: String,
    pub target: String,
    pub ip: String,
}

#[derive(Clone)]
pub struct Activity {
    pub time: String,
    pub text: String,
    pub kind: ActivityKind,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ActivityKind {
    Success,
    Warning,
    Info,
    Danger,
}

#[derive(Clone)]
pub struct Bundle {
    pub name: String,
    pub size: String,
    pub created: String,
    pub direction: String,
    pub signed: bool,
}

#[derive(Clone)]
pub struct EnrollmentToken {
    pub id: String,
    pub token: String,
    pub created: String,
    pub expires: String,
    pub uses: String,
    pub state: String,
}

#[derive(Clone)]
pub struct SecurityCert {
    pub serial: String,
    pub host: String,
    pub fingerprint: String,
    pub expires: String,
    pub state: String,
    pub reason: String,
}

#[derive(Clone)]
pub struct RoleMatrix {
    pub name: String,
    pub label: String,
    pub description: String,
    pub permissions: Vec<String>,
    pub members: u32,
}

#[derive(Clone)]
pub struct Operator {
    pub name: String,
    pub email: String,
    pub role: String,
    pub source: String,
    pub last_login: String,
    pub state: String,
}

#[derive(Clone)]
pub struct CertificateAuthority {
    pub fingerprint: String,
    pub valid_until: String,
    pub active: u32,
    pub revoked: u32,
    pub enabled: bool,
}

#[derive(Clone)]
pub struct DirectoryState {
    pub host: String,
    pub port: u16,
    pub use_tls: bool,
    pub base_dn: String,
    pub bind_dn: String,
    pub password_set: bool,
    pub sync_minutes: u32,
    pub last_sync: String,
    pub last_error: String,
    pub computer_filter: String,
    pub tls_ca_pem: String,
    /// One "AD group=role" mapping per entry, shown as a compact text field.
    pub group_roles: String,
    pub mappings: Vec<(String, String, String, String)>,
}

#[derive(Clone, Default)]
pub struct DirectoryComputer {
    pub hostname: String,
    pub fqdn: String,
    pub dn: String,
    pub ou: String,
    pub os: String,
    pub os_version: String,
    pub os_service_pack: String,
    pub description: String,
    pub enabled: bool,
    pub last_logon: String,
    pub ring: String,
    pub tags: Vec<String>,
    pub node_id: String,
    pub enrolled: bool,
    pub node_status: String,
    pub agent_version: String,
    pub last_seen: String,
}

impl DirectoryComputer {
    pub fn agent_state(&self) -> AgentState {
        if !self.enabled {
            AgentState::AdDisabled
        } else if !self.enrolled {
            AgentState::PendingEnrollment
        } else if self.node_status.eq_ignore_ascii_case("online")
            || self.node_status.eq_ignore_ascii_case("patching")
            || self.node_status.eq_ignore_ascii_case("reboot_required")
        {
            AgentState::Online
        } else {
            AgentState::Offline
        }
    }

    pub fn heartbeat_label(&self) -> &str {
        if !self.enrolled {
            "Never"
        } else if self.last_seen.trim().is_empty() {
            "—"
        } else {
            &self.last_seen
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum DeployMethod {
    Gpo,
    WinRm,
    Ssh,
    Ansible,
}

impl DeployMethod {
    pub fn id(self) -> &'static str {
        match self {
            DeployMethod::Gpo => "gpo",
            DeployMethod::WinRm => "winrm",
            DeployMethod::Ssh => "ssh",
            DeployMethod::Ansible => "ansible",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            DeployMethod::Gpo => "Group Policy",
            DeployMethod::WinRm => "WinRM / PowerShell",
            DeployMethod::Ssh => "SSH",
            DeployMethod::Ansible => "Ansible",
        }
    }
    pub fn language(self) -> &'static str {
        match self {
            DeployMethod::Gpo => "powershell",
            DeployMethod::WinRm => "powershell",
            DeployMethod::Ssh => "bash",
            DeployMethod::Ansible => "bash",
        }
    }
    pub fn description(self) -> &'static str {
        match self {
            DeployMethod::Gpo => "Central Store package + startup script",
            DeployMethod::WinRm => "Run from an elevated domain workstation",
            DeployMethod::Ssh => "Run from a control host with SSH keys",
            DeployMethod::Ansible => "Inventory and playbook for Linux/macOS",
        }
    }
}

#[derive(Clone)]
pub struct DeploymentTarget {
    pub hostname: String,
    pub fqdn: String,
    pub ou: String,
    pub os: String,
    pub ring: String,
    pub enrolled: bool,
    pub agent_state: AgentState,
    pub last_seen: String,
}

#[derive(Clone)]
pub struct Deployment {
    pub id: String,
    pub method: DeployMethod,
    pub ring: String,
    pub status: String,
    pub created_by: String,
    pub token_prefix: String,
    pub artifact_name: String,
    pub target_count: usize,
    pub enrolled: usize,
    pub online: usize,
    pub pending: usize,
    pub progress: u8,
    pub created: String,
    pub dispatched: String,
    pub targets: Vec<DeploymentTarget>,
}

impl Deployment {
    pub fn status_label(&self) -> &'static str {
        match self.status.as_str() {
            "ready" => "Ready to run",
            "dispatched" => "Dispatched",
            "complete" => "Complete",
            "cancelled" => "Cancelled",
            "failed" => "Failed",
            _ => "Ready to run",
        }
    }
    pub fn state_key(&self) -> &'static str {
        match self.status.as_str() {
            "complete" => "complete",
            "cancelled" | "failed" => "failed",
            "dispatched" => "running",
            _ => "ready",
        }
    }
}

#[derive(Clone)]
pub struct DeployCommand {
    pub label: String,
    pub language: String,
    pub body: String,
    pub note: String,
}

pub struct Demo {
    pub deployments: Vec<Deployment>,
    pub nodes: Vec<Node>,
    pub rings: Vec<Ring>,
    pub cache: Vec<CacheItem>,
    pub upstreams: Vec<Upstream>,
    pub vulns: Vec<Vuln>,
    pub audit: Vec<AuditEntry>,
    pub activity: Vec<Activity>,
    pub bundles: Vec<Bundle>,
    pub tokens: Vec<EnrollmentToken>,
    pub certificates: Vec<SecurityCert>,
    pub roles: Vec<RoleMatrix>,
    pub operators: Vec<Operator>,
    pub directory: DirectoryState,
    pub ca: CertificateAuthority,
}

pub fn demo() -> Demo {
    Demo {
        deployments: demo_deployments(),
        nodes: demo_nodes(),
        rings: demo_rings(),
        cache: demo_cache(),
        upstreams: demo_upstreams(),
        vulns: demo_vulns(),
        audit: demo_audit(),
        activity: demo_activity(),
        bundles: demo_bundles(),
        tokens: demo_tokens(),
        certificates: demo_certificates(),
        roles: demo_roles(),
        operators: demo_operators(),
        directory: demo_directory(),
        ca: demo_ca(),
    }
}

/// Configuration without sample fleet records. The person can clear the demo
/// rows and still keep rings, roles, directory settings and the CA scaffold.
pub fn empty() -> Demo {
    let mut data = demo();
    data.nodes.clear();
    data.vulns.clear();
    data.cache.clear();
    data.deployments.clear();
    data.activity.clear();
    data.audit.clear();
    data.tokens.clear();
    data.certificates.clear();
    data.bundles.clear();
    for upstream in &mut data.upstreams {
        upstream.last_sync = "Not synced".into();
        upstream.ok = false;
    }
    data.directory.last_sync = "Not queried".into();
    data
}

/// Grow the sample fleet to `target` rows for layout and performance checks.
/// Names and addresses stay unique so filters, search and drawers behave like
/// a real 128+ endpoint fleet instead of showing the same host repeatedly.
pub fn scale_demo_nodes(data: &mut Demo, target: usize) {
    if target <= data.nodes.len() {
        data.nodes.truncate(target);
        return;
    }
    let base = data.nodes.clone();
    if base.is_empty() {
        return;
    }
    let mut seq = data.nodes.len();
    while data.nodes.len() < target {
        let mut node = base[seq % base.len()].clone();
        node.id = format!("demo-node-{seq:04}");
        node.hostname = format!("{}-{seq:04}", node.hostname);
        node.fqdn = format!("{}.corp.internal", node.hostname.to_lowercase());
        node.ip = format!("10.24.{}.{}", (seq / 200) % 250, (seq % 200) + 20);
        node.mac = format!("02:00:{:02X}:{:02X}:{:02X}:{:02X}", (seq / 256) % 256, seq % 256, (seq * 7) % 256, (seq * 13) % 256);
        node.last_seen = format!("{} sec ago", 5 + (seq * 7) % 240);
        node.risk = 30 + ((seq * 17) % 68) as u8;
        node.reboot = seq % 7 == 0;
        data.nodes.push(node);
        seq += 1;
    }
}

fn demo_nodes() -> Vec<Node> {
    let base = [
        (
            "fin-ws-014",
            "FIN-WS-014.corp.internal",
            "OU=Finance,OU=Workstations,DC=corp,DC=internal",
            "windows",
            "Windows 11 Enterprise 23H2",
            "Windows",
            "10.0.22631.4460",
            "10.0.22631",
            "x86_64",
            "10.24.14.31",
            "3C:52:82:1A:4F:09",
            "1.8.2",
            "Production",
            NodeStatus::Online,
            true,
            "18 sec ago",
            86u8,
        ),
        (
            "corp-lt-207",
            "CORP-LT-207.corp.internal",
            "OU=Laptops,OU=Staff,DC=corp,DC=internal",
            "windows",
            "Windows 11 Pro 23H2",
            "Windows",
            "10.0.22631.4317",
            "10.0.22631",
            "x86_64",
            "10.24.96.207",
            "A4:83:E7:22:9C:71",
            "1.8.2",
            "Pilot",
            NodeStatus::Online,
            false,
            "1 min ago",
            64u8,
        ),
        (
            "dev-ubuntu-04",
            "dev-ubuntu-04.corp.internal",
            "OU=Engineering,OU=Linux,DC=corp,DC=internal",
            "linux",
            "Ubuntu 24.04 LTS",
            "Linux",
            "24.04.1 LTS",
            "6.8.0-48-generic",
            "x86_64",
            "10.24.32.44",
            "9C:6B:00:4A:11:D2",
            "1.8.1",
            "Canary",
            NodeStatus::Patching,
            false,
            "4 sec ago",
            41u8,
        ),
        (
            "srv-dc-01",
            "SRV-DC-01.corp.internal",
            "OU=Domain Controllers,DC=corp,DC=internal",
            "windows",
            "Windows Server 2022",
            "Windows",
            "10.0.20348.2849",
            "10.0.20348",
            "x86_64",
            "10.24.0.10",
            "00:15:5D:71:A0:12",
            "1.8.2",
            "Production",
            NodeStatus::Online,
            true,
            "12 sec ago",
            93u8,
        ),
        (
            "mac-mkt-12",
            "MAC-MKT-12.corp.internal",
            "OU=Marketing,OU=Mac,DC=corp,DC=internal",
            "macos",
            "macOS 14.5 Sonoma",
            "macOS",
            "14.5 (23F79)",
            "Darwin 23.5.0",
            "arm64",
            "10.24.48.12",
            "F0:18:98:3D:66:B4",
            "1.8.0",
            "Pilot",
            NodeStatus::Online,
            false,
            "2 min ago",
            55u8,
        ),
        (
            "eng-rh-08",
            "ENG-RH-08.corp.internal",
            "OU=Engineering,OU=Linux,DC=corp,DC=internal",
            "linux",
            "Red Hat Enterprise Linux 9.4",
            "Linux",
            "9.4 (Plow)",
            "5.14.0-427.37.1",
            "x86_64",
            "10.24.33.8",
            "00:25:90:AB:CD:08",
            "1.7.9",
            "Production",
            NodeStatus::Offline,
            false,
            "3 hr ago",
            73u8,
        ),
        (
            "fin-ws-021",
            "FIN-WS-021.corp.internal",
            "OU=Finance,OU=Workstations,DC=corp,DC=internal",
            "windows",
            "Windows 10 Enterprise 22H2",
            "Windows",
            "10.0.19045.4894",
            "10.0.19045",
            "x86_64",
            "10.24.14.77",
            "3C:52:82:1A:62:DD",
            "1.8.2",
            "Production",
            NodeStatus::Online,
            false,
            "26 sec ago",
            88u8,
        ),
        (
            "ops-deb-03",
            "ops-deb-03.corp.internal",
            "OU=Operations,OU=Linux,DC=corp,DC=internal",
            "linux",
            "Debian 12 Bookworm",
            "Linux",
            "12.7",
            "6.1.0-25-amd64",
            "x86_64",
            "10.24.34.23",
            "52:54:00:8E:2F:03",
            "1.8.2",
            "Canary",
            NodeStatus::Online,
            false,
            "40 sec ago",
            37u8,
        ),
        (
            "sec-audit-02",
            "SEC-AUDIT-02.corp.internal",
            "OU=Security,OU=Servers,DC=corp,DC=internal",
            "linux",
            "Ubuntu 22.04 LTS",
            "Linux",
            "22.04.5 LTS",
            "5.15.0-124-generic",
            "x86_64",
            "10.24.8.22",
            "00:50:56:B2:10:02",
            "1.8.1",
            "Production",
            NodeStatus::Offline,
            false,
            "1 hr ago",
            69u8,
        ),
        (
            "dev-win-11",
            "DEV-WIN-11.corp.internal",
            "OU=Engineering,OU=Workstations,DC=corp,DC=internal",
            "windows",
            "Windows 11 Pro 23H2",
            "Windows",
            "10.0.22631.4391",
            "10.0.22631",
            "x86_64",
            "10.24.30.11",
            "A4:83:E7:11:24:C9",
            "1.8.2",
            "Canary",
            NodeStatus::Online,
            true,
            "8 sec ago",
            48u8,
        ),
        (
            "hr-mac-05",
            "HR-MAC-05.corp.internal",
            "OU=People,OU=Mac,DC=corp,DC=internal",
            "macos",
            "macOS 13.6 Ventura",
            "macOS",
            "13.6.9 (22G830)",
            "Darwin 22.6.0",
            "arm64",
            "10.24.50.55",
            "F0:18:98:88:1A:05",
            "1.7.8",
            "Production",
            NodeStatus::Offline,
            false,
            "5 hr ago",
            76u8,
        ),
        (
            "srv-app-07",
            "SRV-APP-07.corp.internal",
            "OU=Application Servers,DC=corp,DC=internal",
            "linux",
            "Ubuntu 24.04 LTS",
            "Linux",
            "24.04.1 LTS",
            "6.8.0-49-generic",
            "x86_64",
            "10.24.2.17",
            "00:15:5D:CC:41:07",
            "1.8.2",
            "Production",
            NodeStatus::Patching,
            false,
            "7 sec ago",
            59u8,
        ),
        (
            "legal-win-03",
            "LEGAL-WIN-03.corp.internal",
            "OU=Legal,OU=Workstations,DC=corp,DC=internal",
            "windows",
            "Windows Server 2019",
            "Windows",
            "10.0.17763.6414",
            "10.0.17763",
            "x86_64",
            "10.24.22.63",
            "3C:52:82:22:7B:01",
            "1.8.2",
            "Production",
            NodeStatus::Online,
            false,
            "54 sec ago",
            84u8,
        ),
        (
            "qa-fed-01",
            "QA-FED-01.corp.internal",
            "OU=Quality,OU=Linux,DC=corp,DC=internal",
            "linux",
            "Fedora Workstation 40",
            "Linux",
            "40 (KDE)",
            "6.10.12-200.fc40",
            "x86_64",
            "10.24.36.91",
            "52:54:00:13:71:AA",
            "1.8.2",
            "Canary",
            NodeStatus::Online,
            false,
            "22 sec ago",
            33u8,
        ),
    ];

    base.iter()
        .enumerate()
        .map(|(i, b)| {
            let cves = match b.3 {
                "windows" => vec![
                    "CVE-2026-21445".to_string(),
                    "CVE-2026-33017".to_string(),
                    "CVE-2026-11294".to_string(),
                ],
                "linux" => vec![
                    "CVE-2026-18802".to_string(),
                    "CVE-2026-0912".to_string(),
                ],
                _ => vec![
                    "CVE-2026-27110".to_string(),
                    "CVE-2026-33017".to_string(),
                ],
            };
            Node {
                id: format!("demo-node-{i:03}"),
                hostname: b.0.to_string(),
                fqdn: b.1.to_string(),
                ou: b.2.to_string(),
                os: b.3.to_string(),
                os_label: b.4.to_string(),
                os_version: b.5.to_string(),
                build: b.6.to_string(),
                kernel: b.7.to_string(),
                arch: b.8.to_string(),
                ip: b.9.to_string(),
                mac: b.10.to_string(),
                agent_version: b.11.to_string(),
                enrolled: true,
                mode: if b.13 == NodeStatus::Offline {
                    "offline LAN".to_string()
                } else {
                    "online".to_string()
                },
                ring: b.12.to_string(),
                status: b.13,
                reboot: b.14,
                last_seen: b.15.to_string(),
                tags: match b.3 {
                    "windows" => vec!["windows".into(), "corp".into()],
                    "linux" => vec!["linux".into(), "corp".into()],
                    _ => vec!["macos".into(), "corp".into()],
                },
                patches: patches_for(b.3, i),
                apps: apps_for(b.3, i),
                cves,
                checks: checks_for(i, b.3),
                risk: b.16,
                cpu: 8.0 + (i as f32 * 7.3) % 64.0,
                memory: 32.0 + (i as f32 * 11.7) % 56.0,
                disk: 41.0 + (i as f32 * 9.1) % 47.0,
                uptime: match i % 4 {
                    0 => "14d 6h".to_string(),
                    1 => "3d 18h".to_string(),
                    2 => "27d 2h".to_string(),
                    _ => "9d 11h".to_string(),
                },
            }
        })
        .collect()
}

fn patches_for(os: &str, i: usize) -> Vec<Patch> {
    let mut patches = match os {
        "windows" => vec![
            Patch {
                kb: "KB5034441".into(),
                title: "Security update for Windows TCP/IP stack".into(),
                severity: Severity::Critical,
                size_mb: 892.4,
                status: PatchStatus::Pending,
                security: true,
                cve: Some("CVE-2026-21445".into()),
            },
            Patch {
                kb: "KB5034123".into(),
                title: "Cumulative update for Windows 11 23H2".into(),
                severity: Severity::High,
                size_mb: 648.1,
                status: PatchStatus::Approved,
                security: true,
                cve: None,
            },
            Patch {
                kb: "KB5033052".into(),
                title: ".NET Framework 4.8.1 security update".into(),
                severity: Severity::Medium,
                size_mb: 74.8,
                status: PatchStatus::Ready,
                security: true,
                cve: None,
            },
            Patch {
                kb: "KB5034765".into(),
                title: "Servicing stack update".into(),
                severity: Severity::Medium,
                size_mb: 21.3,
                status: PatchStatus::Installed,
                security: false,
                cve: None,
            },
            Patch {
                kb: "chrome-131.0.6778.86".into(),
                title: "Google Chrome Enterprise".into(),
                severity: Severity::High,
                size_mb: 112.3,
                status: if i % 3 == 0 {
                    PatchStatus::Installing
                } else {
                    PatchStatus::Pending
                },
                security: true,
                cve: Some("CVE-2026-33017".into()),
            },
            Patch {
                kb: "acrobat-24.005.20320".into(),
                title: "Adobe Acrobat Reader DC".into(),
                severity: Severity::Critical,
                size_mb: 312.7,
                status: PatchStatus::Failed,
                security: true,
                cve: Some("CVE-2026-11294".into()),
            },
            Patch {
                kb: "zoom-6.2.6".into(),
                title: "Zoom Workplace".into(),
                severity: Severity::Low,
                size_mb: 84.7,
                status: PatchStatus::Installed,
                security: false,
                cve: None,
            },
        ],
        "linux" => vec![
            Patch {
                kb: "openssl 3.0.13-1ubuntu0.4".into(),
                title: "OpenSSL PKCS#12 heap overflow".into(),
                severity: Severity::Critical,
                size_mb: 3.2,
                status: PatchStatus::Pending,
                security: true,
                cve: Some("CVE-2026-18802".into()),
            },
            Patch {
                kb: "linux-image-generic 6.8.0-49".into(),
                title: "Kernel security update".into(),
                severity: Severity::High,
                size_mb: 88.9,
                status: PatchStatus::Approved,
                security: true,
                cve: None,
            },
            Patch {
                kb: "sudo 1.9.15p5-3".into(),
                title: "Sudo privilege escalation fix".into(),
                severity: Severity::High,
                size_mb: 1.8,
                status: PatchStatus::Ready,
                security: true,
                cve: Some("CVE-2026-0912".into()),
            },
            Patch {
                kb: "libc6 2.39-0ubuntu8.3".into(),
                title: "GNU C library update".into(),
                severity: Severity::Medium,
                size_mb: 12.4,
                status: PatchStatus::Pending,
                security: true,
                cve: None,
            },
            Patch {
                kb: "curl 8.5.0-2ubuntu10.4".into(),
                title: "curl security update".into(),
                severity: Severity::Medium,
                size_mb: 2.1,
                status: PatchStatus::Installed,
                security: true,
                cve: None,
            },
            Patch {
                kb: "containerd.io 1.7.22".into(),
                title: "Container runtime update".into(),
                severity: Severity::Low,
                size_mb: 34.6,
                status: PatchStatus::Installed,
                security: false,
                cve: None,
            },
        ],
        _ => vec![
            Patch {
                kb: "macOS 14.6 update".into(),
                title: "macOS Sonoma security update".into(),
                severity: Severity::Critical,
                size_mb: 6_553.6,
                status: PatchStatus::Pending,
                security: true,
                cve: Some("CVE-2026-27110".into()),
            },
            Patch {
                kb: "Safari 17.6.1".into(),
                title: "Safari web browser update".into(),
                severity: Severity::High,
                size_mb: 142.8,
                status: PatchStatus::Approved,
                security: true,
                cve: None,
            },
            Patch {
                kb: "Chrome 131.0.6778.86".into(),
                title: "Google Chrome for macOS".into(),
                severity: Severity::High,
                size_mb: 246.2,
                status: PatchStatus::Pending,
                security: true,
                cve: Some("CVE-2026-33017".into()),
            },
            Patch {
                kb: "Xcode CLT 16.1".into(),
                title: "Command Line Tools".into(),
                severity: Severity::Medium,
                size_mb: 728.0,
                status: PatchStatus::Ready,
                security: false,
                cve: None,
            },
            Patch {
                kb: "openssl@3 3.4.0".into(),
                title: "Homebrew OpenSSL formula".into(),
                severity: Severity::Medium,
                size_mb: 7.6,
                status: PatchStatus::Installed,
                security: true,
                cve: None,
            },
            Patch {
                kb: "zoom 6.2.6".into(),
                title: "Zoom Workplace for macOS".into(),
                severity: Severity::Low,
                size_mb: 98.1,
                status: PatchStatus::Installed,
                security: false,
                cve: None,
            },
        ],
    };
    if i % 5 == 1 {
        if let Some(p) = patches.first_mut() {
            p.status = PatchStatus::Caching;
        }
    }
    patches
}

fn apps_for(os: &str, i: usize) -> Vec<InstalledApp> {
    let list: Vec<(&str, &str, &str, &str)> = match os {
        "windows" => vec![
            ("Microsoft Edge", "131.0.2903.70", "Microsoft Corporation", "cpe:2.3:a:microsoft:edge:131.0.2903.70:*:*:*:*:*:*:*"),
            ("Google Chrome", "131.0.6778.70", "Google LLC", "cpe:2.3:a:google:chrome:131.0.6778.70:*:*:*:*:*:*:*"),
            ("Zoom Workplace", "6.2.5", "Zoom Video Communications", "cpe:2.3:a:zoom:zoom:6.2.5:*:*:*:*:*:*:*"),
            ("Adobe Acrobat Reader", "24.003.20112", "Adobe Inc.", "cpe:2.3:a:adobe:acrobat_reader:24.003.20112:*:*:*:*:*:*:*"),
            ("7-Zip", "24.08", "Igor Pavlov", "cpe:2.3:a:7-zip:7-zip:24.08:*:*:*:*:*:*:*"),
            ("Microsoft 365 Apps", "16.0.18324.20168", "Microsoft Corporation", "cpe:2.3:a:microsoft:365_apps:16.0.18324.20168:*:*:*:*:*:*:*"),
        ],
        "linux" => vec![
            ("OpenSSL", "3.0.13", "OpenSSL Project", "cpe:2.3:a:openssl:openssl:3.0.13:*:*:*:*:*:*:*"),
            ("OpenSSH", "9.6p1", "OpenBSD Project", "cpe:2.3:a:openbsd:openssh:9.6p1:*:*:*:*:*:*:*"),
            ("Docker Engine", "27.3.1", "Docker Inc.", "cpe:2.3:a:docker:engine:27.3.1:*:*:*:*:*:*:*"),
            ("nginx", "1.24.0", "F5 Inc.", "cpe:2.3:a:f5:nginx:1.24.0:*:*:*:*:*:*:*"),
            ("Python", "3.12.3", "Python Software Foundation", "cpe:2.3:a:python:python:3.12.3:*:*:*:*:*:*:*"),
            ("curl", "8.5.0", "curl Project", "cpe:2.3:a:haxx:curl:8.5.0:*:*:*:*:*:*:*"),
        ],
        _ => vec![
            ("Safari", "17.6", "Apple Inc.", "cpe:2.3:a:apple:safari:17.6:*:*:*:*:*:*:*"),
            ("Xcode", "16.0", "Apple Inc.", "cpe:2.3:a:apple:xcode:16.0:*:*:*:*:*:*:*"),
            ("Homebrew", "4.4.1", "Homebrew Project", "cpe:2.3:a:homebrew:homebrew:4.4.1:*:*:*:*:*:*:*"),
            ("Zoom Workplace", "6.2.5", "Zoom Video Communications", "cpe:2.3:a:zoom:zoom:6.2.5:*:*:*:*:*:*:*"),
            ("Slack", "4.41.96", "Salesforce Inc.", "cpe:2.3:a:slack:slack:4.41.96:*:*:*:*:*:*:*"),
            ("1Password", "8.10.48", "AgileBits Inc.", "cpe:2.3:a:1password:1password:8.10.48:*:*:*:*:*:*:*"),
        ],
    };
    list.into_iter()
        .enumerate()
        .map(|(j, (name, version, publisher, cpe))| InstalledApp {
            name: name.to_string(),
            version: if j == 0 && i % 4 == 0 {
                if os == "windows" {
                    "131.0.6778.70".to_string()
                } else {
                    version.to_string()
                }
            } else {
                version.to_string()
            },
            publisher: publisher.to_string(),
            cpe: cpe.to_string(),
        })
        .collect()
}

fn checks_for(i: usize, os: &str) -> Vec<CheckState> {
    let encryption = match os {
        "windows" => "BitLocker",
        "linux" => "LUKS",
        _ => "FileVault",
    };
    let defs = [
        ("CIS-1.1", "Network", "Host firewall enabled", "nftables active, default deny inbound"),
        ("CIS-2.3", "Network", "SMBv1 protocol disabled", "SMB1 registry value absent"),
        ("CIS-3.1", "Access", "Guest account disabled", "Guest account is locked"),
        ("CIS-4.2", "Encryption", "Disk encryption enabled", encryption),
        ("CIS-5.1", "Access", "SSH root login disabled", "PermitRootLogin no"),
        ("CIS-6.4", "Patching", "Automatic updates enabled", "Daily security check enabled"),
        ("CIS-7.2", "Access", "Screen lock under 15 minutes", "Screen saver timeout 900 s"),
        ("CIS-8.1", "Logging", "Central audit logging enabled", "journald forwarding active"),
        ("CIS-9.3", "Network", "Legacy TLS 1.0/1.1 disabled", "TLS 1.2 minimum enforced"),
        ("CIS-10.1", "Endpoint", "Anti-malware protection active", "Real-time protection on"),
    ];
    defs.iter()
        .enumerate()
        .map(|(j, (id, cat, title, evidence))| {
            let fail = (i + j) % 5 == 0 || (j == 3 && i % 3 == 0) || (j == 5 && i % 4 == 1);
            CheckState {
                id: id.to_string(),
                category: cat.to_string(),
                title: title.to_string(),
                pass: !fail,
                evidence: if fail {
                    match j {
                        0 => "Firewall profile reports disabled".to_string(),
                        3 => format!("{encryption} volume is not encrypted"),
                        5 => "Automatic update policy is unmanaged".to_string(),
                        _ => evidence.to_string(),
                    }
                } else {
                    evidence.to_string()
                },
                hint: match j {
                    0 => "Enable the host firewall for all profiles".to_string(),
                    3 => format!("Turn on {encryption} for the system volume"),
                    5 => "Apply the managed update policy from the patch ring".to_string(),
                    _ => "Re-apply the baseline configuration profile".to_string(),
                },
            }
        })
        .collect()
}

fn demo_rings() -> Vec<Ring> {
    vec![
        Ring {
            id: "canary".into(),
            name: "Canary".into(),
            priority: 1,
            auto_approve: "Critical + High".into(),
            window: "Mon–Fri · 02:00–04:00 UTC".into(),
            threshold: 5.0,
            reboot_policy: "Auto if required".into(),
            nodes: 24,
            progress: 1.0,
            state: RingState::Complete,
            failures: 0,
            total: 147,
            logs: vec![
                "02:00:02  window opened · 24 nodes targeted".into(),
                "02:01:17  KB5034441 cached and hash verified".into(),
                "02:03:41  147 patches dispatched to canary nodes".into(),
                "02:14:08  147 installed · 0 failures".into(),
                "02:14:09  ring complete · advancing to Pilot".into(),
            ],
        },
        Ring {
            id: "pilot".into(),
            name: "Pilot".into(),
            priority: 2,
            auto_approve: "High".into(),
            window: "Tue / Thu · 01:00–05:00 UTC".into(),
            threshold: 8.0,
            reboot_policy: "Prompt user, deferrable".into(),
            nodes: 64,
            progress: 0.62,
            state: RingState::InProgress,
            failures: 2,
            total: 412,
            logs: vec![
                "01:00:00  window opened · 64 nodes targeted".into(),
                "01:02:19  cached 38 artifacts from local mirror".into(),
                "01:11:52  254 of 412 patches installed".into(),
                "01:19:30  2 failures on mac-mkt-12 · exit 1603".into(),
                "01:21:04  failure rate 0.8% · below 8.0% threshold".into(),
                "01:24:16  rollout continuing · 62%".into(),
            ],
        },
        Ring {
            id: "production".into(),
            name: "Production".into(),
            priority: 3,
            auto_approve: "Critical only".into(),
            window: "Sat · 00:00–06:00 UTC".into(),
            threshold: 3.0,
            reboot_policy: "Never reboot".into(),
            nodes: 160,
            progress: 0.18,
            state: RingState::Scheduled,
            failures: 0,
            total: 1_025,
            logs: vec![
                "Hold point · waiting for Pilot ring completion".into(),
                "Maintenance window opens Sat 00:00 UTC".into(),
                "160 nodes staged · 1,025 patches approved".into(),
                "Reboot policy: never · operator follow-up required".into(),
            ],
        },
    ]
}

fn demo_cache() -> Vec<CacheItem> {
    vec![
        CacheItem {
            name: "wsusscn2.cab".into(),
            platform: "Windows".into(),
            version: "2026-12-02".into(),
            size: "412.6 MB".into(),
            object: "windows/catalog/wsusscn2.cab".into(),
            sha: "8f3a9c21e77b".into(),
            status: "Cached".into(),
            progress: 1.0,
            last_access: "2 min ago".into(),
        },
        CacheItem {
            name: "KB5034441.msu".into(),
            platform: "Windows".into(),
            version: "22631.4460".into(),
            size: "892.4 MB".into(),
            object: "windows/msu/KB5034441.msu".into(),
            sha: "c11d44e0a2f9".into(),
            status: "Cached".into(),
            progress: 1.0,
            last_access: "18 min ago".into(),
        },
        CacheItem {
            name: "KB5034123.msu".into(),
            platform: "Windows".into(),
            version: "22631.4317".into(),
            size: "648.1 MB".into(),
            object: "windows/msu/KB5034123.msu".into(),
            sha: "77ab93dfe106".into(),
            status: "Cached".into(),
            progress: 1.0,
            last_access: "18 min ago".into(),
        },
        CacheItem {
            name: "chrome_enterprise_131.msi".into(),
            platform: "Windows".into(),
            version: "131.0.6778.86".into(),
            size: "112.3 MB".into(),
            object: "winget/Google/Chrome/131.msi".into(),
            sha: "a09f2b4e8c3d".into(),
            status: "Downloading".into(),
            progress: 0.58,
            last_access: "now".into(),
        },
        CacheItem {
            name: "zoom_6.2.6_x64.msi".into(),
            platform: "Windows".into(),
            version: "6.2.6".into(),
            size: "84.7 MB".into(),
            object: "winget/Zoom/Zoom/6.2.6.msi".into(),
            sha: "e4d7a11b9f02".into(),
            status: "Cached".into(),
            progress: 1.0,
            last_access: "1 hr ago".into(),
        },
        CacheItem {
            name: "openssl_3.0.13_amd64.deb".into(),
            platform: "Linux".into(),
            version: "3.0.13-1ubuntu0.4".into(),
            size: "3.2 MB".into(),
            object: "repo/linux/ubuntu/openssl.deb".into(),
            sha: "12c9e00b8a41".into(),
            status: "Cached".into(),
            progress: 1.0,
            last_access: "6 min ago".into(),
        },
        CacheItem {
            name: "linux-image-6.8.0-49.deb".into(),
            platform: "Linux".into(),
            version: "6.8.0-49.49".into(),
            size: "88.9 MB".into(),
            object: "repo/linux/ubuntu/linux-image.deb".into(),
            sha: "f0be21ddc577".into(),
            status: "Cached".into(),
            progress: 1.0,
            last_access: "6 min ago".into(),
        },
        CacheItem {
            name: "firefox_133.0_amd64.deb".into(),
            platform: "Linux".into(),
            version: "133.0".into(),
            size: "79.4 MB".into(),
            object: "repo/linux/debian/firefox.deb".into(),
            sha: "938ac7e1b012".into(),
            status: "Queued".into(),
            progress: 0.0,
            last_access: "—".into(),
        },
        CacheItem {
            name: "Safari17.6.1.pkg".into(),
            platform: "macOS".into(),
            version: "17.6.1".into(),
            size: "142.8 MB".into(),
            object: "macos/pkgs/Safari17.6.1.pkg".into(),
            sha: "bb0c61d7e3a4".into(),
            status: "Cached".into(),
            progress: 1.0,
            last_access: "24 min ago".into(),
        },
        CacheItem {
            name: "macos_14.6.pkg".into(),
            platform: "macOS".into(),
            version: "14.6".into(),
            size: "6.4 GB".into(),
            object: "macos/pkgs/macos_14.6.pkg".into(),
            sha: "d7a2f3920b11".into(),
            status: "Cached".into(),
            progress: 1.0,
            last_access: "3 hr ago".into(),
        },
        CacheItem {
            name: "xcode_clt_16.1.dmg".into(),
            platform: "macOS".into(),
            version: "16.1".into(),
            size: "728.0 MB".into(),
            object: "macos/dmg/xcode_clt_16.1.dmg".into(),
            sha: "5c1a8dd08f7b".into(),
            status: "Cached".into(),
            progress: 1.0,
            last_access: "3 hr ago".into(),
        },
        CacheItem {
            name: "adobe_reader_24.005.exe".into(),
            platform: "Windows".into(),
            version: "24.005.20320".into(),
            size: "312.7 MB".into(),
            object: "winget/Adobe/Acrobat/24.005.exe".into(),
            sha: "eaa9100c2fe4".into(),
            status: "Failed".into(),
            progress: 0.0,
            last_access: "2 hr ago".into(),
        },
    ]
}

fn demo_upstreams() -> Vec<Upstream> {
    vec![
        Upstream {
            name: "Microsoft Update Catalog".into(),
            detail: "wsusscn2.cab + .msu binaries".into(),
            last_sync: "06:12 UTC".into(),
            item_count: "1,284 updates".into(),
            ok: true,
        },
        Upstream {
            name: "winget-pkgs manifests".into(),
            detail: "GitHub YAML manifests".into(),
            last_sync: "05:48 UTC".into(),
            item_count: "4,812 manifests".into(),
            ok: true,
        },
        Upstream {
            name: "OSV.dev".into(),
            detail: "Open source vulnerability feed".into(),
            last_sync: "06:20 UTC".into(),
            item_count: "8,421 CVEs".into(),
            ok: true,
        },
        Upstream {
            name: "CISA KEV".into(),
            detail: "Known exploited vulnerabilities".into(),
            last_sync: "06:21 UTC".into(),
            item_count: "1,204 entries".into(),
            ok: true,
        },
        Upstream {
            name: "FIRST EPSS".into(),
            detail: "Exploit prediction scores".into(),
            last_sync: "06:18 UTC".into(),
            item_count: "312k scores".into(),
            ok: true,
        },
        Upstream {
            name: "Homebrew API".into(),
            detail: "Cask + formula metadata".into(),
            last_sync: "05:30 UTC".into(),
            item_count: "7,912 casks".into(),
            ok: false,
        },
    ]
}

fn demo_vulns() -> Vec<Vuln> {
    vec![
        Vuln {
            cve: "CVE-2026-21445".into(),
            title: "Windows TCP/IP stack remote code execution".into(),
            cvss: 9.8,
            epss: 0.842,
            kev: true,
            severity: Severity::Critical,
            affected: "Windows 10 / 11 / Server".into(),
            fixed: "KB5034441".into(),
            status: VulnStatus::Open,
            nodes: 42,
        },
        Vuln {
            cve: "CVE-2026-33017".into(),
            title: "Chromium V8 type confusion in browser".into(),
            cvss: 8.8,
            epss: 0.617,
            kev: true,
            severity: Severity::High,
            affected: "Chrome, Edge, Electron".into(),
            fixed: "131.0.6778.86".into(),
            status: VulnStatus::Open,
            nodes: 87,
        },
        Vuln {
            cve: "CVE-2026-18802".into(),
            title: "OpenSSL PKCS#12 heap overflow".into(),
            cvss: 8.1,
            epss: 0.334,
            kev: false,
            severity: Severity::High,
            affected: "OpenSSL 3.0–3.4".into(),
            fixed: "3.0.13-1ubuntu0.4".into(),
            status: VulnStatus::Open,
            nodes: 61,
        },
        Vuln {
            cve: "CVE-2026-11294".into(),
            title: "Adobe Acrobat Reader use-after-free".into(),
            cvss: 7.8,
            epss: 0.219,
            kev: false,
            severity: Severity::High,
            affected: "Acrobat Reader ≤ 24.003".into(),
            fixed: "24.005.20320".into(),
            status: VulnStatus::Open,
            nodes: 39,
        },
        Vuln {
            cve: "CVE-2026-27110".into(),
            title: "macOS kernel privilege escalation".into(),
            cvss: 7.8,
            epss: 0.181,
            kev: false,
            severity: Severity::High,
            affected: "macOS 13 / 14".into(),
            fixed: "macOS 14.6".into(),
            status: VulnStatus::Open,
            nodes: 18,
        },
        Vuln {
            cve: "CVE-2026-0912".into(),
            title: "Sudo local privilege escalation".into(),
            cvss: 7.2,
            epss: 0.096,
            kev: false,
            severity: Severity::Medium,
            affected: "sudo < 1.9.15p5".into(),
            fixed: "1.9.15p5-3".into(),
            status: VulnStatus::Open,
            nodes: 54,
        },
        Vuln {
            cve: "CVE-2025-48890".into(),
            title: "Zoom client path traversal".into(),
            cvss: 6.5,
            epss: 0.041,
            kev: false,
            severity: Severity::Medium,
            affected: "Zoom < 6.2.6".into(),
            fixed: "6.2.6".into(),
            status: VulnStatus::AcceptedRisk,
            nodes: 3,
        },
        Vuln {
            cve: "CVE-2026-10442".into(),
            title: "Linux kernel netfilter use-after-free".into(),
            cvss: 7.5,
            epss: 0.127,
            kev: false,
            severity: Severity::High,
            affected: "Linux kernel < 6.8.0-49".into(),
            fixed: "6.8.0-49".into(),
            status: VulnStatus::Remediated,
            nodes: 0,
        },
    ]
}

fn demo_audit() -> Vec<AuditEntry> {
    let rows = [
        ("06:21:44", "system", "system", "Synced CISA KEV feed", "1,204 entries", "127.0.0.1"),
        ("06:18:02", "system", "system", "Refreshed EPSS scores", "312,480 CVEs", "127.0.0.1"),
        ("05:58:13", "a.mercer", "user", "Approved patch for Production", "KB5034441 · 147 nodes", "10.24.0.44"),
        ("05:42:50", "j.okafor", "user", "Exported air-gap bundle", "airgap-2026-12-02 · 1.36 TB", "10.24.0.51"),
        ("05:31:07", "orchestrator", "system", "Paused Pilot rollout", "failure rate 8.0%", "127.0.0.1"),
        ("05:12:33", "agent", "system", "Reported pending reboot", "FIN-WS-014", "10.24.14.31"),
        ("04:55:19", "s.lee", "user", "Accepted risk on 3 nodes", "CVE-2025-48890", "10.24.0.19"),
        ("04:40:02", "ldap-sync", "system", "Imported computers into ring", "12 nodes → Production", "10.24.0.5"),
        ("04:12:56", "a.mercer", "user", "Generated enrollment token", "expires in 24 hours", "10.24.0.44"),
        ("03:58:21", "j.okafor", "user", "Ran cache eviction", "14 artifacts · 88.2 GB", "10.24.0.51"),
        ("03:15:40", "m.chen", "user", "Pushed agent over SSH", "MAC-MKT-12", "10.24.0.27"),
        ("02:44:12", "compliance", "system", "Completed nightly CIS scan", "248 nodes scanned", "127.0.0.1"),
        ("02:14:09", "orchestrator", "system", "Completed Canary rollout", "147 patches · 0 failures", "127.0.0.1"),
        ("01:02:31", "ai-copilot", "llm", "Ranked critical exposures", "9 priorities generated", "127.0.0.1"),
    ];
    rows.iter()
        .map(|r| AuditEntry {
            time: r.0.to_string(),
            actor: r.1.to_string(),
            actor_type: r.2.to_string(),
            action: r.3.to_string(),
            target: r.4.to_string(),
            ip: r.5.to_string(),
        })
        .collect()
}

fn demo_activity() -> Vec<Activity> {
    let rows = [
        ("06:21", "CISA KEV feed synced · 1,204 entries", ActivityKind::Info),
        ("05:58", "KB5034441 approved for Production", ActivityKind::Success),
        ("05:42", "Air-gap bundle exported · 1.36 TB", ActivityKind::Info),
        ("05:31", "Pilot failure rate hit 0.8% · under threshold", ActivityKind::Warning),
        ("05:12", "FIN-WS-014 reported a pending reboot", ActivityKind::Warning),
        ("04:40", "LDAP sync added 12 endpoints to Production", ActivityKind::Success),
        ("04:12", "Enrollment token generated by a.mercer", ActivityKind::Info),
        ("03:58", "LRU eviction removed 88.2 GB of stale artifacts", ActivityKind::Success),
        ("02:44", "Nightly CIS scan completed · 248 endpoints", ActivityKind::Success),
        ("02:14", "Canary rollout completed · 147 patches", ActivityKind::Success),
    ];
    rows.iter()
        .map(|r| Activity {
            time: r.0.to_string(),
            text: r.1.to_string(),
            kind: r.2,
        })
        .collect()
}

fn demo_bundles() -> Vec<Bundle> {
    vec![
        Bundle {
            name: "airgap-2026-12-02T0542.tar.zst".into(),
            size: "1.36 TB".into(),
            created: "Today 05:42".into(),
            direction: "Export".into(),
            signed: true,
        },
        Bundle {
            name: "staging-2026-11-30T0410.tar.zst".into(),
            size: "842.7 GB".into(),
            created: "30 Nov 04:10".into(),
            direction: "Import".into(),
            signed: true,
        },
        Bundle {
            name: "airgap-2026-11-28T0318.tar.zst".into(),
            size: "1.21 TB".into(),
            created: "28 Nov 03:18".into(),
            direction: "Export".into(),
            signed: true,
        },
    ]
}

fn demo_tokens() -> Vec<EnrollmentToken> {
    vec![
        EnrollmentToken {
            id: "demo-token-1".into(),
            token: "op_enroll_7f3c9a2e".into(),
            created: "Today 04:12".into(),
            expires: "in 23 h".into(),
            uses: "0 / 1".into(),
            state: "Active".into(),
        },
        EnrollmentToken {
            id: "demo-token-2".into(),
            token: "op_enroll_b81d44c0".into(),
            created: "Yesterday 16:30".into(),
            expires: "expired".into(),
            uses: "1 / 1".into(),
            state: "Used".into(),
        },
    ]
}

fn demo_certificates() -> Vec<SecurityCert> {
    vec![
        SecurityCert {
            serial: "6F:1A:9C:44:0B:2D:7E:81".into(),
            host: "fin-ws-014".into(),
            fingerprint: "A7:3C:12:9E:54:DD:06:4B".into(),
            expires: "in 78 days".into(),
            state: "Active".into(),
            reason: String::new(),
        },
        SecurityCert {
            serial: "5B:88:20:F1:7A:3E:19:C2".into(),
            host: "ops-deb-03".into(),
            fingerprint: "0E:91:FA:35:6C:27:B4:18".into(),
            expires: "in 81 days".into(),
            state: "Active".into(),
            reason: String::new(),
        },
        SecurityCert {
            serial: "41:D2:7B:0A:96:5C:33:E7".into(),
            host: "srv-app-07".into(),
            fingerprint: "9B:2C:44:71:D0:1A:88:5F".into(),
            expires: "in 12 days".into(),
            state: "Expiring".into(),
            reason: String::new(),
        },
        SecurityCert {
            serial: "2C:90:65:1E:B3:47:AA:04".into(),
            host: "legacy-win-02".into(),
            fingerprint: "3D:08:F6:22:9A:51:CE:77".into(),
            expires: "revoked".into(),
            state: "Revoked".into(),
            reason: "superseded".into(),
        },
    ]
}

fn demo_roles() -> Vec<RoleMatrix> {
    vec![
        RoleMatrix {
            name: "super_admin".into(),
            label: "Super admin".into(),
            description: "Full control of the control plane".into(),
            permissions: vec!["*".into()],
            members: 1,
        },
        RoleMatrix {
            name: "patch_operator".into(),
            label: "Patch operator".into(),
            description: "Approve, cache and deploy patches".into(),
            permissions: vec![
                "nodes:read".into(),
                "patches:write".into(),
                "cache:write".into(),
                "rings:write".into(),
                "certificates:write".into(),
            ],
            members: 2,
        },
        RoleMatrix {
            name: "security_auditor".into(),
            label: "Security auditor".into(),
            description: "Read fleet, vulnerability and audit data".into(),
            permissions: vec![
                "nodes:read".into(),
                "audit:read".into(),
                "certificates:read".into(),
            ],
            members: 1,
        },
    ]
}

fn demo_operators() -> Vec<Operator> {
    vec![
        Operator {
            name: "Avery Mercer".into(),
            email: "a.mercer@corp.internal".into(),
            role: "super_admin".into(),
            source: "Local + MFA".into(),
            last_login: "Today 08:42".into(),
            state: "Active".into(),
        },
        Operator {
            name: "Dana Whitfield".into(),
            email: "d.whitfield@corp.internal".into(),
            role: "patch_operator".into(),
            source: "Directory".into(),
            last_login: "Today 07:18".into(),
            state: "Active".into(),
        },
        Operator {
            name: "Ravi Anand".into(),
            email: "r.anand@corp.internal".into(),
            role: "patch_operator".into(),
            source: "Directory".into(),
            last_login: "Yesterday 19:02".into(),
            state: "Active".into(),
        },
        Operator {
            name: "Ines Duarte".into(),
            email: "i.duarte@corp.internal".into(),
            role: "security_auditor".into(),
            source: "Directory".into(),
            last_login: "2 Dec 11:26".into(),
            state: "Active".into(),
        },
    ]
}

fn demo_ca() -> CertificateAuthority {
    CertificateAuthority {
        fingerprint: "7C:41:9A:E2:0D:55:B8:36".into(),
        valid_until: "18 Nov 2036".into(),
        active: 247,
        revoked: 12,
        enabled: true,
    }
}

fn demo_deployments() -> Vec<Deployment> {
    fn target(host: &str, ou: &str, state: AgentState, seen: &str) -> DeploymentTarget {
        DeploymentTarget {
            hostname: host.into(),
            fqdn: format!("{}.corp.internal", host.to_lowercase()),
            ou: ou.into(),
            os: "Windows 11 Enterprise 23H2".into(),
            ring: "Production".into(),
            enrolled: state.is_managed(),
            agent_state: state,
            last_seen: seen.into(),
        }
    }
    vec![
        Deployment {
            id: "demo-deploy-01".into(),
            method: DeployMethod::Ssh,
            ring: "Production".into(),
            status: "dispatched".into(),
            created_by: "a.mercer".into(),
            token_prefix: "op_enroll_7f3c9a2e…".into(),
            artifact_name: "openpatch-ssh-20261205.zip".into(),
            target_count: 3,
            enrolled: 2,
            online: 2,
            pending: 1,
            progress: 67,
            created: "2 hr ago".into(),
            dispatched: "2 hr ago".into(),
            targets: vec![
                target("srv-app-07", "OU=Application Servers", AgentState::Online, "7 sec ago"),
                target("dev-ubuntu-04", "OU=Engineering", AgentState::Online, "41 sec ago"),
                target("qa-fed-01", "OU=Quality", AgentState::PendingEnrollment, "Never"),
            ],
        },
        Deployment {
            id: "demo-deploy-02".into(),
            method: DeployMethod::Gpo,
            ring: "Pilot".into(),
            status: "ready".into(),
            created_by: "s.okafor".into(),
            token_prefix: "op_enroll_b81d44c0…".into(),
            artifact_name: "openpatch-gpo-20261205.zip".into(),
            target_count: 2,
            enrolled: 0,
            online: 0,
            pending: 2,
            progress: 0,
            created: "18 min ago".into(),
            dispatched: String::new(),
            targets: vec![
                target("corp-lt-207", "OU=Laptops,OU=Staff", AgentState::PendingEnrollment, "Never"),
                target("legal-win-03", "OU=Legal", AgentState::PendingEnrollment, "Never"),
            ],
        },
        Deployment {
            id: "demo-deploy-03".into(),
            method: DeployMethod::WinRm,
            ring: "Canary".into(),
            status: "complete".into(),
            created_by: "a.mercer".into(),
            token_prefix: "op_enroll_31c0e8dd…".into(),
            artifact_name: "openpatch-winrm-20261204.zip".into(),
            target_count: 4,
            enrolled: 4,
            online: 3,
            pending: 0,
            progress: 100,
            created: "yesterday".into(),
            dispatched: "yesterday".into(),
            targets: vec![
                target("fin-ws-014", "OU=Finance", AgentState::Online, "18 sec ago"),
                target("ws-014", "OU=Workstations", AgentState::Online, "52 sec ago"),
                target("srv-app-07", "OU=Application Servers", AgentState::Online, "1 min ago"),
                target("legacy-xp-02", "OU=Legacy", AgentState::Offline, "5 hr ago"),
            ],
        },
    ]
}

fn demo_directory() -> DirectoryState {
    DirectoryState {
        host: "192.0.2.10".into(),
        port: 389,
        use_tls: false,
        base_dn: String::new(),
        bind_dn: "svc-openpatch@example.com".into(),
        password_set: false,
        sync_minutes: 30,
        last_sync: "Not tested yet".into(),
        last_error: String::new(),
        computer_filter: "(objectCategory=computer)".into(),
        tls_ca_pem: String::new(),
        group_roles: "OP-PatchOperators=patch_operator, OP-SecurityAuditors=security_auditor".into(),
        mappings: vec![
            ("ou".into(), "OU=Canary".into(), "Canary".into(), "early".into()),
            ("group".into(), "OP-Pilot".into(), "Pilot".into(), "pilot".into()),
            ("ou".into(), "OU=Workstations".into(), "Production".into(), String::new()),
            ("group".into(), "OP-PatchOperators".into(), String::new(), "operators".into()),
        ],
    }
}

pub fn fmt_pct(value: f32) -> String {
    format!("{:.0}%", value * 100.0)
}

pub fn fmt_size_gb(value: f32) -> String {
    if value >= 1024.0 {
        format!("{:.2} TB", value / 1024.0)
    } else {
        format!("{:.0} GB", value)
    }
}

pub fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

#[cfg(test)]
mod agent_state_tests {
    use super::*;

    fn computer(enabled: bool, enrolled: bool, status: &str) -> DirectoryComputer {
        DirectoryComputer {
            enabled,
            enrolled,
            node_status: status.to_string(),
            ..DirectoryComputer::default()
        }
    }

    #[test]
    fn discovery_is_pending_not_offline() {
        assert_eq!(
            computer(true, false, "offline").agent_state(),
            AgentState::PendingEnrollment
        );
        assert_eq!(computer(true, false, "").heartbeat_label(), "Never");
    }

    #[test]
    fn enrolled_heartbeat_separates_online_and_offline() {
        assert_eq!(
            computer(true, true, "online").agent_state(),
            AgentState::Online
        );
        assert_eq!(
            computer(true, true, "reboot_required").agent_state(),
            AgentState::Online
        );
        assert_eq!(
            computer(true, true, "offline").agent_state(),
            AgentState::Offline
        );
    }

    #[test]
    fn disabled_ad_account_is_not_a_pending_agent() {
        assert_eq!(
            computer(false, false, "pending_enrollment").agent_state(),
            AgentState::AdDisabled
        );
    }

    #[test]
    fn deployment_status_is_operator_readable() {
        let mut job = demo_deployments().remove(0);
        job.status = "dispatched".into();
        assert_eq!(job.status_label(), "Dispatched");
        job.status = "cancelled".into();
        assert_eq!(job.state_key(), "failed");
    }
}
