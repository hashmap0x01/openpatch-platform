import type {
  AuditLog,
  BundleTransfer,
  CertificateRecord,
  ComplianceCheck,
  DeploymentJob,
  DirectoryIntegration,
  DistributionTotals,
  EnrollmentToken,
  FeedState,
  FleetSnapshot,
  InstalledApp,
  Node,
  NodeVuln,
  Patch,
  PatchCacheItem,
  PkiStatus,
  Ring,
  SessionInfo,
  Vulnerability,
} from "@/lib/types";

const now = Date.now();
const mins = (n: number) => new Date(now - n * 60_000).toISOString();
const hours = (n: number) => new Date(now - n * 3_600_000).toISOString();
const days = (n: number) => new Date(now - n * 86_400_000).toISOString();
const futureDays = (n: number) => new Date(now + n * 86_400_000).toISOString();

export const SAMPLE_TOTALS: DistributionTotals = {
  nodes: 14,
  online: 11,
  cache_bytes: 199_901_687_808,
  open_vulnerabilities: 51,
  kev_vulnerabilities: 2,
  enrolled_last_24h: 3,
};

export const SAMPLE_RINGS: Ring[] = [
  {
    id: "ring-canary",
    name: "Canary",
    priority_order: 1,
    auto_approve_severity: "critical",
    maintenance_window_cron: "0 2 * * 2",
    max_failure_percent_threshold: 5,
    reboot_policy: "auto_if_required",
    node_count: 3,
    state: "active",
    pause_reason: "",
    total_patches: 18,
    completed_patches: 18,
    failures: 0,
    progress: 100,
    within_window: true,
    next_window: futureDays(2),
  },
  {
    id: "ring-pilot",
    name: "Pilot",
    priority_order: 2,
    auto_approve_severity: "high",
    maintenance_window_cron: "0 2 * * 4",
    max_failure_percent_threshold: 10,
    reboot_policy: "prompt_user_deferrable",
    node_count: 5,
    state: "active",
    pause_reason: "",
    total_patches: 22,
    completed_patches: 15,
    failures: 1,
    progress: 68,
    within_window: false,
    next_window: futureDays(1),
  },
  {
    id: "ring-production",
    name: "Production",
    priority_order: 3,
    auto_approve_severity: "critical",
    maintenance_window_cron: "0 1 * * 6",
    max_failure_percent_threshold: 15,
    reboot_policy: "never",
    node_count: 6,
    state: "paused",
    pause_reason: "Failure budget reached on 1 endpoint; manual review required.",
    total_patches: 41,
    completed_patches: 17,
    failures: 2,
    progress: 41,
    within_window: false,
    next_window: futureDays(3),
  },
];

export const SAMPLE_VULNERABILITIES: Vulnerability[] = [
  {
    cve_id: "CVE-2025-21298",
    cvss_v3_score: 9.8,
    epss_score: 0.941,
    severity: "critical",
    description:
      "A memory corruption flaw in the Windows OLE component can be triggered by a crafted document and may allow remote code execution.",
    affected_cpe: "cpe:2.3:o:microsoft:windows_11:*:*:*:*:*:*:*:*",
    fixed_version: "2025-02 security update",
    is_cisa_kev: true,
    published_at: days(690),
  },
  {
    cve_id: "CVE-2025-21418",
    cvss_v3_score: 7.8,
    epss_score: 0.612,
    severity: "high",
    description:
      "An elevation-of-privilege flaw in a Windows kernel driver lets a local user gain system rights. Exploitation has been observed in the wild.",
    affected_cpe: "cpe:2.3:o:microsoft:windows_server_2019:*:*:*:*:*:*:*:*",
    fixed_version: "2025-02 security update",
    is_cisa_kev: true,
    published_at: days(688),
  },
  {
    cve_id: "CVE-2024-38063",
    cvss_v3_score: 9.8,
    epss_score: 0.887,
    severity: "critical",
    description:
      "A parsing error in the IPv6 stack can be reached with specially crafted packets and may lead to remote code execution.",
    affected_cpe: "cpe:2.3:o:microsoft:windows_10:22h2:*:*:*:*:*:*:*",
    fixed_version: "2024-08 security update",
    is_cisa_kev: false,
    published_at: days(850),
  },
  {
    cve_id: "CVE-2024-6387",
    cvss_v3_score: 8.1,
    epss_score: 0.744,
    severity: "high",
    description:
      "A signal-handler race in OpenSSH can allow unauthenticated remote code execution on some glibc-based systems.",
    affected_cpe: "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
    fixed_version: "9.8p1",
    is_cisa_kev: false,
    published_at: days(880),
  },
  {
    cve_id: "CVE-2024-3094",
    cvss_v3_score: 10,
    epss_score: 0.031,
    severity: "critical",
    description:
      "A backdoor was inserted into the xz/liblzma build chain, affecting certain distribution packages.",
    affected_cpe: "cpe:2.3:a:tukaani:xz:5.6.1:*:*:*:*:*:*:*",
    fixed_version: "5.6.2",
    is_cisa_kev: false,
    published_at: days(1000),
  },
  {
    cve_id: "CVE-2025-0282",
    cvss_v3_score: 9,
    epss_score: 0.522,
    severity: "critical",
    description:
      "A stack overflow in a VPN gateway component can be exploited before authentication to run code remotely.",
    affected_cpe: "cpe:2.3:a:example:vpn_gateway:22.7:*:*:*:*:*:*:*",
    fixed_version: "22.7R2.5",
    is_cisa_kev: true,
    published_at: days(710),
  },
  {
    cve_id: "CVE-2024-47076",
    cvss_v3_score: 8.2,
    epss_score: 0.218,
    severity: "high",
    description:
      "A printing service fails to validate attributes supplied by a remote printer, which can be abused during discovery.",
    affected_cpe: "cpe:2.3:a:openprinting:cups:*:*:*:*:*:*:*:*",
    fixed_version: "2.4.11",
    is_cisa_kev: false,
    published_at: days(820),
  },
  {
    cve_id: "CVE-2025-1094",
    cvss_v3_score: 8.8,
    epss_score: 0.357,
    severity: "high",
    description:
      "A quoting flaw in a database client allows SQL injection when untrusted input is used in certain conversion paths.",
    affected_cpe: "cpe:2.3:a:postgresql:postgresql:*:*:*:*:*:*:*:*",
    fixed_version: "17.3",
    is_cisa_kev: false,
    published_at: days(660),
  },
  {
    cve_id: "CVE-2023-48795",
    cvss_v3_score: 5.9,
    epss_score: 0.094,
    severity: "medium",
    description:
      "A prefix-truncation weakness in the SSH transport layer can weaken channel integrity in some configurations.",
    affected_cpe: "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
    fixed_version: "9.6",
    is_cisa_kev: false,
    published_at: days(1095),
  },
  {
    cve_id: "CVE-2024-49138",
    cvss_v3_score: 7,
    epss_score: 0.163,
    severity: "high",
    description:
      "A use-after-free in a Windows common log file driver can be exploited locally to elevate privileges.",
    affected_cpe: "cpe:2.3:o:microsoft:windows_11:23h2:*:*:*:*:*:*:*",
    fixed_version: "2024-12 security update",
    is_cisa_kev: false,
    published_at: days(730),
  },
];

const APP_POOLS: Record<string, Array<Omit<InstalledApp, "id" | "node_id">>> = {
  windows: [
    { name: "Chromium Browser", version: "131.0.6778.204", publisher: "Example Foundation", source_manager: "winget", cpe_string: "cpe:2.3:a:chromium:chromium:131.0:*:*:*:*:*:*:*", ecosystem: "windows" },
    { name: "PDF Reader", version: "24.3.1", publisher: "Example Software", source_manager: "winget", cpe_string: "cpe:2.3:a:example:pdf_reader:24.3:*:*:*:*:*:*:*", ecosystem: "windows" },
    { name: "Archive Utility", version: "7.1.4", publisher: "Open Source", source_manager: "winget", cpe_string: "cpe:2.3:a:example:archive:7.1:*:*:*:*:*:*:*", ecosystem: "windows" },
    { name: "Office Suite", version: "2408 (build 17932)", publisher: "Example Software", source_manager: "winget", cpe_string: "cpe:2.3:a:example:office:2408:*:*:*:*:*:*:*", ecosystem: "windows" },
    { name: "VPN Client", version: "22.7.1", publisher: "Example Networks", source_manager: "winget", cpe_string: "cpe:2.3:a:example:vpn_client:22.7:*:*:*:*:*:*:*", ecosystem: "windows" },
    { name: "Remote Support", version: "24.2.0", publisher: "Example Software", source_manager: "winget", cpe_string: "cpe:2.3:a:example:remote_support:24.2:*:*:*:*:*:*:*", ecosystem: "windows" },
  ],
  linux: [
    { name: "OpenSSH", version: "9.6p1", publisher: "OpenBSD Project", source_manager: "apt", cpe_string: "cpe:2.3:a:openbsd:openssh:9.6:*:*:*:*:*:*:*", ecosystem: "linux" },
    { name: "Container Engine", version: "27.4.0", publisher: "Open Source", source_manager: "apt", cpe_string: "cpe:2.3:a:example:container_engine:27.4:*:*:*:*:*:*:*", ecosystem: "linux" },
    { name: "Node Runtime", version: "22.12.0", publisher: "Open Source", source_manager: "apt", cpe_string: "cpe:2.3:a:nodejs:node.js:22.12:*:*:*:*:*:*:*", ecosystem: "linux" },
    { name: "Python Runtime", version: "3.12.8", publisher: "Open Source", source_manager: "apt", cpe_string: "cpe:2.3:a:python:python:3.12:*:*:*:*:*:*:*", ecosystem: "linux" },
    { name: "PostgreSQL", version: "16.6", publisher: "Open Source", source_manager: "apt", cpe_string: "cpe:2.3:a:postgresql:postgresql:16.6:*:*:*:*:*:*:*", ecosystem: "linux" },
    { name: "Chromium Browser", version: "131.0.6778.204", publisher: "Example Foundation", source_manager: "apt", cpe_string: "cpe:2.3:a:chromium:chromium:131.0:*:*:*:*:*:*:*", ecosystem: "linux" },
  ],
  macos: [
    { name: "Node Runtime", version: "22.12.0", publisher: "Open Source", source_manager: "homebrew", cpe_string: "cpe:2.3:a:nodejs:node.js:22.12:*:*:*:*:*:*:*", ecosystem: "macos" },
    { name: "Chromium Browser", version: "131.0.6778.204", publisher: "Example Foundation", source_manager: "homebrew", cpe_string: "cpe:2.3:a:chromium:chromium:131.0:*:*:*:*:*:*:*", ecosystem: "macos" },
    { name: "Office Suite", version: "16.92", publisher: "Example Software", source_manager: "homebrew", cpe_string: "cpe:2.3:a:example:office:16.92:*:*:*:*:*:*:*", ecosystem: "macos" },
    { name: "VPN Client", version: "22.7.1", publisher: "Example Networks", source_manager: "homebrew", cpe_string: "cpe:2.3:a:example:vpn_client:22.7:*:*:*:*:*:*:*", ecosystem: "macos" },
    { name: "Archive Utility", version: "7.1.4", publisher: "Open Source", source_manager: "homebrew", cpe_string: "cpe:2.3:a:example:archive:7.1:*:*:*:*:*:*:*", ecosystem: "macos" },
    { name: "Remote Support", version: "24.2.0", publisher: "Example Software", source_manager: "homebrew", cpe_string: "cpe:2.3:a:example:remote_support:24.2:*:*:*:*:*:*:*", ecosystem: "macos" },
  ],
};

const PATCH_POOL = [
  {
    package_name: "2025-02 Cumulative Update",
    current_version: "22631.4890",
    target_version: "22631.5189",
    severity: "critical",
    advisory_id: "KB5051987",
    platforms: ["windows"],
  },
  {
    package_name: "Servicing Stack Update",
    current_version: "22621.4746",
    target_version: "22621.5192",
    severity: "high",
    advisory_id: "KB5050575",
    platforms: ["windows"],
  },
  {
    package_name: "Browser Security Update",
    current_version: "131.0.6778.204",
    target_version: "133.0.6943.98",
    severity: "critical",
    advisory_id: "CVE-2025-0444",
    platforms: ["windows", "linux", "macos"],
  },
  {
    package_name: "OpenSSL Security Update",
    current_version: "3.0.13",
    target_version: "3.0.16",
    severity: "high",
    advisory_id: "USN-7251-1",
    platforms: ["linux"],
  },
  {
    package_name: "glibc Security Update",
    current_version: "2.39-0ubuntu8.2",
    target_version: "2.39-0ubuntu8.4",
    severity: "medium",
    advisory_id: "USN-7189-1",
    platforms: ["linux"],
  },
  {
    package_name: "OpenSSH Security Update",
    current_version: "9.6p1",
    target_version: "9.8p1",
    severity: "high",
    advisory_id: "USN-7234-1",
    platforms: ["linux", "macos"],
  },
  {
    package_name: "macOS Security Response",
    current_version: "14.5",
    target_version: "14.7.4",
    severity: "high",
    advisory_id: "APPLE-SA-2025-02",
    platforms: ["macos"],
  },
  {
    package_name: "Node Runtime Update",
    current_version: "22.12.0",
    target_version: "22.13.1",
    severity: "medium",
    advisory_id: "GHSA-2025-01",
    platforms: ["linux", "macos"],
  },
];

const CVE_PLATFORMS: Record<string, string[]> = {
  "CVE-2025-21298": ["windows"],
  "CVE-2025-21418": ["windows"],
  "CVE-2024-38063": ["windows"],
  "CVE-2024-6387": ["linux", "macos"],
  "CVE-2024-3094": ["linux"],
  "CVE-2025-0282": ["windows"],
  "CVE-2024-47076": ["linux", "macos"],
  "CVE-2025-1094": ["linux", "windows"],
  "CVE-2023-48795": ["linux", "macos"],
  "CVE-2024-49138": ["windows"],
};

const CHECK_TEMPLATE: Array<Omit<ComplianceCheck, "node_id" | "status" | "evidence">> = [
  {
    check_id: "fw.enabled",
    category: "Network",
    title: "Host firewall is enabled",
    remediation_hint: "Turn on the built-in firewall for every network profile.",
  },
  {
    check_id: "smb.v1",
    category: "Network",
    title: "SMBv1 protocol is disabled",
    remediation_hint: "Remove the SMBv1 feature and reboot the endpoint.",
  },
  {
    check_id: "account.guest",
    category: "Identity",
    title: "Guest account is disabled",
    remediation_hint: "Disable the guest account and rotate local credentials.",
  },
  {
    check_id: "disk.encryption",
    category: "Data",
    title: "System disk encryption is active",
    remediation_hint: "Enable BitLocker, FileVault or LUKS and escrow the recovery key.",
  },
  {
    check_id: "ssh.root_login",
    category: "Access",
    title: "SSH root login is disabled",
    remediation_hint: "Set PermitRootLogin to no and reload the SSH service.",
  },
  {
    check_id: "updates.automatic",
    category: "Patching",
    title: "Security updates are managed",
    remediation_hint: "Point the endpoint at the local OpenPatch mirror.",
  },
  {
    check_id: "password.length",
    category: "Identity",
    title: "Minimum password length is 14",
    remediation_hint: "Raise the minimum length in the local security policy.",
  },
  {
    check_id: "audit.logging",
    category: "Monitoring",
    title: "Security audit logging is enabled",
    remediation_hint: "Enable process creation and logon auditing, then forward logs.",
  },
];

interface NodeSeed {
  hostname: string;
  os: "windows" | "linux" | "macos";
  osVersion: string;
  osBuild: string;
  kernel: string;
  arch: string;
  ip: string;
  ring: string;
  ou: string;
  minutesAgo: number | null;
  pendingReboot?: boolean;
  status?: string;
  enrolled?: boolean;
}

const NODE_SEEDS: NodeSeed[] = [
  { hostname: "WIN-DC01", os: "windows", osVersion: "Windows Server 2022", osBuild: "20348.3091", kernel: "10.0.20348", arch: "amd64", ip: "192.0.2.11", ring: "production", ou: "Servers/Domain Controllers", minutesAgo: 2 },
  { hostname: "FIN-LT-014", os: "windows", osVersion: "Windows 11 23H2", osBuild: "22631.4890", kernel: "10.0.22631", arch: "amd64", ip: "192.0.2.24", ring: "pilot", ou: "Workstations/Finance", minutesAgo: 4 },
  { hostname: "ENG-WS-22", os: "linux", osVersion: "Ubuntu 24.04 LTS", osBuild: "24.04", kernel: "6.8.0-51-generic", arch: "amd64", ip: "192.0.2.31", ring: "canary", ou: "Workstations/Engineering", minutesAgo: 1 },
  { hostname: "MAC-DESIGN-07", os: "macos", osVersion: "macOS 14.5", osBuild: "23F79", kernel: "Darwin 23.5.0", arch: "arm64", ip: "192.0.2.44", ring: "pilot", ou: "Workstations/Design", minutesAgo: 6 },
  { hostname: "SQL-PROD-02", os: "windows", osVersion: "Windows Server 2019", osBuild: "17763.6893", kernel: "10.0.17763", arch: "amd64", ip: "192.0.2.12", ring: "production", ou: "Servers/Database", minutesAgo: 265, pendingReboot: true, status: "reboot_required" },
  { hostname: "OPS-LT-031", os: "windows", osVersion: "Windows 11 23H2", osBuild: "22631.4890", kernel: "10.0.22631", arch: "amd64", ip: "192.0.2.52", ring: "production", ou: "Workstations/Operations", minutesAgo: 9 },
  { hostname: "WEB-EDGE-03", os: "linux", osVersion: "Ubuntu 22.04 LTS", osBuild: "22.04", kernel: "5.15.0-130-generic", arch: "amd64", ip: "192.0.2.61", ring: "production", ou: "Servers/Web", minutesAgo: 3 },
  { hostname: "BUILD-RUNNER-2", os: "linux", osVersion: "Ubuntu 22.04 LTS", osBuild: "22.04", kernel: "5.15.0-130-generic", arch: "amd64", ip: "192.0.2.62", ring: "canary", ou: "Servers/CI", minutesAgo: 2 },
  { hostname: "HR-LT-118", os: "windows", osVersion: "Windows 10 22H2", osBuild: "19045.5247", kernel: "10.0.19045", arch: "amd64", ip: "192.0.2.71", ring: "production", ou: "Workstations/HR", minutesAgo: 2_980, status: "offline" },
  { hostname: "MAC-ENG-04", os: "macos", osVersion: "macOS 13.6", osBuild: "22G120", kernel: "Darwin 22.6.0", arch: "arm64", ip: "192.0.2.45", ring: "production", ou: "Workstations/Engineering", minutesAgo: 12 },
  { hostname: "DEV-VM-09", os: "linux", osVersion: "Fedora 40", osBuild: "40", kernel: "6.11.4-201.fc40", arch: "amd64", ip: "192.0.2.81", ring: "canary", ou: "Workstations/Engineering", minutesAgo: 5 },
  { hostname: "SALES-LT-207", os: "windows", osVersion: "Windows 11 23H2", osBuild: "22631.4890", kernel: "10.0.22631", arch: "amd64", ip: "192.0.2.91", ring: "pilot", ou: "Workstations/Sales", minutesAgo: 8 },
  { hostname: "BACKUP-NAS-01", os: "linux", osVersion: "Debian 12", osBuild: "12.9", kernel: "6.1.0-30-amd64", arch: "amd64", ip: "192.0.2.101", ring: "production", ou: "Servers/Storage", minutesAgo: 4 },
  { hostname: "TEMP-CONTRACT-5", os: "windows", osVersion: "Windows 11 23H2", osBuild: "22631.4460", kernel: "10.0.22631", arch: "amd64", ip: "192.0.2.111", ring: "pilot", ou: "Workstations/Contractors", minutesAgo: 390, status: "offline", enrolled: false },
];

function buildApps(node: Node, seed: NodeSeed, index: number): InstalledApp[] {
  const pool = APP_POOLS[seed.os] ?? APP_POOLS.windows;
  const count = 4 + (index % 3);
  return Array.from({ length: count }, (_, i) => {
    const base = pool[(index + i) % pool.length];
    const platform =
      seed.os === "linux" ? "apt" : seed.os === "macos" ? "homebrew" : "winget";
    return {
      ...base,
      id: `${node.id}-app-${i}`,
      node_id: node.id,
      source_manager: platform,
      install_date: days(40 + i * 17),
      last_scanned: mins(seed.minutesAgo ?? 30),
    };
  });
}

function buildPatches(node: Node, seed: NodeSeed, index: number): Patch[] {
  const pool = PATCH_POOL.filter((item) => item.platforms.includes(seed.os));
  const count = seed.hostname === "TEMP-CONTRACT-5" ? 5 : Math.min(pool.length, 2 + ((index + seed.hostname.length) % 4));
  const failures = index === 3 || index === 9 ? 1 : 0;
  return Array.from({ length: count }, (_, i) => {
    const base = pool[(index * 2 + i) % pool.length];
    let status = "installed";
    if (i === 0) status = "pending";
    else if (i === 1) status = index % 3 === 0 ? "approved" : "cached_ready";
    else if (i === 2 && index % 4 === 0) status = "scheduled";
    else if (i === 3 && failures) status = "failed";
    return {
      package_name: base.package_name,
      current_version: base.current_version,
      target_version: base.target_version,
      severity: base.severity,
      advisory_id: base.advisory_id,
      id: `${node.id}-patch-${i}`,
      node_id: node.id,
      patch_cache_id: `cache-${(index + i) % 8}`,
      is_security: base.severity !== "medium",
      status: seed.pendingReboot && i === 0 ? "installing" : status,
      exit_code: status === "failed" ? 1603 : status === "installed" ? 0 : null,
      error_log: status === "failed" ? "Installer returned 1603: a reboot was required before this update could apply." : "",
      created_at: days(3),
    } as Patch;
  });
}

function buildVulns(node: Node, index: number): NodeVuln[] {
  const pool = SAMPLE_VULNERABILITIES.filter((vuln) =>
    (CVE_PLATFORMS[vuln.cve_id] ?? ["windows", "linux", "macos"]).includes(node.os_type),
  );
  const count = Math.min(pool.length, 2 + (index % 4));
  return Array.from({ length: count }, (_, i) => {
    const v = pool[(index * 2 + i) % pool.length];
    return {
      cve_id: v.cve_id,
      cvss_v3_score: v.cvss_v3_score,
      epss_score: v.epss_score,
      severity: v.severity,
      description: v.description,
      is_cisa_kev: v.is_cisa_kev,
      status: "open",
      detected_at: days(2 + i),
    };
  });
}

function buildChecks(node: Node, index: number): ComplianceCheck[] {
  const fails = new Set<number>([(index + 1) % 8, (index + 4) % 8]);
  if (node.os_type === "windows") fails.add(1);
  return CHECK_TEMPLATE.map((check, i) => ({
    ...check,
    node_id: node.id,
    status: fails.has(i) ? "fail" : "pass",
    evidence: fails.has(i)
      ? `Probe ${check.check_id} returned a non-compliant value on the last scan.`
      : `Probe ${check.check_id} returned the expected value on the last scan.`,
    checked_at: mins(30 + i),
  }));
}

export const SAMPLE_NODES: Node[] = NODE_SEEDS.map((seed, index) => {
  const id = `node-${String(index + 1).padStart(3, "0")}`;
  const node: Node = {
    id,
    hostname: seed.hostname,
    fqdn: `${seed.hostname.toLowerCase()}.corp.example.com`,
    ad_ou: `OU=${seed.ou.replace(/\//g, ",OU=")},OU=Example,DC=corp,DC=example,DC=com`,
    os_type: seed.os,
    os_version: seed.osVersion,
    os_build: seed.osBuild,
    kernel_version: seed.kernel,
    arch: seed.arch,
    ip_address: seed.ip,
    mac_address: `02:00:${String(index + 16).padStart(2, "0")}:${String(index * 7 + 4).padStart(2, "0")}:1A:${String(index * 3 + 2).padStart(2, "0")}`,
    agent_version: seed.enrolled === false ? "" : "0.1.0",
    enrolled: seed.enrolled !== false,
    network_mode: "offline_lan",
    ring_id: seed.ring,
    status: seed.status ?? "online",
    pending_reboot: Boolean(seed.pendingReboot),
    last_seen: seed.minutesAgo === null ? null : mins(seed.minutesAgo),
    last_seen_seconds_ago:
      seed.minutesAgo === null ? null : Math.round(seed.minutesAgo * 60),
    tags: { site: index < 9 ? "headquarters" : "branch", owner: "IT operations" },
    installed_apps_count: 0,
    pending_patches_count: 0,
    open_vulnerabilities_count: 0,
    critical_vulnerabilities_count: 0,
  };
  const apps = buildApps(node, seed, index);
  const patches = buildPatches(node, seed, index);
  const vulns = buildVulns(node, index);
  const checks = buildChecks(node, index);
  node.installed_apps = apps;
  node.patches = patches;
  node.vulnerabilities = vulns;
  node.compliance_checks = checks;
  node.installed_apps_count = apps.length;
  node.pending_patches_count = patches.filter((p) => p.status !== "installed").length;
  node.open_vulnerabilities_count = vulns.length;
  node.critical_vulnerabilities_count = vulns.filter((v) => v.severity === "critical").length;
  return node;
});

export const SAMPLE_AUDIT: AuditLog[] = [
  { id: 1042, actor_id: "alex.mercer@example.com", actor_type: "user", action: "patch.push", target_type: "node", target_id: "FIN-LT-014", ip_address: "192.0.2.5", created_at: mins(6), metadata: { patches: 3, ring: "pilot" } },
  { id: 1041, actor_id: "system", actor_type: "system", action: "rollout.pause", target_type: "ring", target_id: "production", ip_address: "127.0.0.1", created_at: mins(24), metadata: { reason: "failure budget", failures: 2 } },
  { id: 1040, actor_id: "system", actor_type: "system", action: "feed.sync", target_type: "feed", target_id: "cisa-kev", ip_address: "127.0.0.1", created_at: mins(38), metadata: { records: 1247 } },
  { id: 1039, actor_id: "priya.n@example.com", actor_type: "user", action: "patch.approve", target_type: "node", target_id: "OPS-LT-031", ip_address: "198.51.100.23", created_at: hours(2), metadata: { patches: 4 } },
  { id: 1038, actor_id: "system", actor_type: "system", action: "certificate.issue", target_type: "node", target_id: "ENG-WS-22", ip_address: "127.0.0.1", created_at: hours(3), metadata: { serial: "6A:41:9C:02", days: 90 } },
  { id: 1037, actor_id: "alex.mercer@example.com", actor_type: "user", action: "token.create", target_type: "token", target_id: "tok_9f2a", ip_address: "192.0.2.5", created_at: hours(4), metadata: { uses: 1, ttl_hours: 24 } },
  { id: 1036, actor_id: "system", actor_type: "llm", action: "ai.brief", target_type: "node", target_id: "WIN-DC01", ip_address: "127.0.0.1", created_at: hours(6), metadata: { model: "local", tokens: 812 } },
  { id: 1035, actor_id: "system", actor_type: "system", action: "airgap.export", target_type: "bundle", target_id: "bundle-2026-12-04", ip_address: "127.0.0.1", created_at: days(2), metadata: { files: 128, bytes: 5_368_709_120 } },
];

export const SAMPLE_CACHE: PatchCacheItem[] = [
  { id: "cache-0", os_type: "windows", package_name: "2025-02 Cumulative Update", version: "22631.5189", advisory_or_kb_id: "KB5051987", minio_object_key: "windows/2025/02/kb5051987.msu", sha256_hash: "9f2c4d8a1b6e3f5079c2a4d6e8f0b1c3d5e7f9a1b3c5d7e9f1a3b5c7d9e1f3a5", file_size_bytes: 1_284_000_000, download_status: "cached", last_accessed_at: mins(12), cached_at: days(6) },
  { id: "cache-1", os_type: "windows", package_name: "Servicing Stack Update", version: "22621.5192", advisory_or_kb_id: "KB5050575", minio_object_key: "windows/2025/02/kb5050575.msu", sha256_hash: "3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef012345", file_size_bytes: 64_200_000, download_status: "cached", last_accessed_at: mins(44), cached_at: days(6) },
  { id: "cache-2", os_type: "linux", package_name: "openssl", version: "3.0.16-1ubuntu1", advisory_or_kb_id: "USN-7251-1", minio_object_key: "linux/ubuntu/pool/main/o/openssl/openssl_3.0.16.deb", sha256_hash: "aa11bb22cc33dd44ee55ff66aa77bb88cc99dd00ee11ff22aa33bb44cc55dd66", file_size_bytes: 1_462_000, download_status: "cached", last_accessed_at: hours(2), cached_at: days(4) },
  { id: "cache-3", os_type: "linux", package_name: "glibc", version: "2.39-0ubuntu8.4", advisory_or_kb_id: "USN-7189-1", minio_object_key: "linux/ubuntu/pool/main/g/glibc/libc6_2.39-0ubuntu8.4_amd64.deb", sha256_hash: "bb22cc33dd44ee55ff66aa77bb88cc99dd00ee11ff22aa33bb44cc55dd66ee77", file_size_bytes: 2_842_000, download_status: "downloading", last_accessed_at: null, cached_at: null },
  { id: "cache-4", os_type: "macos", package_name: "macOS Security Response", version: "14.7.4", advisory_or_kb_id: "APPLE-SA-2025-02", minio_object_key: "macos/2025/02/securityresponse.pkg", sha256_hash: "cc33dd44ee55ff66aa77bb88cc99dd00ee11ff22aa33bb44cc55dd66ee77ff88", file_size_bytes: 3_921_000_000, download_status: "cached", last_accessed_at: hours(9), cached_at: days(8) },
  { id: "cache-5", os_type: "windows", package_name: "Chromium Browser", version: "133.0.6943.98", advisory_or_kb_id: "CVE-2025-0444", minio_object_key: "winget/chromium/133.0.6943.98/installer.msi", sha256_hash: "dd44ee55ff66aa77bb88cc99dd00ee11ff22aa33bb44cc55dd66ee77ff8899aa", file_size_bytes: 118_000_000, download_status: "cached", last_accessed_at: hours(1), cached_at: days(1) },
  { id: "cache-6", os_type: "linux", package_name: "openssh-server", version: "9.8p1-3", advisory_or_kb_id: "USN-7234-1", minio_object_key: "linux/ubuntu/pool/main/o/openssh/openssh-server_9.8p1.deb", sha256_hash: "ee55ff66aa77bb88cc99dd00ee11ff22aa33bb44cc55dd66ee77ff8899aabb00", file_size_bytes: 1_144_000, download_status: "failed", last_accessed_at: null, cached_at: null },
  { id: "cache-7", os_type: "macos", package_name: "Node Runtime", version: "22.13.1", advisory_or_kb_id: "GHSA-2025-01", minio_object_key: "homebrew/node/22.13.1/node.pkg", sha256_hash: "ff66aa77bb88cc99dd00ee11ff22aa33bb44cc55dd66ee77ff8899aabb00cc11", file_size_bytes: 84_000_000, download_status: "cached", last_accessed_at: days(1), cached_at: days(2) },
];

export const SAMPLE_TOKENS: EnrollmentToken[] = [
  { id: "tok-1", token_prefix: "op_enroll_9f2a", note: "Branch rollout — week 49", max_uses: 1, uses: 0, revoked: false, expires_at: futureDays(1), created_at: hours(4), state: "active" },
  { id: "tok-2", token_prefix: "op_enroll_41cd", note: "Design team pilot", max_uses: 5, uses: 3, revoked: false, expires_at: futureDays(3), created_at: days(1), state: "active" },
  { id: "tok-3", token_prefix: "op_enroll_77be", note: "Server room batch", max_uses: 10, uses: 10, revoked: false, expires_at: futureDays(2), created_at: days(2), state: "used" },
  { id: "tok-4", token_prefix: "op_enroll_02aa", note: "Contractor laptop (expired)", max_uses: 1, uses: 0, revoked: false, expires_at: days(1), created_at: days(3), state: "expired" },
];

export const SAMPLE_CERTS: CertificateRecord[] = [
  { serial: "6A:41:9C:02", node_id: "node-003", hostname: "ENG-WS-22", fingerprint: "SHA256:4f:2a:91:0c:7e:33:aa:10:5d", expires_at: futureDays(88), created_at: hours(3), revoked_by: "", reason: "", state: "valid" },
  { serial: "6A:41:9C:7F", node_id: "node-001", hostname: "WIN-DC01", fingerprint: "SHA256:91:0c:4f:2a:33:aa:10:7e:5d", expires_at: futureDays(84), created_at: days(2), revoked_by: "", reason: "", state: "valid" },
  { serial: "6A:41:9D:11", node_id: "node-005", hostname: "SQL-PROD-02", fingerprint: "SHA256:33:aa:10:7e:4f:2a:91:0c:5d", expires_at: futureDays(61), created_at: days(12), revoked_by: "", reason: "", state: "valid" },
  { serial: "6A:40:11:08", node_id: "node-009", hostname: "HR-LT-118", fingerprint: "SHA256:10:7e:5d:33:aa:4f:2a:91:0c", expires_at: days(2), created_at: days(92), revoked_by: "", reason: "", state: "expiring" },
  { serial: "69:12:AA:03", node_id: "node-000", hostname: "OLD-DEMO-01", fingerprint: "SHA256:5d:33:aa:10:7e:4f:2a:91:0c", expires_at: futureDays(30), created_at: days(120), revoked_at: days(9), revoked_by: "alex.mercer@example.com", reason: "decommissioned", state: "revoked" },
];

export const SAMPLE_DEPLOYMENTS: DeploymentJob[] = [
  {
    id: "dep-1",
    method: "ssh",
    ring_id: "ring-pilot",
    status: "running",
    created_by: "alex.mercer@example.com",
    token_prefix: "op_enroll_41cd",
    artifact_name: "openpatch-push-ssh-2026-12-10.tar.zst",
    targets: [
      { hostname: "FIN-LT-014", os: "windows", enrolled: true, agent_state: "online", agent_version: "0.1.0", last_seen_seconds_ago: 240 },
      { hostname: "MAC-DESIGN-07", os: "macos", enrolled: true, agent_state: "online", agent_version: "0.1.0", last_seen_seconds_ago: 360 },
      { hostname: "SALES-LT-207", os: "windows", enrolled: true, agent_state: "online", agent_version: "0.1.0", last_seen_seconds_ago: 480 },
    ],
    target_count: 3,
    enrolled_count: 3,
    online_count: 3,
    pending_count: 0,
    progress_percent: 66,
    dispatched_at: mins(18),
    created_at: mins(20),
    updated_at: mins(2),
  },
  {
    id: "dep-2",
    method: "winrm",
    ring_id: "ring-production",
    status: "completed",
    created_by: "priya.n@example.com",
    token_prefix: "op_enroll_77be",
    artifact_name: "openpatch-push-winrm-2026-12-09.tar.zst",
    targets: [
      { hostname: "WIN-DC01", os: "windows", enrolled: true, agent_state: "online", agent_version: "0.1.0", last_seen_seconds_ago: 120 },
      { hostname: "SQL-PROD-02", os: "windows", enrolled: true, agent_state: "reboot_required", agent_version: "0.1.0", last_seen_seconds_ago: 15_900 },
    ],
    target_count: 2,
    enrolled_count: 2,
    online_count: 1,
    pending_count: 0,
    progress_percent: 100,
    dispatched_at: days(1),
    created_at: days(1),
    updated_at: hours(20),
  },
  {
    id: "dep-3",
    method: "ansible",
    ring_id: "ring-canary",
    status: "pending",
    created_by: "system",
    token_prefix: "",
    artifact_name: "openpatch-push-ansible-2026-12-10.tar.zst",
    targets: [
      { hostname: "ENG-WS-22", os: "linux", enrolled: true, agent_state: "online", agent_version: "0.1.0", last_seen_seconds_ago: 60 },
      { hostname: "BUILD-RUNNER-2", os: "linux", enrolled: true, agent_state: "online", agent_version: "0.1.0", last_seen_seconds_ago: 120 },
      { hostname: "DEV-VM-09", os: "linux", enrolled: true, agent_state: "online", agent_version: "0.1.0", last_seen_seconds_ago: 300 },
    ],
    target_count: 3,
    enrolled_count: 3,
    online_count: 3,
    pending_count: 0,
    progress_percent: 0,
    created_at: mins(55),
    updated_at: mins(55),
  },
];

export const SAMPLE_BUNDLES: BundleTransfer[] = [
  { id: "bundle-2026-12-04", filename: "openpatch-airgap-2026-12-04.tar.zst", direction: "export", size_bytes: 5_368_709_120, sha256: "a91f7c4e2d8b6a3f0c5e9d1b7a4f2c8e6d0b3a5f9c1e7d2b4a6f8c0e2d4b6a8f", status: "verified", file_count: 128, artifact_count: 34, signer_fingerprint: "SHA256:4f:2a:91:0c:7e:33", created_by: "alex.mercer@example.com", error: "", created_at: days(2) },
  { id: "bundle-2026-11-20", filename: "openpatch-airgap-2026-11-20.tar.zst", direction: "import", size_bytes: 3_221_225_472, sha256: "b7d1e9f3a5c8e0b2d4f6a9c1e3b5d7f0a2c4e6b8d0f1a3c5e7b9d1f3a5c7e9b0", status: "verified", file_count: 96, artifact_count: 21, signer_fingerprint: "SHA256:4f:2a:91:0c:7e:33", created_by: "staging-sync", error: "", created_at: days(20) },
  { id: "bundle-2026-11-02", filename: "openpatch-airgap-2026-11-02.tar.zst", direction: "import", size_bytes: 1_073_741_824, sha256: "c1e3b5d7f0a2c4e6b8d0f1a3c5e7b9d1f3a5c7e9b0d2f4a6c8e0b2d4f6a8c1e3", status: "rejected", file_count: 0, artifact_count: 0, signer_fingerprint: "unknown", created_by: "unknown", error: "signature did not match the trusted staging key", created_at: days(38) },
];

export const SAMPLE_FEEDS: FeedState[] = [
  { feed: "OSV.dev", status: "ok", records: 18_422, error: "", last_attempt_at: mins(38), last_success_at: mins(38) },
  { feed: "CISA KEV", status: "ok", records: 1_247, error: "", last_attempt_at: mins(38), last_success_at: mins(38) },
  { feed: "FIRST EPSS", status: "ok", records: 312_442, error: "", last_attempt_at: mins(38), last_success_at: mins(38) },
  { feed: "Windows catalog", status: "ok", records: 2_108, error: "", last_attempt_at: hours(5), last_success_at: hours(5) },
];

export const SAMPLE_DIRECTORY: DirectoryIntegration = {
  id: "dir-1",
  host: "dc01.corp.example.com",
  port: 636,
  use_tls: true,
  bind_dn: "CN=svc-openpatch,OU=Service Accounts,DC=corp,DC=example,DC=com",
  base_dn: "DC=corp,DC=example,DC=com",
  sync_interval_seconds: 3600,
  enabled: true,
  secret_set: true,
  tls_verify: true,
  last_sync_at: mins(52),
  last_error: "",
};

export const SAMPLE_PKI: PkiStatus = {
  root_ca_configured: true,
  root_ca_fingerprint: "SHA256:4f:2a:91:0c:7e:33:aa:10:5d:88:12:6b:0e:44:9c:21",
  root_ca_expires_at: futureDays(3_480),
  issued_serials: 14,
  revoked_serials: 1,
};

export const SAMPLE_SESSIONS: SessionInfo[] = [
  { id: "sess-1", ip_address: "192.0.2.5", created_at: hours(1), last_seen_at: mins(1), expires_at: futureDays(7), current: true },
  { id: "sess-2", ip_address: "198.51.100.23", created_at: days(1), last_seen_at: hours(3), expires_at: futureDays(6), current: false },
  { id: "sess-3", ip_address: "192.0.2.77", created_at: days(4), last_seen_at: days(2), expires_at: futureDays(3), current: false },
];

export const SAMPLE_SNAPSHOT: FleetSnapshot = {
  totals: SAMPLE_TOTALS,
  nodes: SAMPLE_NODES,
  vulnerabilities: SAMPLE_VULNERABILITIES,
  cache: SAMPLE_CACHE,
  rings: SAMPLE_RINGS,
  tokens: SAMPLE_TOKENS,
  audit: SAMPLE_AUDIT,
  certificates: SAMPLE_CERTS,
  deployments: SAMPLE_DEPLOYMENTS,
  bundles: SAMPLE_BUNDLES,
  feeds: SAMPLE_FEEDS,
  directory: SAMPLE_DIRECTORY,
  pki: SAMPLE_PKI,
  sessions: SAMPLE_SESSIONS,
};

export const EMPTY_SNAPSHOT: FleetSnapshot = {
  totals: { nodes: 0, online: 0, cache_bytes: 0, open_vulnerabilities: 0, kev_vulnerabilities: 0, enrolled_last_24h: 0 },
  nodes: [],
  vulnerabilities: [],
  cache: [],
  rings: [],
  tokens: [],
  audit: [],
  certificates: [],
  deployments: [],
  bundles: [],
  feeds: [],
  directory: null,
  pki: null,
  sessions: [],
};

export const SAMPLE_DISCOVERED = [
  { hostname: "FIN-LT-015", fqdn: "fin-lt-015.corp.example.com", ou: "Workstations/Finance", os: "Windows 11 23H2", ring: "pilot", enrolled: false },
  { hostname: "FIN-LT-016", fqdn: "fin-lt-016.corp.example.com", ou: "Workstations/Finance", os: "Windows 11 23H2", ring: "pilot", enrolled: false },
  { hostname: "LAB-SRV-02", fqdn: "lab-srv-02.corp.example.com", ou: "Servers/Lab", os: "Ubuntu 24.04", ring: "canary", enrolled: true },
  { hostname: "OPS-LT-041", fqdn: "ops-lt-041.corp.example.com", ou: "Workstations/Operations", os: "Windows 11 23H2", ring: "production", enrolled: true },
];

export const COMPLIANCE_BENCHMARKS = [
  { name: "Network hardening", pass: 26, total: 32 },
  { name: "Identity & access", pass: 19, total: 28 },
  { name: "Data protection", pass: 8, total: 12 },
  { name: "Patch management", pass: 17, total: 24 },
  { name: "Logging & monitoring", pass: 7, total: 16 },
];
