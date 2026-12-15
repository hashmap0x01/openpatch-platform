import { useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  ArrowRight,
  Building2,
  Check,
  ChevronRight,
  CloudDownload,
  Copy,
  Download,
  FileArchive,
  KeyRound,
  Laptop,
  Loader2,
  Monitor,
  Network,
  Play,
  Plus,
  Rocket,
  Server,
  ShieldCheck,
  Terminal,
  Users,
  Zap,
} from "lucide-react";
import { useQueryClient } from "@tanstack/react-query";
import { useFleet } from "@/lib/fleet";
import { useShell } from "@/lib/shell";
import {
  createToken,
  discoverDirectory,
  discoverProxmox,
  downloadWithToken,
  gpoUrl,
  createDeployment,
  revokeToken,
  saveDirectory,
  saveProxmox,
  syncDirectory,
  testDirectory,
  testProxmox,
} from "@/lib/api";
import {
  bytes,
  fmtDate,
  fmtDateTime,
  humanStatus,
  relTime,
  ringLabel,
  statusTone,
} from "@/lib/format";
import type { EnrollmentToken } from "@/lib/types";
import {
  Badge,
  Card,
  CopyButton,
  EmptyState,
  Modal,
  ProgressBar,
  Tabs,
  Toggle,
} from "@/components/ui";
import { PageHeader } from "@/components/Layout";
import { useToast } from "@/components/Toast";

const OS_TABS = [
  { id: "linux", label: "Linux" },
  { id: "windows", label: "Windows" },
  { id: "macos", label: "macOS" },
  { id: "android", label: "Android" },
];

export function Deploy() {
  const fleet = useFleet();
  const shell = useShell();
  const toast = useToast();
  const queryClient = useQueryClient();
  const { tokens, deployments, directory, nodes, rings } = fleet.snapshot;
  const [tokenOpen, setTokenOpen] = useState(false);
  const [issued, setIssued] = useState<string>("");
  const [osTab, setOsTab] = useState("linux");
  const [pushOpen, setPushOpen] = useState(false);
  const [busy, setBusy] = useState<string | null>(null);
  const [enrollRing, setEnrollRing] = useState("");

  useEffect(() => {
    if (!enrollRing && rings.length) setEnrollRing(rings[0].id);
  }, [enrollRing, rings]);

  // Documentation captures set a stable example address so a copied command
  // never shows the throwaway port the screenshot server uses.
  const injectedPublicURL =
    typeof window !== "undefined"
      ? (window as Window & { __OPENPATCH_PUBLIC_URL?: string }).__OPENPATCH_PUBLIC_URL
      : undefined;
  const base =
    injectedPublicURL || fleet.base || (typeof window !== "undefined" ? window.location.origin : "");
  const enrollBase = base && base !== "null" ? base : "https://openpatch.example.com";
  const previewToken = issued || "op_enroll_your_token";
  const installRing = enrollRing || rings[0]?.id || "canary";

  const snippets: Record<string, string> = {
    linux: `# Installs a root systemd service (asks for sudo if needed)
curl -fsSL ${enrollBase}/api/v1/agents/install.sh | \\
  sudo OPENPATCH_TOKEN=${previewToken} OPENPATCH_RING=${installRing} bash`,
    windows: `# Run this in an elevated PowerShell (Run as Administrator)
$env:OPENPATCH_TOKEN="${previewToken}"
$env:OPENPATCH_RING="${installRing}"
iwr ${enrollBase}/api/v1/agents/install.ps1 -UseBasicParsing | iex`,
    macos: `# Installs a root LaunchDaemon (asks for sudo if needed)
curl -fsSL ${enrollBase}/api/v1/agents/install.sh | \\
  sudo OPENPATCH_TOKEN=${previewToken} OPENPATCH_RING=${installRing} bash`,
    android: `# Build the native Android agent, then sideload it on the device.
cd android && ./gradlew :app:assembleDebug
adb install -r app/build/outputs/apk/debug/app-debug.apk

# Open OpenPatch Agent and enroll with:
#   server  ${enrollBase}
#   token   ${previewToken}
# The agent reports apps, patch level and hardening checks.`,
  };

  const newToken = async (note: string, uses: number, ttl: number) => {
    setBusy("token");
    try {
      const token = await createToken(note, uses, ttl);
      setIssued(token.token ?? token.token_prefix);
      setTokenOpen(false);
      await queryClient.invalidateQueries({ queryKey: ["fleet"] });
      toast.push("Enrollment token issued", "Copy it once; the server stores only a hash.", "success");
    } catch (error) {
      toast.push("Could not issue token", error instanceof Error ? error.message : String(error), "error");
    } finally {
      setBusy(null);
    }
  };

  const revoke = async (token: EnrollmentToken) => {
    try {
      await revokeToken(token.id);
      await queryClient.invalidateQueries({ queryKey: ["fleet"] });
      toast.push("Token revoked", `${token.token_prefix} can no longer enroll an agent.`, "success");
    } catch (error) {
      toast.push("Revoke failed", error instanceof Error ? error.message : String(error), "error");
    }
  };

  const downloadGpo = async () => {
    const { url, token } = gpoUrl();
    try {
      await downloadWithToken(url, "openpatch-gpo.zip", token);
    } catch (error) {
      toast.push("GPO download failed", error instanceof Error ? error.message : String(error), "error");
    }
  };

  const activeTokens = tokens.filter((token) => token.state === "active").length;
  const pending = nodes.filter((node) => !node.enrolled).length;

  return (
    <>
      <PageHeader
        title="Deploy & directory"
        subtitle="Enrollment tokens, installers, push jobs and AD discovery"
        badges={<Badge tone={nodes.length || tokens.length ? "accent" : "blue"} dot>{nodes.length || tokens.length ? "LIVE" : "READY TO ENROLL"}</Badge>}
        actions={
          <>
            <button className="btn" onClick={downloadGpo}>
              <FileArchive className="h-3.5 w-3.5" /> Export GPO
            </button>
            <button className="btn-primary" onClick={() => setTokenOpen(true)}>
              <Plus className="h-3.5 w-3.5" /> New token
            </button>
          </>
        }
      />

      <div className="mb-3 grid grid-cols-2 gap-3 xl:grid-cols-4">
        <div className="panel p-4">
          <div className="label">Active tokens</div>
          <div className="mt-1 text-[24px] font-semibold text-ink tabular">{activeTokens}</div>
          <div className="mt-1 text-[10.5px] text-muted">One-use by default</div>
        </div>
        <div className="panel p-4">
          <div className="label">Awaiting enrollment</div>
          <div className="mt-1 text-[24px] font-semibold text-amber tabular">{pending}</div>
          <div className="mt-1 text-[10.5px] text-muted">Known computers without an agent</div>
        </div>
        <div className="panel p-4">
          <div className="label">Deployment jobs</div>
          <div className="mt-1 text-[24px] font-semibold text-ink tabular">{deployments.length}</div>
          <div className="mt-1 text-[10.5px] text-muted">{deployments.filter((job) => job.status === "running").length} running now</div>
        </div>
        <div className="panel p-4">
          <div className="label">Directory</div>
          <div className="mt-1 flex items-center gap-2">
            <span className={`h-2 w-2 rounded-full ${directory?.enabled ? "bg-accent" : "bg-muted"}`} />
            <span className="text-[13px] font-semibold text-ink">{directory?.enabled ? "Connected" : "Not enabled"}</span>
          </div>
          <div className="mt-1 truncate text-[10.5px] text-muted">{directory?.host || "No AD/LDAP integration"}</div>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-3 xl:grid-cols-12">
        <Card
          className="xl:col-span-7"
          title="Enrollment tokens"
          subtitle="Short-lived, single-use secrets that bind an agent to this server"
          bodyClass="p-0"
          action={<button className="btn-ghost" onClick={() => setTokenOpen(true)}><Plus className="h-3 w-3" /> Issue</button>}
        >
          <div className="overflow-x-auto">
            <table className="w-full min-w-[560px]">
              <thead className="border-b border-softline bg-raised/30">
                <tr>
                  <th className="table-head px-4 py-2.5">Token</th>
                  <th className="table-head px-4 py-2.5">Note</th>
                  <th className="table-head px-4 py-2.5">Uses</th>
                  <th className="table-head px-4 py-2.5">Expires</th>
                  <th className="table-head px-4 py-2.5">State</th>
                  <th className="table-head px-4 py-2.5"></th>
                </tr>
              </thead>
              <tbody>
                {tokens.map((token) => (
                  <tr key={token.id} className="border-b border-softline last:border-0">
                    <td className="px-4 py-2.5 font-mono text-[10.5px] text-soft">{token.token_prefix}…</td>
                    <td className="px-4 py-2.5 text-[10.5px] text-muted">{token.note || "—"}</td>
                    <td className="px-4 py-2.5 text-[10.5px] text-soft tabular">{token.uses}/{token.max_uses}</td>
                    <td className="px-4 py-2.5 text-[10.5px] text-muted">{fmtDate(token.expires_at)}</td>
                    <td className="px-4 py-2.5"><Badge tone={statusTone(token.state)} dot>{humanStatus(token.state)}</Badge></td>
                    <td className="px-4 py-2.5 text-right">
                      {token.state === "active" && (
                        <button className="btn-ghost text-danger hover:text-danger" onClick={() => revoke(token)}>
                          Revoke
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {tokens.length === 0 && (
            <div className="p-4">
              <EmptyState icon={<KeyRound className="h-4 w-4" />} title="No enrollment tokens" body="Issue a one-use token, then paste it into the installer on the endpoint." action={<button className="btn-primary" onClick={() => setTokenOpen(true)}>New token</button>} />
            </div>
          )}
        </Card>

        <Card className="xl:col-span-5" title="Install an agent" subtitle="One outbound connection, no inbound port on the endpoint">
          <Tabs tabs={OS_TABS} value={osTab} onChange={setOsTab} />
          <div className="mt-3 flex items-center justify-between gap-3 rounded-xl border border-line bg-raised/30 px-3 py-2.5">
            <div className="min-w-0">
              <div className="text-[11px] font-semibold text-ink">Initial patch ring</div>
              <div className="mt-0.5 text-[9.5px] leading-relaxed text-muted">
                New endpoints start here. Canary is the smallest stage; nothing new jumps straight to Production.
              </div>
            </div>
            <select
              className="input h-8 w-auto shrink-0 text-[11px]"
              value={installRing}
              onChange={(event) => setEnrollRing(event.target.value)}
              aria-label="Initial patch ring"
            >
              {rings.map((ring) => (
                <option key={ring.id} value={ring.id}>{ring.name}</option>
              ))}
              {rings.length === 0 && <option value="canary">Canary</option>}
            </select>
          </div>
          <div className="mt-3 rounded-xl border border-accent/20 bg-accent/[0.04] px-3 py-2.5">
            <div className="flex items-start gap-2">
              <ShieldCheck className="mt-0.5 h-3.5 w-3.5 shrink-0 text-accent" />
              <p className="text-[10px] leading-relaxed text-soft">
                The installer uses <span className="font-semibold text-ink">root</span> on Linux/macOS and a{" "}
                <span className="font-semibold text-ink">LocalSystem service</span> on Windows. That is required
                to apply OS and application patches. It asks for sudo automatically; on Windows run PowerShell
                as Administrator. Agents without these rights can inventory a host but cannot install system
                updates, and the console labels them <span className="text-amber">no root</span>.
              </p>
            </div>
          </div>
          <div className="mt-3 rounded-xl border border-line bg-canvas p-3">
            <pre className="whitespace-pre-wrap break-all font-mono text-[10px] leading-relaxed text-soft">
{snippets[osTab]}
            </pre>
          </div>
          <div className="mt-2 flex items-center gap-2">
            <CopyButton value={snippets[osTab]} label="Copy command" className="border border-line" />
            <span className="text-[10px] text-muted">
              {issued ? "Uses the token you just issued." : "Replace the placeholder token with a real one."}
            </span>
          </div>
          <div className="mt-2 text-[9.5px] leading-relaxed text-muted">
            Check a host without changing it:{" "}
            <code className="break-all font-mono text-soft">
              curl -fsSL {enrollBase}/api/v1/agents/install.sh | bash -s -- --check
            </code>
          </div>
          {(enrollBase.includes("localhost") || enrollBase.includes("127.0.0.1")) && (
            <div className="mt-2 rounded-lg border border-amber/20 bg-amber/[0.04] px-3 py-2 text-[9.5px] leading-relaxed text-amber">
              This command only reaches the server from this computer. For a remote Linux or Windows
              machine, open the dashboard through the server's LAN address first, or set
              <span className="font-mono"> OPENPATCH_PUBLIC_URL </span>
              to that address.
            </div>
          )}
          <div className="mt-3 grid grid-cols-3 gap-2">
            {[
              ["curl", "Download the signed binary"],
              ["register", "Exchange the token for a client certificate"],
              ["root service", "Install and start as root / LocalSystem"],
            ].map(([title, text], index) => (
              <div key={title} className="rounded-lg border border-softline bg-raised/30 p-2">
                <div className="text-[9px] font-semibold uppercase tracking-wider text-accent">Step {index + 1}</div>
                <div className="mt-0.5 font-mono text-[9.5px] text-soft">{title}</div>
                <div className="mt-0.5 text-[9px] leading-relaxed text-muted">{text}</div>
              </div>
            ))}
          </div>
        </Card>

        <Card
          className="xl:col-span-8"
          title="Deployment jobs"
          subtitle="Push installs over WinRM, SSH or Ansible and track them in one ledger"
          bodyClass="p-0"
          action={<button className="btn-ghost" onClick={() => setPushOpen(true)}><Play className="h-3 w-3" /> New job</button>}
        >
          <div className="overflow-x-auto">
            <table className="w-full min-w-[720px]">
              <thead className="border-b border-softline bg-raised/30">
                <tr>
                  <th className="table-head px-4 py-2.5">Job</th>
                  <th className="table-head px-4 py-2.5">Method</th>
                  <th className="table-head px-4 py-2.5">Targets</th>
                  <th className="table-head px-4 py-2.5">Progress</th>
                  <th className="table-head px-4 py-2.5">Status</th>
                  <th className="table-head px-4 py-2.5">Created</th>
                </tr>
              </thead>
              <tbody>
                {deployments.map((job) => (
                  <tr key={job.id} className="border-b border-softline last:border-0">
                    <td className="px-4 py-2.5">
                      <div className="font-mono text-[10px] text-soft">{job.id}</div>
                      <div className="text-[9.5px] text-muted">{ringLabel(fleet.snapshot.rings, job.ring_id)}</div>
                    </td>
                    <td className="px-4 py-2.5"><Badge tone="blue">{job.method}</Badge></td>
                    <td className="px-4 py-2.5 text-[10.5px] text-soft tabular">
                      {job.online_count}/{job.target_count} online
                    </td>
                    <td className="px-4 py-2.5">
                      <div className="flex items-center gap-2">
                        <ProgressBar value={job.progress_percent} tone={job.status === "completed" ? "accent" : "blue"} className="w-20" />
                        <span className="text-[10px] text-muted tabular">{job.progress_percent}%</span>
                      </div>
                    </td>
                    <td className="px-4 py-2.5"><Badge tone={statusTone(job.status)} dot>{humanStatus(job.status)}</Badge></td>
                    <td className="px-4 py-2.5 text-[10px] text-muted">{relTime(job.created_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {deployments.length === 0 && <div className="p-4"><EmptyState title="No deployment jobs" body="Create a job to push the agent to a group of discovered computers." action={<button className="btn" onClick={() => setPushOpen(true)}>New job</button>} /></div>}
        </Card>

        <Card className="xl:col-span-4" title="GPO & remote push" subtitle="Bake the server URL, CA and token into a package">
          <div className="space-y-2">
            {[
              ["Windows GPO startup script", "ZIP with install.ps1, root CA and a one-use token", FileArchive],
              ["WinRM push", "Copies the installer to Windows hosts with an admin account", Terminal],
              ["SSH / Ansible", "Runs the installer on Linux and macOS over SSH", Network],
            ].map(([title, text, Icon]) => (
              <div key={String(title)} className="flex items-start gap-2.5 rounded-lg border border-softline bg-raised/30 p-3">
                <Icon className="mt-0.5 h-4 w-4 shrink-0 text-muted" />
                <div className="min-w-0 flex-1">
                  <div className="text-[11.5px] font-medium text-ink">{title as string}</div>
                  <div className="mt-0.5 text-[10px] leading-relaxed text-muted">{text as string}</div>
                </div>
              </div>
            ))}
          </div>
          <button className="btn mt-3 w-full" onClick={downloadGpo}>
            <Download className="h-3.5 w-3.5" /> Download GPO package
          </button>
          <div className="mt-2 rounded-lg border border-line bg-raised/30 px-3 py-2 text-[10px] leading-relaxed text-muted">
            The package contains a one-use token. Treat it as a secret and do not commit it.
          </div>
        </Card>

        <DirectoryCard className="xl:col-span-12" />
        <ProxmoxCard className="xl:col-span-12" />
      </div>

      <IssueTokenModal open={tokenOpen} busy={busy === "token"} onClose={() => setTokenOpen(false)} onIssue={newToken} />
      <PushModal open={pushOpen} onClose={() => setPushOpen(false)} />
      {issued && (
        <div className="fixed bottom-4 left-1/2 z-[65] w-[min(94vw,620px)] -translate-x-1/2 animate-rise rounded-xl border border-accent/30 bg-surface p-3 shadow-drawer">
          <div className="flex items-start gap-2">
            <Check className="mt-0.5 h-4 w-4 shrink-0 text-accent" />
            <div className="min-w-0 flex-1">
              <div className="text-[11.5px] font-semibold text-ink">Token issued — copy it now</div>
              <div className="mt-1 flex items-center gap-2">
                <code className="min-w-0 flex-1 truncate rounded-md border border-line bg-canvas px-2 py-1 font-mono text-[10px] text-accent">{issued}</code>
                <CopyButton value={issued} label="Copy" />
              </div>
              <div className="mt-1 text-[9.5px] text-muted">The server keeps only a hash. It will not be shown again.</div>
            </div>
            <button className="btn-ghost" onClick={() => setIssued("")}>Close</button>
          </div>
        </div>
      )}
    </>
  );
}

function DirectoryCard({ className }: { className?: string }) {
  const fleet = useFleet();
  const toast = useToast();
  const queryClient = useQueryClient();
  const directory = fleet.snapshot.directory;
  const [host, setHost] = useState(directory?.host ?? "");
  const [port, setPort] = useState(String(directory?.port ?? 389));
  const [useTls, setUseTls] = useState(directory?.use_tls ?? false);
  const [bindDn, setBindDn] = useState(directory?.bind_dn ?? "");
  const [baseDn, setBaseDn] = useState(directory?.base_dn ?? "");
  const [password, setPassword] = useState("");
  const [enabled, setEnabled] = useState(directory?.enabled ?? false);
  const [busy, setBusy] = useState<string | null>(null);
  const [computers, setComputers] = useState<Array<{ hostname: string; ou: string; os: string; ring?: string; enrolled?: boolean }>>([]);

  // The fleet snapshot usually arrives after this panel mounts, so hydrate the
  // editable form once the saved integration is known. It only reacts to the
  // saved values, not to the operator's in-progress edits.
  useEffect(() => {
    if (!directory) return;
    setHost(directory.host ?? "");
    setPort(String(directory.port || 389));
    setUseTls(directory.use_tls ?? false);
    setBindDn(directory.bind_dn ?? "");
    setBaseDn(directory.base_dn ?? "");
    setEnabled(directory.enabled ?? false);
  }, [directory?.id, directory?.host, directory?.port, directory?.use_tls, directory?.bind_dn, directory?.base_dn, directory?.enabled]);

  const body = () => ({
    host,
    port: Number(port) || 389,
    use_tls: useTls,
    bind_dn: bindDn,
    bind_password: password,
    base_dn: baseDn,
    enabled,
    sync_interval_seconds: directory?.sync_interval_seconds ?? 3600,
  });

  const run = async (kind: "save" | "test" | "discover" | "sync") => {
    setBusy(kind);
    try {
      if (kind === "save") {
        await saveDirectory(body());
        await queryClient.invalidateQueries({ queryKey: ["fleet"] });
        toast.push("Directory settings saved", "The bind password is sealed on the server.", "success");
      } else if (kind === "test") {
        const result = await testDirectory();
        toast.push("Directory answered", `Bind succeeded. ${JSON.stringify(result).slice(0, 120)}`, "success");
      } else if (kind === "discover") {
        const result = await discoverDirectory();
        const found = (result.computers ?? []) as typeof computers;
        setComputers(found);
        toast.push("Discovery complete", `${found.length} computer objects returned.`, "success");
      } else {
        const result = await syncDirectory();
        await queryClient.invalidateQueries({ queryKey: ["fleet"] });
        toast.push("Directory sync complete", JSON.stringify(result).slice(0, 140), "success");
      }
    } catch (error) {
      toast.push(`Directory ${kind} failed`, error instanceof Error ? error.message : String(error), "error");
    } finally {
      setBusy(null);
    }
  };

  return (
    <Card
      className={className}
      title="Active Directory / LDAP"
      subtitle="Optional: import computers and groups, then map an OU to a patch ring"
      action={
        <Badge tone={directory?.enabled ? "accent" : "neutral"} dot>
          {directory?.enabled ? "Enabled" : "Optional"}
        </Badge>
      }
    >
      <div className="grid gap-4 lg:grid-cols-12">
        <div className="space-y-3 lg:col-span-5">
          <div className="grid grid-cols-3 gap-2">
            <div className="col-span-2">
              <label className="label" htmlFor="dir-host">Directory host</label>
              <input id="dir-host" className="input mt-1" value={host} onChange={(event) => setHost(event.target.value)} />
            </div>
            <div>
              <label className="label" htmlFor="dir-port">Port</label>
              <input id="dir-port" className="input mt-1" value={port} onChange={(event) => setPort(event.target.value)} />
            </div>
          </div>
          <div className="grid grid-cols-2 gap-2">
            <div>
              <label className="label" htmlFor="dir-bind">Bind DN</label>
              <input id="dir-bind" className="input mt-1 font-mono text-[10px]" value={bindDn} onChange={(event) => setBindDn(event.target.value)} />
            </div>
            <div>
              <label className="label" htmlFor="dir-base">Base DN</label>
              <input id="dir-base" className="input mt-1 font-mono text-[10px]" value={baseDn} onChange={(event) => setBaseDn(event.target.value)} />
            </div>
          </div>
          <div>
            <label className="label" htmlFor="dir-pass">Bind password</label>
            <input
              id="dir-pass"
              type="password"
              className="input mt-1"
              value={password}
              onChange={(event) => setPassword(event.target.value)}
              placeholder={directory?.secret_set ? "Leave blank to reuse the sealed password" : "Not set"}
              autoComplete="new-password"
            />
          </div>
          <div className="grid grid-cols-2 gap-3 rounded-lg border border-softline bg-raised/30 p-3">
            <Toggle checked={useTls} onChange={setUseTls} label="Use TLS" description="LDAPS / StartTLS" />
            <Toggle checked={enabled} onChange={setEnabled} label="Enabled" description="Scheduled import" />
          </div>
          <div className="flex flex-wrap gap-2">
            <button className="btn-primary h-8" onClick={() => run("save")} disabled={busy !== null}>
              {busy === "save" ? <Loader2 className="h-3 w-3 animate-spin" /> : <Check className="h-3 w-3" />} Save
            </button>
            <button className="btn h-8" onClick={() => run("test")} disabled={busy !== null}>
              {busy === "test" ? <Loader2 className="h-3 w-3 animate-spin" /> : <Network className="h-3 w-3" />} Test bind
            </button>
            <button className="btn h-8" onClick={() => run("discover")} disabled={busy !== null}>
              {busy === "discover" ? <Loader2 className="h-3 w-3 animate-spin" /> : <Users className="h-3 w-3" />} Discover
            </button>
            <button className="btn h-8" onClick={() => run("sync")} disabled={busy !== null}>
              {busy === "sync" ? <Loader2 className="h-3 w-3 animate-spin" /> : <RefreshCwIcon />} Sync now
            </button>
          </div>
          {directory?.last_error && (
            <div className="flex items-start gap-2 rounded-lg border border-danger/25 bg-danger/[0.05] px-3 py-2 text-[10px] leading-relaxed text-danger">
              <AlertTriangle className="mt-0.5 h-3 w-3 shrink-0" /> {directory.last_error}
            </div>
          )}
          {directory?.last_sync_at && (
            <div className="text-[10px] text-muted">Last sync {fmtDateTime(directory.last_sync_at)}</div>
          )}
        </div>

        <div className="lg:col-span-7">
          <div className="mb-2 flex items-center justify-between">
            <span className="text-[11.5px] font-semibold text-ink">Discovered computers</span>
            <span className="text-[10px] text-muted">{computers.length} shown</span>
          </div>
          <div className="max-h-[260px] overflow-y-auto rounded-xl border border-softline">
            <table className="w-full">
              <thead className="sticky top-0 border-b border-softline bg-surface">
                <tr>
                  <th className="table-head px-3 py-2">Computer</th>
                  <th className="table-head px-3 py-2">OU</th>
                  <th className="table-head px-3 py-2">OS</th>
                  <th className="table-head px-3 py-2">Agent</th>
                </tr>
              </thead>
              <tbody>
                {computers.map((computer) => (
                  <tr key={computer.hostname} className="border-b border-softline last:border-0">
                    <td className="px-3 py-2 text-[10.5px] font-medium text-ink">{computer.hostname}</td>
                    <td className="px-3 py-2 text-[9.5px] text-muted">{computer.ou}</td>
                    <td className="px-3 py-2 text-[9.5px] text-muted">{computer.os}</td>
                    <td className="px-3 py-2">
                      {computer.enrolled ? <Badge tone="accent">managed</Badge> : <Badge tone="amber">pending</Badge>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            {computers.length === 0 && (
              <div className="px-3 py-8 text-center text-[10.5px] text-muted">
                Run Discover to list computers from the directory. Nothing is imported until a sync.
              </div>
            )}
          </div>
          <div className="mt-2 text-[10px] leading-relaxed text-muted">
            A discovered object is not a managed endpoint. It becomes one after the agent enrolls with a
            token. Map an OU to a ring to place new computers in the right rollout group automatically.
          </div>
        </div>
      </div>
    </Card>
  );
}

function ProxmoxCard({ className }: { className?: string }) {
  const fleet = useFleet();
  const toast = useToast();
  const queryClient = useQueryClient();
  const state = fleet.snapshot.proxmox ?? { integration: null, links: [] };
  const integration = state.integration;
  const links = state.links;
  const [baseUrl, setBaseUrl] = useState(integration?.base_url ?? "");
  const [tokenId, setTokenId] = useState(integration?.token_id ?? "");
  const [tokenSecret, setTokenSecret] = useState("");
  const [caPem, setCaPem] = useState(integration?.tls_ca_pem ?? "");
  const [tlsInsecure, setTlsInsecure] = useState(integration?.tls_insecure ?? false);
  const [enabled, setEnabled] = useState(integration?.enabled ?? false);
  const [busy, setBusy] = useState<string | null>(null);

  useEffect(() => {
    if (!integration) return;
    setBaseUrl(integration.base_url ?? "");
    setTokenId(integration.token_id ?? "");
    setCaPem(integration.tls_ca_pem ?? "");
    setTlsInsecure(integration.tls_insecure ?? false);
    setEnabled(integration.enabled ?? false);
  }, [integration?.id, integration?.base_url, integration?.token_id, integration?.tls_ca_pem, integration?.tls_insecure, integration?.enabled]);

  const run = async (kind: "save" | "test" | "discover") => {
    setBusy(kind);
    try {
      if (kind === "save") {
        await saveProxmox({
          base_url: baseUrl,
          token_id: tokenId,
          token_secret: tokenSecret,
          tls_ca_pem: caPem,
          tls_insecure: tlsInsecure,
          enabled,
        });
        setTokenSecret("");
        await queryClient.invalidateQueries({ queryKey: ["fleet"] });
        toast.push("Proxmox settings saved", "The API token secret is sealed on the server.", "success");
      } else if (kind === "test") {
        const result = await testProxmox();
        await queryClient.invalidateQueries({ queryKey: ["fleet"] });
        toast.push("Proxmox answered", `Version ${String(result.version ?? "unknown")} with ${String(result.guests ?? 0)} guests visible.`, "success");
      } else {
        const result = await discoverProxmox();
        await queryClient.invalidateQueries({ queryKey: ["fleet"] });
        toast.push(
          "Proxmox discovery complete",
          `${result.matched} of ${result.endpoints} endpoints mapped against ${result.guests} guests.`,
          "success",
        );
      }
    } catch (error) {
      await queryClient.invalidateQueries({ queryKey: ["fleet"] });
      toast.push(`Proxmox ${kind} failed`, error instanceof Error ? error.message : String(error), "error");
    } finally {
      setBusy(null);
    }
  };

  return (
    <Card
      className={className}
      title="Proxmox host power adapter"
      subtitle="Restart LXC container endpoints from their Proxmox host with a scoped API token; credentials stay on the server"
      action={
        <Badge tone={integration?.enabled ? "accent" : "neutral"} dot>
          {integration?.enabled ? "Enabled" : integration ? "Disabled" : "Not configured"}
        </Badge>
      }
    >
      <div className="grid gap-4 lg:grid-cols-12">
        <div className="space-y-3 lg:col-span-5">
          <div>
            <label className="label" htmlFor="prox-url">Proxmox API URL</label>
            <input
              id="prox-url"
              className="input mt-1 font-mono text-[10.5px]"
              value={baseUrl}
              onChange={(event) => setBaseUrl(event.target.value)}
              placeholder="https://192.168.1.10:8006"
            />
          </div>
          <div className="grid grid-cols-2 gap-2">
            <div>
              <label className="label" htmlFor="prox-token-id">API token id</label>
              <input
                id="prox-token-id"
                className="input mt-1 font-mono text-[10px]"
                value={tokenId}
                onChange={(event) => setTokenId(event.target.value)}
                placeholder="root@pam!openpatch"
              />
            </div>
            <div>
              <label className="label" htmlFor="prox-secret">Token secret</label>
              <input
                id="prox-secret"
                type="password"
                className="input mt-1"
                value={tokenSecret}
                onChange={(event) => setTokenSecret(event.target.value)}
                placeholder={integration?.secret_set ? "Leave blank to reuse the sealed secret" : "Not set"}
                autoComplete="new-password"
              />
            </div>
          </div>
          <div>
            <label className="label" htmlFor="prox-ca">CA certificate PEM (optional)</label>
            <textarea
              id="prox-ca"
              className="input mt-1 min-h-[52px] font-mono text-[9.5px]"
              value={caPem}
              onChange={(event) => setCaPem(event.target.value)}
              placeholder="Paste the Proxmox cluster CA certificate; leave blank for a trusted cert or with the TLS override below"
            />
          </div>
          <div className="grid grid-cols-2 gap-3 rounded-lg border border-softline bg-raised/30 p-3">
            <Toggle checked={enabled} onChange={setEnabled} label="Enabled" description="Allow host restarts" />
            <Toggle
              checked={tlsInsecure}
              onChange={setTlsInsecure}
              label="TLS override"
              description="Allow self-signed (lab only)"
            />
          </div>
          <div className="flex flex-wrap gap-2">
            <button className="btn-primary h-8" onClick={() => run("save")} disabled={busy !== null}>
              {busy === "save" ? <Loader2 className="h-3 w-3 animate-spin" /> : <Check className="h-3 w-3" />} Save
            </button>
            <button className="btn h-8" onClick={() => run("test")} disabled={busy !== null}>
              {busy === "test" ? <Loader2 className="h-3 w-3 animate-spin" /> : <Network className="h-3 w-3" />} Test connection
            </button>
            <button className="btn h-8" onClick={() => run("discover")} disabled={busy !== null}>
              {busy === "discover" ? <Loader2 className="h-3 w-3 animate-spin" /> : <Server className="h-3 w-3" />} Discover &amp; map
            </button>
          </div>
          {integration?.last_test_error && (
            <div className="flex items-start gap-2 rounded-lg border border-danger/25 bg-danger/[0.05] px-3 py-2 text-[10px] leading-relaxed text-danger">
              <AlertTriangle className="mt-0.5 h-3 w-3 shrink-0" /> {integration.last_test_error}
            </div>
          )}
          {integration?.last_tested_at && (
            <div className="text-[10px] text-muted">
              Last tested {fmtDateTime(integration.last_tested_at)} ·{" "}
              {integration.last_test_ok ? "connection ok" : "connection failed"}
            </div>
          )}
          <div className="text-[9.5px] leading-relaxed text-muted">
            Create a dedicated Proxmox user and API token (for example <span className="font-mono">openpatch@pve!openpatch</span>),
            grant <span className="font-mono">PVEAuditor</span> on <span className="font-mono">/</span> for cluster discovery and{" "}
            <span className="font-mono">VM.Audit</span> + <span className="font-mono">VM.PowerMgmt</span> only on the guest paths
            (<span className="font-mono">/vms/&lt;id&gt;</span>) you want OpenPatch to map and restart.
          </div>
        </div>

        <div className="lg:col-span-7">
          <div className="mb-2 flex items-center justify-between">
            <span className="text-[11.5px] font-semibold text-ink">Endpoint → guest mappings</span>
            <span className="text-[10px] text-muted">{links.length} mapped</span>
          </div>
          <div className="max-h-[260px] overflow-y-auto rounded-xl border border-softline">
            <table className="w-full">
              <thead className="sticky top-0 border-b border-softline bg-surface">
                <tr>
                  <th className="table-head px-3 py-2">Endpoint</th>
                  <th className="table-head px-3 py-2">Proxmox guest</th>
                  <th className="table-head px-3 py-2">Host node</th>
                  <th className="table-head px-3 py-2">Matched</th>
                </tr>
              </thead>
              <tbody>
                {links.map((link) => (
                  <tr key={`${link.node_id}-${link.guest_type}-${link.vmid}`} className="border-b border-softline last:border-0">
                    <td className="px-3 py-2 text-[10.5px] font-medium text-ink">{link.hostname || link.node_id}</td>
                    <td className="px-3 py-2 font-mono text-[10px] text-soft">
                      {link.guest_type} {link.vmid} {link.guest_name ? `(${link.guest_name})` : ""}
                    </td>
                    <td className="px-3 py-2 text-[10px] text-muted">{link.host_node}</td>
                    <td className="px-3 py-2 text-[9.5px] text-muted">{link.matched_by || "mac"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            {links.length === 0 && (
              <div className="px-3 py-8 text-center text-[10.5px] text-muted">
                Save and test the connection, then run Discover &amp; map. Discovery reads LXC/QEMU NIC MAC addresses and matches them to enrolled endpoints.
              </div>
            )}
          </div>
          <div className="mt-2 text-[10px] leading-relaxed text-muted">
            Mapping is read-only discovery; nothing restarts automatically. Container endpoints with a mapping show
            {" "}<span className="font-medium text-soft">Restart via Proxmox</span> only when they report a pending reboot,
            the ring&apos;s reboot policy allows it, and an operator confirms.
          </div>
        </div>
      </div>
    </Card>
  );
}

function RefreshCwIcon() {
  return <Zap className="h-3 w-3" />;
}

function IssueTokenModal({
  open,
  busy,
  onClose,
  onIssue,
}: {
  open: boolean;
  busy: boolean;
  onClose: () => void;
  onIssue: (note: string, uses: number, ttl: number) => void;
}) {
  const [note, setNote] = useState("Branch rollout");
  const [uses, setUses] = useState("1");
  const [ttl, setTtl] = useState("24");
  return (
    <Modal
      open={open}
      onClose={onClose}
      title="Issue an enrollment token"
      subtitle="The endpoint exchanges it once for a client certificate. No inbound port is opened."
      footer={
        <>
          <button className="btn" onClick={onClose} disabled={busy}>Cancel</button>
          <button
            className="btn-primary"
            onClick={() => onIssue(note, Number(uses) || 1, Number(ttl) || 24)}
            disabled={busy}
          >
            {busy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <KeyRound className="h-3.5 w-3.5" />}
            Issue token
          </button>
        </>
      }
    >
      <div className="space-y-3">
        <div>
          <label className="label" htmlFor="token-note">Note</label>
          <input id="token-note" className="input mt-1" value={note} onChange={(event) => setNote(event.target.value)} />
        </div>
        <div className="grid grid-cols-2 gap-3">
          <div>
            <label className="label" htmlFor="token-uses">Maximum uses</label>
            <input id="token-uses" className="input mt-1" type="number" min={1} value={uses} onChange={(event) => setUses(event.target.value)} />
          </div>
          <div>
            <label className="label" htmlFor="token-ttl">Expires in hours</label>
            <input id="token-ttl" className="input mt-1" type="number" min={1} value={ttl} onChange={(event) => setTtl(event.target.value)} />
          </div>
        </div>
        <div className="rounded-lg border border-line bg-raised/40 px-3 py-2.5 text-[10.5px] leading-relaxed text-muted">
          Prefer one use per endpoint. The token value is shown once after issuing; the database stores only
          its hash.
        </div>
      </div>
    </Modal>
  );
}

function PushModal({ open, onClose }: { open: boolean; onClose: () => void }) {
  const fleet = useFleet();
  const toast = useToast();
  const queryClient = useQueryClient();
  const [method, setMethod] = useState("ssh");
  const [ring, setRing] = useState(fleet.snapshot.rings[0]?.id ?? "canary");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!ring && fleet.snapshot.rings.length) {
      setRing(fleet.snapshot.rings[0].id);
    }
  }, [ring, fleet.snapshot.rings]);

  const submit = async () => {
    const targets = fleet.snapshot.nodes
      .filter((node) => node.ring_id === ring)
      .map((node) => ({ hostname: node.hostname, fqdn: node.fqdn, os: node.os_type, ring }));
    if (!targets.length) {
      toast.push("No targets in that ring", "Enroll at least one endpoint, or pick another ring.", "error");
      return;
    }
    setBusy(true);
    try {
      await createDeployment(method, ring, targets);
      await queryClient.invalidateQueries({ queryKey: ["fleet"] });
      toast.push("Deployment created", `A ${method} job was queued for ${ringLabel(fleet.snapshot.rings, ring)} (${targets.length} targets).`, "success");
      onClose();
    } catch (error) {
      toast.push("Deployment failed", error instanceof Error ? error.message : String(error), "error");
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      open={open}
      onClose={onClose}
      title="Create a deployment job"
      subtitle="The server writes a signed archive with the installer and a one-use token."
      footer={
        <>
          <button className="btn" onClick={onClose} disabled={busy}>Cancel</button>
          <button className="btn-primary" onClick={submit} disabled={busy}>
            {busy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Rocket className="h-3.5 w-3.5" />}
            Create job
          </button>
        </>
      }
    >
      <div className="space-y-3">
        <div>
          <label className="label" htmlFor="push-method">Push method</label>
          <select id="push-method" className="input mt-1" value={method} onChange={(event) => setMethod(event.target.value)}>
            <option value="ssh">SSH</option>
            <option value="winrm">WinRM</option>
            <option value="ansible">Ansible</option>
            <option value="gpo">GPO package</option>
          </select>
        </div>
        <div>
          <label className="label" htmlFor="push-ring">Target ring</label>
          <select id="push-ring" className="input mt-1" value={ring} onChange={(event) => setRing(event.target.value)}>
            {fleet.snapshot.rings.map((item) => (
              <option key={item.id} value={item.id}>{item.name} · {item.node_count} endpoints</option>
            ))}
          </select>
        </div>
        <div className="rounded-lg border border-line bg-raised/40 px-3 py-2.5 text-[10.5px] leading-relaxed text-muted">
          Credentials for WinRM and SSH are supplied to the server through its environment or a sealed
          secret. This page never sees them.
        </div>
      </div>
    </Modal>
  );
}
