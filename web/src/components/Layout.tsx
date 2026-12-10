import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import {
  AlertTriangle,
  Bell,
  ChevronRight,
  Command,
  HardDrive,
  Layers3,
  LayoutDashboard,
  Loader2,
  Menu,
  Monitor,
  Moon,
  PlugZap,
  RefreshCw,
  Rocket,
  ScrollText,
  Search,
  Server,
  Settings2,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Sun,
  Wifi,
  WifiOff,
  X,
} from "lucide-react";
import type { ViewId } from "@/lib/types";
import { useFleet } from "@/lib/fleet";
import { login } from "@/lib/api";
import { useShell } from "@/lib/shell";
import { fmtDateTime, relTime } from "@/lib/format";
import { Badge, Modal } from "@/components/ui";
import { useToast } from "@/components/Toast";

const NAV: Array<{
  id: ViewId;
  label: string;
  icon: typeof LayoutDashboard;
  hint: string;
}> = [
  { id: "overview", label: "Fleet overview", icon: LayoutDashboard, hint: "Patch posture at a glance" },
  { id: "endpoints", label: "Endpoints", icon: Monitor, hint: "Inventory, patches and CVEs" },
  { id: "vulnerabilities", label: "Vulnerabilities", icon: ShieldAlert, hint: "CVE, KEV and EPSS triage" },
  { id: "rings", label: "Patch rings", icon: Layers3, hint: "Staged rollouts and windows" },
  { id: "cache", label: "Patch cache", icon: HardDrive, hint: "Local binaries and air-gap" },
  { id: "deploy", label: "Deploy & directory", icon: Rocket, hint: "Tokens, installers, AD sync" },
  { id: "security", label: "Security & access", icon: ShieldCheck, hint: "CA, certificates and roles" },
  { id: "audit", label: "Audit & reports", icon: ScrollText, hint: "Immutable trail and exports" },
  { id: "copilot", label: "AI copilot", icon: Sparkles, hint: "Optional local model help" },
];

const PAGE_META: Record<ViewId, { title: string; subtitle: string }> = {
  overview: { title: "Fleet overview", subtitle: "Patch posture and exposure across the managed fleet" },
  endpoints: { title: "Endpoints", subtitle: "Every discovered computer, its software and its patch state" },
  vulnerabilities: { title: "Vulnerabilities", subtitle: "CVE exposure ranked by severity, KEV status and exploit likelihood" },
  rings: { title: "Patch rings", subtitle: "Staged rollout rings, maintenance windows and failure budgets" },
  cache: { title: "Patch cache", subtitle: "Checksum-verified binaries held locally and air-gap transfers" },
  deploy: { title: "Deploy & directory", subtitle: "Enrollment tokens, installers, push jobs and AD discovery" },
  security: { title: "Security & access", subtitle: "Internal CA, agent certificates, roles and sessions" },
  audit: { title: "Audit & reports", subtitle: "Append-only activity trail and compliance exports" },
  copilot: { title: "AI copilot", subtitle: "Optional local model assistance for triage and recipes" },
};

export function Layout({ children }: { children: ReactNode }) {
  const fleet = useFleet();
  const shell = useShell();
  const toast = useToast();
  const view = shell.view;
  const [mobileOpen, setMobileOpen] = useState(false);
  const [notificationsOpen, setNotificationsOpen] = useState(false);
  const [query, setQuery] = useState("");
  const [searchFocus, setSearchFocus] = useState(false);
  const searchRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "k") {
        event.preventDefault();
        searchRef.current?.focus();
      }
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, []);

  useEffect(() => setMobileOpen(false), [view]);

  const results = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return { pages: [], nodes: [], vulns: [] };
    const pages = NAV.filter(
      (item) => item.label.toLowerCase().includes(q) || item.hint.toLowerCase().includes(q),
    ).slice(0, 4);
    const nodes = fleet.snapshot.nodes
      .filter(
        (node) =>
          node.hostname.toLowerCase().includes(q) ||
          node.fqdn.toLowerCase().includes(q) ||
          node.ip_address.includes(q),
      )
      .slice(0, 4);
    const vulns = fleet.snapshot.vulnerabilities
      .filter((vuln) => vuln.cve_id.toLowerCase().includes(q))
      .slice(0, 3);
    return { pages, nodes, vulns };
  }, [query, fleet.snapshot]);

  const openSearchResult = (target: ViewId, nodeId?: string) => {
    setQuery("");
    setSearchFocus(false);
    if (nodeId) shell.openNode(nodeId);
    else shell.navigate(target);
  };

  const attention = useMemo(() => {
    const items: Array<{ title: string; body: string; view: ViewId }> = [];
    const kev = fleet.snapshot.vulnerabilities.find((v) => v.is_cisa_kev);
    if (kev) {
      items.push({
        title: `${kev.cve_id} is on the CISA KEV list`,
        body: `${kev.severity} severity · EPSS ${(kev.epss_score * 100).toFixed(0)}% · patch first`,
        view: "vulnerabilities",
      });
    }
    const paused = fleet.snapshot.rings.find((ring) => ring.state === "paused");
    if (paused) {
      items.push({
        title: `${paused.name} rollout is paused`,
        body: paused.pause_reason || "Failure budget reached",
        view: "rings",
      });
    }
    const expiring = fleet.snapshot.certificates.find((cert) => cert.state === "expiring");
    if (expiring) {
      items.push({
        title: `${expiring.hostname} certificate expires soon`,
        body: `Serial ${expiring.serial} · re-enroll the agent to rotate it`,
        view: "security",
      });
    }
    return items;
  }, [fleet.snapshot]);

  return (
    <div className="flex min-h-screen bg-canvas">
      {mobileOpen && (
        <button
          className="fixed inset-0 z-40 bg-black/50 lg:hidden"
          onClick={() => setMobileOpen(false)}
          aria-label="Close menu"
        />
      )}
      <aside
        className={`no-print fixed inset-y-0 left-0 z-50 flex w-[236px] shrink-0 flex-col border-r border-softline bg-surface transition-transform lg:static lg:translate-x-0 ${
          mobileOpen ? "translate-x-0" : "-translate-x-full"
        }`}
      >
        <div className="flex h-16 items-center gap-2.5 border-b border-softline px-4">
          <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-accent/15 text-accent ring-1 ring-accent/30">
            <ShieldCheck className="h-5 w-5" />
          </div>
          <div className="min-w-0">
            <div className="text-[15px] font-semibold leading-none tracking-tight text-ink">OpenPatch</div>
            <div className="mt-1 text-[8.5px] font-semibold uppercase tracking-[0.22em] text-muted">
              Patch &amp; vuln
            </div>
          </div>
          <button className="btn-ghost ml-auto lg:hidden" onClick={() => setMobileOpen(false)} aria-label="Close">
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="px-4 pb-1 pt-4">
          <div className="label">Workspace</div>
        </div>
        <nav className="flex-1 space-y-0.5 overflow-y-auto px-2 pb-3">
          {NAV.map((item) => {
            const active = item.id === view;
            const Icon = item.icon;
            return (
              <button
                key={item.id}
                onClick={() => shell.navigate(item.id)}
                aria-current={active ? "page" : undefined}
                className={`group flex w-full items-center gap-2.5 rounded-lg px-2.5 py-2 text-left text-[12.5px] transition ${
                  active
                    ? "bg-accent/10 font-medium text-accent ring-1 ring-inset ring-accent/15"
                    : "text-soft hover:bg-raised hover:text-ink"
                }`}
              >
                <Icon className={`h-4 w-4 shrink-0 ${active ? "text-accent" : "text-muted group-hover:text-soft"}`} />
                <span className="truncate">{item.label}</span>
                {item.id === "vulnerabilities" && fleet.snapshot.totals.kev_vulnerabilities > 0 && (
                  <span className="ml-auto rounded-full bg-danger/15 px-1.5 text-[9px] font-semibold text-danger">
                    {fleet.snapshot.totals.kev_vulnerabilities}
                  </span>
                )}
              </button>
            );
          })}
        </nav>

        <div className="border-t border-softline p-3">
          <div className="rounded-xl border border-line bg-raised/40 p-3">
            <div className="flex items-center justify-between gap-2">
              <span className="label">Control plane</span>
              <span
                className={`inline-flex items-center gap-1 text-[9.5px] font-semibold uppercase tracking-wider ${
                  fleet.isLive ? "text-accent" : "text-amber"
                }`}
              >
                <span className={`h-1.5 w-1.5 rounded-full ${fleet.isLive ? "bg-accent" : "bg-amber"}`} />
                {fleet.isLive ? "Live" : "Sample"}
              </span>
            </div>
            <div className="mt-2 truncate text-[11px] font-medium text-soft">
              {fleet.isLive ? fleet.base || "Same origin" : "Sample fleet — no server connected"}
            </div>
            <div className="mt-0.5 text-[10.5px] leading-relaxed text-muted">
              {fleet.isLive
                ? fleet.serverHealthy === false
                  ? "API is not answering health checks."
                  : "Reading from your self-hosted API."
                : "Invented rows, clearly labelled. Nothing is sent anywhere."}
            </div>
            {fleet.isLive ? (
              <button className="btn-ghost mt-2 w-full justify-center border border-line" onClick={fleet.disconnect}>
                Switch to sample
              </button>
            ) : (
              <button className="btn-primary mt-2 h-8 w-full" onClick={shell.openConnect}>
                <PlugZap className="h-3.5 w-3.5" />
                Connect server
              </button>
            )}
          </div>
          <div className="mt-2 flex items-center gap-2 rounded-lg px-1 py-1.5">
            <div className="flex h-7 w-7 items-center justify-center rounded-full bg-violet/15 text-[10px] font-semibold text-violet ring-1 ring-violet/25">
              AM
            </div>
            <div className="min-w-0 flex-1">
              <div className="truncate text-[11.5px] font-medium text-ink">Alex Mercer</div>
              <div className="truncate text-[9.5px] text-muted">Patch operator</div>
            </div>
            <button className="btn-ghost" aria-label="Workspace settings" onClick={() => shell.navigate("security")}>
              <Settings2 className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>
      </aside>

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="no-print sticky top-0 z-30 flex h-16 items-center gap-2 border-b border-softline bg-canvas/85 px-3 backdrop-blur-md sm:px-5">
          <button className="btn-ghost lg:hidden" onClick={() => setMobileOpen(true)} aria-label="Open menu">
            <Menu className="h-4 w-4" />
          </button>
          <div className="hidden min-w-0 md:block">
            <div className="flex items-center gap-1.5 text-[10.5px] text-muted">
              <span>Workspace</span>
              <ChevronRight className="h-3 w-3" />
              <span className="text-soft">{PAGE_META[view].title}</span>
            </div>
            <div className="text-[13px] font-semibold text-ink">{PAGE_META[view].title}</div>
          </div>

          <div className="relative ml-auto w-full max-w-sm">
            <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-faint" />
            <input
              ref={searchRef}
              className="input h-9 pl-8 pr-14"
              value={query}
              onChange={(event) => setQuery(event.target.value)}
              onFocus={() => setSearchFocus(true)}
              onBlur={() => window.setTimeout(() => setSearchFocus(false), 160)}
              placeholder="Search endpoints, CVEs, views"
              aria-label="Search endpoints, CVEs and views"
            />
            <span className="pointer-events-none absolute right-2 top-1/2 hidden -translate-y-1/2 items-center gap-0.5 rounded border border-line bg-raised px-1.5 py-0.5 text-[9px] text-muted sm:flex">
              <Command className="h-2.5 w-2.5" />K
            </span>
            {searchFocus && query.trim() && (
              <div className="absolute left-0 right-0 top-11 z-50 overflow-hidden rounded-xl border border-line bg-surface shadow-drawer">
                {results.pages.length === 0 && results.nodes.length === 0 && results.vulns.length === 0 && (
                  <div className="px-3 py-4 text-[11.5px] text-muted">No matches.</div>
                )}
                {results.pages.length > 0 && (
                  <div className="border-b border-softline p-1.5">
                    <div className="label px-2 py-1">Views</div>
                    {results.pages.map((page) => (
                      <button
                        key={page.id}
                        className="flex w-full items-center gap-2 rounded-md px-2 py-1.5 text-left text-[12px] text-soft hover:bg-raised hover:text-ink"
                        onMouseDown={() => openSearchResult(page.id)}
                      >
                        <page.icon className="h-3.5 w-3.5 text-muted" />
                        {page.label}
                      </button>
                    ))}
                  </div>
                )}
                {results.nodes.length > 0 && (
                  <div className="border-b border-softline p-1.5">
                    <div className="label px-2 py-1">Endpoints</div>
                    {results.nodes.map((node) => (
                      <button
                        key={node.id}
                        className="flex w-full items-center gap-2 rounded-md px-2 py-1.5 text-left text-[12px] text-soft hover:bg-raised hover:text-ink"
                        onMouseDown={() => openSearchResult("endpoints", node.id)}
                      >
                        <Monitor className="h-3.5 w-3.5 text-muted" />
                        <span className="font-medium">{node.hostname}</span>
                        <span className="ml-auto text-[10px] text-muted">{node.os_version}</span>
                      </button>
                    ))}
                  </div>
                )}
                {results.vulns.length > 0 && (
                  <div className="p-1.5">
                    <div className="label px-2 py-1">Vulnerabilities</div>
                    {results.vulns.map((vuln) => (
                      <button
                        key={vuln.cve_id}
                        className="flex w-full items-center gap-2 rounded-md px-2 py-1.5 text-left text-[12px] text-soft hover:bg-raised hover:text-ink"
                        onMouseDown={() => openSearchResult("vulnerabilities")}
                      >
                        <ShieldAlert className="h-3.5 w-3.5 text-danger" />
                        {vuln.cve_id}
                      </button>
                    ))}
                  </div>
                )}
              </div>
            )}
          </div>

          <div className="hidden items-center gap-1.5 sm:flex">
            {fleet.isLive ? (
              <Badge tone="accent" dot>
                LIVE
              </Badge>
            ) : (
              <Badge tone="amber" dot>
                SAMPLE
              </Badge>
            )}
          </div>

          <button
            className="btn-ghost"
            onClick={() => {
              if (!fleet.isLive) {
                toast.push("Sample mode", "Connect a server to refresh real data.", "info");
                return;
              }
              fleet.refresh();
              toast.push("Refreshing", "Reading the latest fleet snapshot.", "info");
            }}
            title="Refresh"
            aria-label="Refresh"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${fleet.loading ? "animate-spin" : ""}`} />
          </button>

          <div className="relative">
            <button
              className="btn-ghost relative"
              onClick={() => setNotificationsOpen((v) => !v)}
              aria-label="Alerts"
            >
              <Bell className="h-4 w-4" />
              {attention.length > 0 && (
                <span className="absolute right-1.5 top-1.5 h-1.5 w-1.5 rounded-full bg-danger" />
              )}
            </button>
            {notificationsOpen && (
              <div className="absolute right-0 top-11 z-50 w-[min(90vw,340px)] overflow-hidden rounded-xl border border-line bg-surface shadow-drawer">
                <div className="flex items-center justify-between border-b border-softline px-3 py-2.5">
                  <span className="text-[12px] font-semibold text-ink">Alerts</span>
                  <span className="text-[10px] text-muted">{attention.length} open</span>
                </div>
                {attention.length === 0 && (
                  <div className="px-3 py-6 text-center text-[11.5px] text-muted">Nothing needs attention.</div>
                )}
                {attention.map((item) => (
                  <button
                    key={item.title}
                    className="flex w-full items-start gap-2.5 border-b border-softline px-3 py-3 text-left transition last:border-0 hover:bg-raised"
                    onClick={() => {
                      setNotificationsOpen(false);
                      shell.navigate(item.view);
                    }}
                  >
                    <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber" />
                    <span className="min-w-0">
                      <span className="block text-[11.5px] font-medium text-ink">{item.title}</span>
                      <span className="mt-0.5 block text-[10.5px] leading-relaxed text-muted">{item.body}</span>
                    </span>
                  </button>
                ))}
              </div>
            )}
          </div>

          <button className="btn-ghost" onClick={shell.toggleTheme} aria-label="Toggle theme">
            {shell.theme === "dark" ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
          </button>

          <div className="hidden h-7 w-7 items-center justify-center rounded-full bg-violet/15 text-[10px] font-semibold text-violet ring-1 ring-violet/25 sm:flex">
            AM
          </div>
        </header>

        {fleet.isLive && fleet.error && (
          <div className="mx-3 mt-3 flex items-start gap-2 rounded-xl border border-danger/30 bg-danger/[0.06] px-3 py-2.5 sm:mx-5">
            <WifiOff className="mt-0.5 h-3.5 w-3.5 shrink-0 text-danger" />
            <div className="min-w-0 flex-1 text-[11.5px] leading-relaxed text-soft">
              <span className="font-semibold text-danger">Control plane unreachable. </span>
              {fleet.error}
            </div>
            <button className="btn h-7 shrink-0" onClick={shell.openConnect}>
              <Settings2 className="h-3 w-3" /> Connection
            </button>
          </div>
        )}

        <main className="min-w-0 flex-1 px-3 py-4 sm:px-5 sm:py-5">
          <div key={view} className="animate-rise">
            {children}
          </div>
        </main>

        <footer className="no-print flex flex-wrap items-center gap-x-4 gap-y-1 border-t border-softline px-4 py-3 text-[10px] text-faint">
          <span className="inline-flex items-center gap-1">
            <Server className="h-3 w-3" /> OpenPatch 0.1.0
          </span>
          <span>Self-hosted · MIT licensed</span>
          <span className="ml-auto inline-flex items-center gap-1">
            {fleet.isLive ? (
              <>
                <Wifi className="h-3 w-3 text-accent" /> API {fleet.base || "same origin"}
              </>
            ) : (
              <>
                <WifiOff className="h-3 w-3" /> Sample mode
              </>
            )}
          </span>
          {fleet.lastUpdated && <span>Updated {fmtDateTime(fleet.lastUpdated.toISOString())}</span>}
        </footer>
      </div>

      <ConnectModal
        open={shell.connectOpen}
        onClose={shell.closeConnect}
        onConnected={() => {
          shell.closeConnect();
          toast.push("Connected", "The console is now reading live data from your server.", "success");
        }}
      />
    </div>
  );
}

function ConnectModal({
  open,
  onClose,
  onConnected,
}: {
  open: boolean;
  onClose: () => void;
  onConnected: () => void;
}) {
  const fleet = useFleet();
  const defaultBase =
    fleet.base ||
    (window.location.protocol === "http:" || window.location.protocol === "https:"
      ? window.location.origin
      : "http://localhost:3000");
  const [base, setBase] = useState(defaultBase);
  const [token, setToken] = useState("");
  const [mode, setMode] = useState<"token" | "password">("token");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [healthy, setHealthy] = useState<boolean | null>(null);

  useEffect(() => {
    if (!open) return;
    setBase(
      fleet.base ||
        (window.location.protocol === "http:" || window.location.protocol === "https:"
          ? window.location.origin
          : "http://localhost:3000"),
    );
    setError("");
    setHealthy(null);
  }, [open, fleet.base]);

  const test = async () => {
    setBusy(true);
    setError("");
    try {
      const clean = base.trim().replace(/\/+$/, "");
      const res = await fetch(`${clean}/api/v1/health`);
      setHealthy(res.ok);
      if (!res.ok) setError(`The API answered ${res.status}. Check the URL and that the server container is running.`);
    } catch {
      setHealthy(false);
      setError("No answer at that address. Start the control plane or check the URL.");
    } finally {
      setBusy(false);
    }
  };

  const connect = async () => {
    setBusy(true);
    setError("");
    try {
      const sessionToken = mode === "password" ? (await login(base, email, password)).token : token;
      await fleet.connect(base, sessionToken);
      setToken("");
      setPassword("");
      onConnected();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };
  const canConnect = mode === "password" ? Boolean(email.trim() && password) : Boolean(token.trim());

  return (
    <Modal
      open={open}
      onClose={onClose}
      title="Connect the control plane"
      subtitle="The dashboard reads and writes the same Go API as the agent and the CLI."
      footer={
        <>
          <button className="btn" onClick={onClose} disabled={busy}>
            Cancel
          </button>
          <button className="btn-primary" onClick={connect} disabled={busy || !canConnect}>
            {busy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <PlugZap className="h-3.5 w-3.5" />}
            Connect
          </button>
        </>
      }
    >
      <div className="space-y-3">
        <div>
          <label className="label" htmlFor="connect-base">
            Server URL
          </label>
          <div className="mt-1 flex gap-2">
            <input
              id="connect-base"
              className="input"
              value={base}
              onChange={(event) => setBase(event.target.value)}
              placeholder="http://localhost:3000"
            />
            <button className="btn shrink-0" onClick={test} disabled={busy}>
              Test
            </button>
          </div>
          {healthy === true && (
            <div className="mt-1.5 text-[10.5px] text-accent">API answered its health check.</div>
          )}
          {healthy === false && (
            <div className="mt-1.5 text-[10.5px] text-danger">No healthy API at that address.</div>
          )}
        </div>
        <div className="flex gap-1 rounded-lg border border-line bg-raised/40 p-1">
          <button
            className={`flex-1 rounded-md px-2 py-1.5 text-[10.5px] transition ${mode === "token" ? "bg-surface text-ink shadow-sm" : "text-muted hover:text-soft"}`}
            onClick={() => { setMode("token"); setError(""); }}
            type="button"
          >
            Admin token
          </button>
          <button
            className={`flex-1 rounded-md px-2 py-1.5 text-[10.5px] transition ${mode === "password" ? "bg-surface text-ink shadow-sm" : "text-muted hover:text-soft"}`}
            onClick={() => { setMode("password"); setError(""); }}
            type="button"
          >
            Email and password
          </button>
        </div>
        {mode === "token" ? (
          <div>
            <label className="label" htmlFor="connect-token">
              Admin token
            </label>
            <input
              id="connect-token"
              className="input mt-1 font-mono text-[11.5px]"
              value={token}
              onChange={(event) => setToken(event.target.value)}
              placeholder="OPENPATCH_ADMIN_TOKEN from the server .env"
              type="password"
              autoComplete="off"
            />
            <p className="mt-1.5 text-[10.5px] leading-relaxed text-muted">
              The token is chosen by whoever runs the server, not issued by this page. It is kept in this
              browser only and sent as a bearer token.
            </p>
          </div>
        ) : (
          <div className="space-y-2">
            <div>
              <label className="label" htmlFor="connect-email">Email</label>
              <input
                id="connect-email"
                className="input mt-1"
                value={email}
                onChange={(event) => setEmail(event.target.value)}
                placeholder="operator@example.internal"
                type="email"
                autoComplete="username"
              />
            </div>
            <div>
              <label className="label" htmlFor="connect-password">Password</label>
              <input
                id="connect-password"
                className="input mt-1"
                value={password}
                onChange={(event) => setPassword(event.target.value)}
                placeholder="Your OpenPatch password"
                type="password"
                autoComplete="current-password"
              />
            </div>
            <p className="text-[10.5px] leading-relaxed text-muted">
              Sign in with a local account, or an AD/LDAP account when directory sign-in is enabled. The
              session token stays in this browser and expires automatically.
            </p>
          </div>
        )}
        {error && (
          <div className="rounded-lg border border-danger/30 bg-danger/[0.06] px-3 py-2 text-[11px] leading-relaxed text-danger">
            {error}
          </div>
        )}
        <div className="rounded-lg border border-line bg-raised/40 px-3 py-2.5 text-[10.5px] leading-relaxed text-muted">
          Served by Compose, the page and API share an origin, so the URL can stay as configured. For a
          separate static host, allow this origin with <code className="text-soft">OPENPATCH_ALLOWED_ORIGIN</code>.
        </div>
      </div>
    </Modal>
  );
}

export function PageHeader({
  title,
  subtitle,
  badges,
  actions,
}: {
  title: string;
  subtitle?: string;
  badges?: ReactNode;
  actions?: ReactNode;
}) {
  return (
    <div className="mb-4 flex flex-wrap items-start justify-between gap-3">
      <div className="min-w-0">
        <div className="flex flex-wrap items-center gap-2">
          <h1 className="text-[22px] font-semibold tracking-tight text-ink">{title}</h1>
          {badges}
        </div>
        {subtitle && <p className="mt-1 text-[12px] leading-relaxed text-muted">{subtitle}</p>}
      </div>
      {actions && <div className="no-print flex flex-wrap items-center gap-2">{actions}</div>}
    </div>
  );
}

export function SampleBanner() {
  const fleet = useFleet();
  const shell = useShell();
  if (fleet.isLive || fleet.sampleHidden) return null;
  return (
    <div className="no-print mb-4 flex flex-col items-start gap-3 rounded-xl border border-amber/25 bg-amber/[0.05] px-3 py-2.5 sm:flex-row sm:items-center">
      <AlertTriangle className="h-4 w-4 shrink-0 text-amber" />
      <div className="min-w-0 w-full flex-1 text-[11.5px] leading-relaxed text-soft">
        <span className="font-semibold text-amber">Sample fleet. </span>
        These rows are invented and labelled. Connect a server to read your own endpoints.
      </div>
      <div className="flex w-full flex-wrap items-center gap-2 sm:w-auto">
        <button className="btn h-8" onClick={shell.openConnect}>
          <PlugZap className="h-3.5 w-3.5" /> Connect server
        </button>
        <button className="btn-ghost h-8" onClick={fleet.hideSample}>
          Clear sample data
        </button>
      </div>
    </div>
  );
}

export { NAV, PAGE_META };
