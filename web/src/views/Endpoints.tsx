import { useEffect, useMemo, useState } from "react";
import {
  ArrowDownUp,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  CircleSlash,
  Clock,
  Cpu,
  Download,
  Laptop,
  Loader2,
  Monitor,
  Package,
  RefreshCw,
  RotateCcw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Smartphone,
  Sparkles,
  Terminal,
  WifiOff,
  X,
  Zap,
} from "lucide-react";
import {
  flexRender,
  getCoreRowModel,
  getSortedRowModel,
  useReactTable,
  type ColumnDef,
  type SortingState,
} from "@tanstack/react-table";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useFleet } from "@/lib/fleet";
import { useShell } from "@/lib/shell";
import { askCopilot, loadNode, patchAction } from "@/lib/api";
import {
  humanStatus,
  osLabel,
  pct,
  relTime,
  ringLabel,
  ringTone,
  severityTone,
  statusTone,
} from "@/lib/format";
import type { ComplianceCheck, Node, Patch } from "@/lib/types";
import {
  Badge,
  Card,
  Drawer,
  EmptyState,
  KeyValue,
  ProgressBar,
  SearchBox,
  Tabs,
  Toggle,
  toneBg,
} from "@/components/ui";
import { PageHeader, SampleBanner } from "@/components/Layout";
import { useToast } from "@/components/Toast";

const OS_FILTERS = ["all", "windows", "linux", "macos"] as const;

export function Endpoints() {
  const fleet = useFleet();
  const shell = useShell();
  const toast = useToast();
  const queryClient = useQueryClient();
  const [search, setSearch] = useState("");
  const [osFilter, setOsFilter] = useState<(typeof OS_FILTERS)[number]>("all");
  const [ringFilter, setRingFilter] = useState("all");
  const [statusFilter, setStatusFilter] = useState("all");
  const [rebootOnly, setRebootOnly] = useState(false);
  const [sorting, setSorting] = useState<SortingState>([
    { id: "critical_vulnerabilities_count", desc: true },
  ]);
  const [openId, setOpenId] = useState<string | null>(null);
  const [busyPatch, setBusyPatch] = useState<string | null>(null);

  const { nodes, rings } = fleet.snapshot;

  useEffect(() => {
    if (!shell.pendingNode) return;
    setOpenId(shell.pendingNode);
    shell.consumePendingNode();
  }, [shell]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return nodes.filter((node) => {
      if (q) {
        const hay = `${node.hostname} ${node.fqdn} ${node.ip_address} ${node.os_version} ${node.ad_ou}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      if (osFilter !== "all" && node.os_type !== osFilter) return false;
      if (ringFilter !== "all" && node.ring_id !== ringFilter) return false;
      if (statusFilter !== "all" && node.status !== statusFilter) return false;
      if (rebootOnly && !node.pending_reboot) return false;
      return true;
    });
  }, [nodes, search, osFilter, ringFilter, statusFilter, rebootOnly]);

  const columns = useMemo<ColumnDef<Node>[]>(
    () => [
      {
        id: "hostname",
        accessorKey: "hostname",
        header: "Endpoint",
        cell: ({ row }) => {
          const node = row.original;
          return (
            <div className="flex items-center gap-2.5">
              <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-lg border border-line bg-raised text-muted">
                <OsIcon os={node.os_type} />
              </span>
              <div className="min-w-0">
                <div className="flex items-center gap-1.5">
                  <span className="truncate text-[12px] font-medium text-ink">{node.hostname}</span>
                  {!node.enrolled && <Badge tone="amber">pending</Badge>}
                </div>
                <div className="truncate text-[10px] text-muted">{node.fqdn}</div>
              </div>
            </div>
          );
        },
      },
      {
        id: "os",
        accessorKey: "os_version",
        header: "Operating system",
        cell: ({ row }) => (
          <div className="min-w-0">
            <div className="truncate text-[11.5px] text-soft">{row.original.os_version}</div>
            <div className="truncate text-[10px] text-muted">
              {row.original.os_build} · {row.original.arch}
            </div>
          </div>
        ),
      },
      {
        id: "ring",
        accessorKey: "ring_id",
        header: "Ring",
        cell: ({ row }) => (
          <Badge tone={ringTone(rings, row.original.ring_id)}>{ringLabel(rings, row.original.ring_id)}</Badge>
        ),
      },
      {
        id: "status",
        accessorKey: "status",
        header: "Status",
        cell: ({ row }) => (
          <div className="flex flex-col items-start gap-1">
            <Badge tone={statusTone(row.original.status)} dot>
              {humanStatus(row.original.status)}
            </Badge>
            {row.original.pending_reboot && <span className="text-[9.5px] text-amber">Reboot required</span>}
          </div>
        ),
      },
      {
        id: "pending_patches_count",
        accessorKey: "pending_patches_count",
        header: "Patches",
        cell: ({ row }) => (
          <span className="text-[12px] font-medium text-ink tabular">{row.original.pending_patches_count}</span>
        ),
      },
      {
        id: "critical_vulnerabilities_count",
        accessorKey: "critical_vulnerabilities_count",
        header: "CVEs",
        cell: ({ row }) => (
          <div className="flex items-center gap-2">
            <span className={`text-[12px] font-medium tabular ${row.original.critical_vulnerabilities_count ? "text-danger" : "text-soft"}`}>
              {row.original.open_vulnerabilities_count}
            </span>
            {row.original.critical_vulnerabilities_count > 0 && (
              <span className="text-[10px] text-danger">{row.original.critical_vulnerabilities_count} crit</span>
            )}
          </div>
        ),
      },
      {
        id: "last_seen_seconds_ago",
        accessorFn: (node) => node.last_seen_seconds_ago ?? 999_999_999,
        header: "Last seen",
        cell: ({ row }) => (
          <span className={`text-[10.5px] ${row.original.status === "offline" ? "text-muted" : "text-soft"}`}>
            {relTime(row.original.last_seen, row.original.last_seen_seconds_ago)}
          </span>
        ),
      },
      {
        id: "open",
        header: "",
        enableSorting: false,
        cell: () => <ChevronRight className="h-3.5 w-3.5 text-faint" />,
      },
    ],
    [rings],
  );

  const table = useReactTable({
    data: filtered,
    columns,
    state: { sorting },
    onSortingChange: setSorting,
    getCoreRowModel: getCoreRowModel(),
    getSortedRowModel: getSortedRowModel(),
  });

  const selected = nodes.find((node) => node.id === openId) ?? null;
  const detailQuery = useQuery({
    queryKey: ["node", selected?.id],
    queryFn: () => loadNode(selected!.id),
    enabled: Boolean(fleet.isLive && selected && !(selected.installed_apps ?? []).length),
    retry: false,
  });
  const detail = detailQuery.data ?? selected;

  const bulk = async (action: "approve" | "push" | "rollback") => {
    if (!detail) return;
    const patches = (detail.patches ?? []).filter((patch) =>
      action === "rollback" ? patch.status === "installed" : patch.status !== "installed",
    );
    if (!patches.length) {
      toast.push("Nothing to do", `No matching patches on ${detail.hostname}.`, "info");
      return;
    }
    if (!fleet.isLive) {
      toast.push(
        `${action === "push" ? "Push" : action === "approve" ? "Approve" : "Rollback"} queued (sample)`,
        `${patches.length} patch(es) on ${detail.hostname}. Nothing was sent because this is sample data.`,
        "info",
      );
      return;
    }
    setBusyPatch(action);
    try {
      await patchAction(detail.id, action);
      await queryClient.invalidateQueries({ queryKey: ["fleet"] });
      await detailQuery.refetch();
      toast.push(`Patch ${action} requested`, `${patches.length} eligible patch(es) on ${detail.hostname}.`, "success");
    } catch (error) {
      toast.push(`Could not ${action}`, error instanceof Error ? error.message : String(error), "error");
    } finally {
      setBusyPatch(null);
    }
  };

  return (
    <>
      <PageHeader
        title="Endpoints"
        subtitle="Every discovered computer, its software and its patch state"
        badges={<Badge tone={fleet.isLive ? "accent" : "amber"} dot>{fleet.isLive ? "LIVE" : "SAMPLE"}</Badge>}
        actions={
          <>
            <button className="btn" onClick={() => shell.navigate("deploy")}>
              <Download className="h-3.5 w-3.5" /> Enroll endpoint
            </button>
            <button className="btn" onClick={() => fleet.refresh()} disabled={!fleet.isLive}>
              <RefreshCw className="h-3.5 w-3.5" /> Refresh
            </button>
          </>
        }
      />
      <SampleBanner />

      <div className="panel mb-3 p-3">
        <div className="flex flex-wrap items-center gap-2">
          <SearchBox value={search} onChange={setSearch} placeholder="Search hostname, FQDN, IP, OS" className="w-full sm:w-64" />
          <div className="flex items-center gap-0.5 rounded-lg border border-line bg-input p-0.5">
            {OS_FILTERS.map((os) => (
              <button
                key={os}
                onClick={() => setOsFilter(os)}
                className={`rounded-md px-2.5 py-1.5 text-[11px] font-medium capitalize transition ${
                  osFilter === os
                    ? "bg-raised text-ink shadow-sm"
                    : "text-muted hover:text-soft"
                }`}
              >
                {os === "all" ? "All OS" : osLabel(os)}
              </button>
            ))}
          </div>
          <select
            className="input h-9 w-auto"
            value={ringFilter}
            onChange={(event) => setRingFilter(event.target.value)}
            aria-label="Filter by ring"
          >
            <option value="all">All rings</option>
            {rings.map((ring) => (
              <option key={ring.id} value={ring.id}>
                {ring.name}
              </option>
            ))}
          </select>
          <select
            className="input h-9 w-auto"
            value={statusFilter}
            onChange={(event) => setStatusFilter(event.target.value)}
            aria-label="Filter by status"
          >
            <option value="all">Any status</option>
            <option value="online">Online</option>
            <option value="offline">Offline</option>
            <option value="patching">Patching</option>
            <option value="reboot_required">Reboot required</option>
          </select>
          <div className="flex items-center gap-2 rounded-lg border border-line bg-input px-2.5 py-1.5">
            <Toggle checked={rebootOnly} onChange={setRebootOnly} label="" />
            <span className="text-[11px] text-soft">Reboot required</span>
          </div>
          {(search || osFilter !== "all" || ringFilter !== "all" || statusFilter !== "all" || rebootOnly) && (
            <button
              className="btn-ghost"
              onClick={() => {
                setSearch("");
                setOsFilter("all");
                setRingFilter("all");
                setStatusFilter("all");
                setRebootOnly(false);
              }}
            >
              <X className="h-3 w-3" /> Reset
            </button>
          )}
          <span className="ml-auto text-[11px] text-muted">
            <span className="font-medium text-ink tabular">{filtered.length}</span> of {nodes.length} endpoints
          </span>
        </div>
      </div>

      <div className="panel overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full min-w-[940px] border-collapse">
            <thead className="border-b border-softline bg-raised/30">
              {table.getHeaderGroups().map((headerGroup) => (
                <tr key={headerGroup.id}>
                  {headerGroup.headers.map((header) => {
                    const sortable = header.column.getCanSort();
                    return (
                      <th
                        key={header.id}
                        className={`table-head px-3 py-2.5 ${sortable ? "cursor-pointer select-none hover:text-soft" : ""}`}
                        onClick={sortable ? header.column.getToggleSortingHandler() : undefined}
                      >
                        <span className="inline-flex items-center gap-1">
                          {flexRender(header.column.columnDef.header, header.getContext())}
                          {sortable && (
                            <ArrowDownUp
                              className={`h-2.5 w-2.5 ${
                                header.column.getIsSorted() ? "text-accent" : "text-faint"
                              }`}
                            />
                          )}
                        </span>
                      </th>
                    );
                  })}
                </tr>
              ))}
            </thead>
            <tbody>
              {table.getRowModel().rows.map((row) => (
                <tr
                  key={row.id}
                  className="cursor-pointer border-b border-softline transition last:border-0 hover:bg-raised/40"
                  onClick={() => setOpenId(row.original.id)}
                >
                  {row.getVisibleCells().map((cell) => (
                    <td key={cell.id} className="px-3 py-2.5 align-middle">
                      {flexRender(cell.column.columnDef.cell, cell.getContext())}
                    </td>
                  ))}
                </tr>
              ))}
              {table.getRowModel().rows.length === 0 && (
                <tr>
                  <td colSpan={columns.length} className="px-4 py-12">
                    <EmptyState
                      title="No endpoints match"
                      body="Change the filters, or enroll an agent from the deploy view so a computer can report in."
                      action={
                        <button className="btn" onClick={() => shell.navigate("deploy")}>
                          <Download className="h-3.5 w-3.5" /> Deploy agent
                        </button>
                      }
                    />
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
        <div className="flex flex-wrap items-center gap-3 border-t border-softline px-4 py-2.5 text-[10px] text-muted">
          <span className="inline-flex items-center gap-1.5">
            <span className="h-1.5 w-1.5 rounded-full bg-accent" /> Online
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-1.5 w-1.5 rounded-full bg-amber" /> Reboot required
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-1.5 w-1.5 rounded-full bg-danger" /> Critical exposure
          </span>
          <span className="ml-auto">Click a row for software, patches, CVEs and hardening checks.</span>
        </div>
      </div>

      <EndpointDrawer
        node={detail}
        open={Boolean(selected)}
        loading={detailQuery.isFetching}
        rings={rings}
        onClose={() => setOpenId(null)}
        onBulk={bulk}
      />
    </>
  );
}

function EndpointDrawer({
  node,
  open,
  loading,
  rings,
  onClose,
  onBulk,
}: {
  node: Node | null;
  open: boolean;
  loading: boolean;
  rings: { id: string; name: string }[];
  onClose: () => void;
  onBulk: (action: "approve" | "push" | "rollback") => void;
}) {
  const [tab, setTab] = useState("overview");
  const fleet = useFleet();
  useEffect(() => {
    if (open) setTab("overview");
  }, [open, node?.id]);

  if (!node) return null;
  const checks = node.compliance_checks ?? [];
  const passed = checks.filter((check) => check.status === "pass").length;
  const score = checks.length ? (passed / checks.length) * 100 : 0;
  const patches = node.patches ?? [];
  const vulns = node.vulnerabilities ?? [];
  const apps = node.installed_apps ?? [];

  return (
    <Drawer
      open={open}
      onClose={onClose}
      width="max-w-[680px]"
      title={node.hostname}
      subtitle={
        <span className="inline-flex flex-wrap items-center gap-2">
          <span>{node.fqdn}</span>
          <span className="text-faint">·</span>
          <span>{node.ip_address}</span>
          {loading && <Loader2 className="h-3 w-3 animate-spin text-muted" />}
        </span>
      }
      badges={
        <>
          <Badge tone={statusTone(node.status)} dot>
            {humanStatus(node.status)}
          </Badge>
          <Badge tone={ringTone(rings, node.ring_id)}>{ringLabel(rings, node.ring_id)}</Badge>
          {node.pending_reboot && <Badge tone="amber">Reboot required</Badge>}
        </>
      }
      footer={
        <div className="flex w-full flex-wrap items-center gap-2">
          <span className="text-[10.5px] text-muted">
            {fleet.isLive ? "Actions are sent to the control plane and audited." : "Sample mode — buttons do not change anything."}
          </span>
          <div className="ml-auto flex flex-wrap gap-2">
            <button className="btn h-8" onClick={() => onBulk("approve")}>
              <CheckCircle2 className="h-3.5 w-3.5" /> Approve all
            </button>
            <button className="btn-primary h-8" onClick={() => onBulk("push")}>
              <Zap className="h-3.5 w-3.5" /> Push approved
            </button>
            <button className="btn h-8" onClick={() => onBulk("rollback")}>
              <RotateCcw className="h-3.5 w-3.5" /> Rollback
            </button>
          </div>
        </div>
      }
    >
      <div className="px-5 pt-3">
        <Tabs
          value={tab}
          onChange={setTab}
          tabs={[
            { id: "overview", label: "Overview" },
            { id: "software", label: "Software", count: apps.length },
            { id: "patches", label: "Missing patches", count: patches.filter((p) => p.status !== "installed").length },
            { id: "cves", label: "CVEs", count: vulns.length },
            { id: "hardening", label: "Hardening", count: checks.length },
            { id: "ai", label: "AI risk" },
          ]}
        />
      </div>

      <div className="p-5">
        {tab === "overview" && (
          <div className="space-y-4">
            {node.pending_reboot && (
              <div className="flex items-start gap-2.5 rounded-xl border border-amber/25 bg-amber/[0.06] px-3 py-2.5">
                <Clock className="mt-0.5 h-4 w-4 text-amber" />
                <div className="text-[11.5px] leading-relaxed text-soft">
                  <span className="font-semibold text-amber">A reboot is pending.</span> The last patch cycle
                  left a reboot marker. The ring policy decides whether to reboot automatically, prompt the
                  user or wait.
                </div>
              </div>
            )}
            <div className="grid grid-cols-3 gap-2">
              <MiniMetric label="Missing patches" value={patches.filter((p) => p.status !== "installed").length} tone="amber" />
              <MiniMetric label="Open CVEs" value={vulns.length} tone="danger" />
              <MiniMetric label="Hardening score" value={checks.length ? `${Math.round(score)}%` : "—"} tone="violet" />
            </div>
            <div className="rounded-xl border border-softline p-4">
              <KeyValue
                items={[
                  { label: "Operating system", value: node.os_version },
                  { label: "Build", value: node.os_build, mono: true },
                  { label: "Kernel", value: node.kernel_version, mono: true },
                  { label: "Architecture", value: node.arch, mono: true },
                  { label: "IP address", value: node.ip_address, mono: true },
                  { label: "MAC address", value: node.mac_address, mono: true },
                  { label: "Agent version", value: node.agent_version || "Not enrolled", mono: true },
                  { label: "Network mode", value: node.network_mode === "offline_lan" ? "Offline LAN (outbound only)" : node.network_mode },
                  { label: "Directory OU", value: <span className="font-mono text-[10px]">{node.ad_ou}</span> },
                  { label: "Last seen", value: relTime(node.last_seen, node.last_seen_seconds_ago) },
                  { label: "Enrolled", value: node.enrolled ? "Yes" : "No — install the agent" },
                  { label: "Ring", value: ringLabel(rings, node.ring_id) },
                ]}
              />
            </div>
            <div className="rounded-xl border border-softline p-4">
              <div className="mb-2 flex items-center justify-between">
                <span className="text-[11.5px] font-semibold text-ink">Hardening checks</span>
                <span className="text-[10.5px] text-muted">{passed}/{checks.length} passing</span>
              </div>
              <ProgressBar value={score} tone={score >= 80 ? "accent" : score >= 60 ? "amber" : "danger"} />
              <div className="mt-2 flex flex-wrap gap-1.5">
                {checks.slice(0, 8).map((check) => (
                  <span key={check.check_id} className="chip">
                    <span className={`h-1.5 w-1.5 rounded-full ${check.status === "pass" ? "bg-accent" : "bg-danger"}`} />
                    {check.title}
                  </span>
                ))}
                {checks.length === 0 && <span className="text-[11px] text-muted">No hardening results reported yet.</span>}
              </div>
            </div>
          </div>
        )}

        {tab === "software" && (
          <div className="overflow-hidden rounded-xl border border-softline">
            <table className="w-full">
              <thead className="border-b border-softline bg-raised/30">
                <tr>
                  <th className="table-head px-3 py-2">Application</th>
                  <th className="table-head px-3 py-2">Version</th>
                  <th className="table-head px-3 py-2">Source</th>
                </tr>
              </thead>
              <tbody>
                {apps.map((app) => (
                  <tr key={app.id} className="border-b border-softline last:border-0">
                    <td className="px-3 py-2">
                      <div className="text-[11.5px] font-medium text-ink">{app.name}</div>
                      <div className="text-[9.5px] text-muted">{app.publisher}</div>
                    </td>
                    <td className="px-3 py-2 font-mono text-[10.5px] text-soft">{app.version}</td>
                    <td className="px-3 py-2">
                      <Badge>{app.source_manager}</Badge>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            {apps.length === 0 && <div className="px-4 py-8 text-center text-[11px] text-muted">No inventory reported yet.</div>}
          </div>
        )}

        {tab === "patches" && (
          <div className="space-y-2">
            <div className="rounded-lg border border-line bg-raised/40 px-3 py-2 text-[10px] leading-relaxed text-muted">
              The buttons in the footer act on this endpoint: approve, push or roll back every eligible
              patch at once. The server enforces the ring's maintenance window before it dispatches.
            </div>
            {patches.map((patch) => (
              <div key={patch.id} className="rounded-xl border border-softline p-3">
                <div className="flex flex-wrap items-start gap-2">
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="text-[12px] font-medium text-ink">{patch.package_name}</span>
                      <Badge tone={severityTone(patch.severity)}>{patch.severity}</Badge>
                      <Badge tone={statusTone(patch.status)}>{humanStatus(patch.status)}</Badge>
                    </div>
                    <div className="mt-1 text-[10px] text-muted">
                      {patch.current_version} → <span className="text-soft">{patch.target_version}</span>
                      {patch.advisory_id && <span> · {patch.advisory_id}</span>}
                    </div>
                    {patch.error_log && (
                      <div className="mt-1.5 rounded-md border border-danger/20 bg-danger/[0.05] px-2 py-1 font-mono text-[9.5px] text-danger">
                        {patch.error_log}
                      </div>
                    )}
                  </div>
                </div>
              </div>
            ))}
            {patches.length === 0 && <div className="py-8 text-center text-[11px] text-muted">No missing patches reported.</div>}
          </div>
        )}

        {tab === "cves" && (
          <div className="space-y-2">
            {vulns.map((vuln) => (
              <div key={vuln.cve_id} className="rounded-xl border border-softline p-3">
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="font-mono text-[11.5px] font-semibold text-ink">{vuln.cve_id}</span>
                  <Badge tone={severityTone(vuln.severity)}>{vuln.severity}</Badge>
                  {vuln.is_cisa_kev && <Badge tone="danger">CISA KEV</Badge>}
                  <span className="ml-auto text-[10px] text-muted">
                    CVSS {vuln.cvss_v3_score.toFixed(1)} · EPSS {pct(vuln.epss_score * 100)}
                  </span>
                </div>
                <p className="mt-1.5 line-clamp-2 text-[11px] leading-relaxed text-muted">{vuln.description}</p>
              </div>
            ))}
            {vulns.length === 0 && <div className="py-8 text-center text-[11px] text-muted">No open CVEs match this endpoint.</div>}
          </div>
        )}

        {tab === "hardening" && (
          <div className="space-y-2">
            <div className="flex items-center gap-3 rounded-xl border border-softline p-3">
              <div className="text-[24px] font-semibold text-ink tabular">{checks.length ? Math.round(score) : "—"}%</div>
              <div className="min-w-0 flex-1">
                <div className="text-[11.5px] font-medium text-ink">CIS-aligned configuration score</div>
                <ProgressBar
                  value={score}
                  tone={score >= 80 ? "accent" : score >= 60 ? "amber" : "danger"}
                  className="mt-1.5"
                />
              </div>
            </div>
            {checks.map((check) => (
              <CheckRow key={check.check_id} check={check} />
            ))}
            {checks.length === 0 && <div className="py-8 text-center text-[11px] text-muted">No hardening checks reported.</div>}
          </div>
        )}

        {tab === "ai" && <AiBrief node={node} />}
      </div>
    </Drawer>
  );
}

function MiniMetric({ label, value, tone }: { label: string; value: string | number; tone: "amber" | "danger" | "violet" }) {
  return (
    <div className="rounded-xl border border-softline bg-raised/30 px-3 py-2.5">
      <div className="text-[9.5px] uppercase tracking-wider text-muted">{label}</div>
      <div className={`mt-0.5 text-[18px] font-semibold tabular ${tone === "danger" ? "text-danger" : tone === "amber" ? "text-amber" : "text-violet"}`}>
        {value}
      </div>
    </div>
  );
}

function CheckRow({ check }: { check: ComplianceCheck }) {
  const pass = check.status === "pass";
  return (
    <div className="flex items-start gap-2.5 rounded-xl border border-softline p-3">
      <span
        className={`mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center rounded-full ${
          pass ? "bg-accent/10 text-accent" : "bg-danger/10 text-danger"
        }`}
      >
        {pass ? <CheckCircle2 className="h-3 w-3" /> : <X className="h-3 w-3" />}
      </span>
      <div className="min-w-0 flex-1">
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="text-[11.5px] font-medium text-ink">{check.title}</span>
          <Badge tone={pass ? "accent" : "danger"}>{check.category}</Badge>
        </div>
        <div className="mt-0.5 text-[10px] leading-relaxed text-muted">{check.evidence}</div>
        {!pass && check.remediation_hint && (
          <div className="mt-1 text-[10px] leading-relaxed text-amber">Fix: {check.remediation_hint}</div>
        )}
      </div>
    </div>
  );
}

function AiBrief({ node }: { node: Node }) {
  const fleet = useFleet();
  const toast = useToast();
  const [answer, setAnswer] = useState<{ text: string; source: string; note?: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const vulns = node.vulnerabilities ?? [];
  const patches = (node.patches ?? []).filter((patch) => patch.status !== "installed");
  const kev = vulns.filter((vuln) => vuln.is_cisa_kev);
  const top = [...vulns].sort((a, b) => b.cvss_v3_score - a.cvss_v3_score)[0];
  const local = [
    `Prioritise ${node.hostname} in the ${node.ring_id || "unassigned"} ring: ${vulns.length} open findings, ${patches.length} missing patches, ${node.pending_reboot ? "and a pending reboot" : "no pending reboot"}.`,
    kev.length
      ? `Known-exploited findings (${kev.map((v) => v.cve_id).join(", ")}) should be approved and pushed first; CISA KEV membership outweighs raw CVSS.`
      : "No known-exploited findings on this endpoint; rank the rest by EPSS and business ring.",
    top
      ? `The highest CVSS item is ${top.cve_id} at ${top.cvss_v3_score.toFixed(1)}. Confirm the fixed version is cached before the next maintenance window.`
      : "No CVE data has arrived yet; run a feed sync and rescan the agent inventory.",
    "Validate the failing hardening checks before closing the risk: they are cheap to fix and often gate the same attack paths.",
  ].join("\n\n");

  const generate = async () => {
    if (!fleet.isLive) {
      setAnswer({ text: local, source: "local", note: "Sample mode: generated from sample fields; no model was called." });
      return;
    }
    setBusy(true);
    try {
      const result = await askCopilot({ prompt: `Risk brief for ${node.hostname}`, mode: "node", node_id: node.id });
      setAnswer({ text: result.answer, source: result.source, note: result.context_note });
    } catch (error) {
      toast.push("Risk brief failed", error instanceof Error ? error.message : String(error), "error");
      setAnswer({ text: local, source: "local", note: "The server call failed, so this is the local fallback." });
    } finally {
      setBusy(false);
    }
  };

  useEffect(() => {
    setAnswer(null);
  }, [node.id]);

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2 rounded-xl border border-violet/25 bg-violet/[0.05] px-3 py-2.5">
        <Sparkles className="h-4 w-4 text-violet" />
        <div className="min-w-0 flex-1 text-[11px] leading-relaxed text-soft">
          <span className="font-semibold text-violet">
            {answer?.source === "model" ? "Model risk brief. " : "Risk brief. "}
          </span>
          {answer?.source === "model"
            ? "The configured model used the server's endpoint, patch, CVE and hardening context for this host. The answer is recorded in the audit trail."
            : "Generated from the same CVE, KEV, EPSS and hardening fields the agent reported. A configured model can narrate it further."}
        </div>
        <button className="btn h-7 shrink-0" onClick={generate} disabled={busy}>
          {busy ? <Loader2 className="h-3 w-3 animate-spin" /> : <RefreshCw className="h-3 w-3" />} Generate
        </button>
      </div>
      <div className="animate-fade-in space-y-2">
        <div className="rounded-xl border border-softline p-4 text-[11.5px] leading-relaxed whitespace-pre-wrap text-soft">
          {answer?.text ?? local}
        </div>
        {answer && (
          <div className="flex flex-wrap items-center gap-2 text-[9px] uppercase tracking-wider text-faint">
            <Badge tone={answer.source === "model" ? "accent" : "violet"}>
              {answer.source === "model" ? "model" : "local analysis"}
            </Badge>
            {answer.note && <span className="normal-case tracking-normal text-amber">{answer.note}</span>}
          </div>
        )}
        <div className="rounded-xl border border-amber/20 bg-amber/[0.04] p-3 text-[10.5px] leading-relaxed text-muted">
          <span className="font-semibold text-amber">Check before acting: </span>
          a model can misread an inventory. Confirm the CVE-to-package match and test the patch on the
          canary ring before production.
        </div>
      </div>
    </div>
  );
}

function OsIcon({ os }: { os: string }) {
  if (os === "windows") return <Monitor className="h-3.5 w-3.5" />;
  if (os === "linux") return <Terminal className="h-3.5 w-3.5" />;
  if (os === "macos") return <Laptop className="h-3.5 w-3.5" />;
  return <Cpu className="h-3.5 w-3.5" />;
}
