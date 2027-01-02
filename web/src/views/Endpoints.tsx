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
  FileCheck,
  FileText,
  Laptop,
  Loader2,
  Monitor,
  Package,
  Power,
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
  type RowSelectionState,
  type SortingState,
} from "@tanstack/react-table";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useFleet } from "@/lib/fleet";
import { useShell } from "@/lib/shell";
import { askCopilot, downloadEvidencePack, generateEvidencePack, deferReboot, hostRebootNode, listEvidencePacks, loadNode, moveNodesToRing, openEvidenceReport, patchAction, rebootNode, runPipelineTest } from "@/lib/api";
import {
  fmtDateTime,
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
  Modal,
  ProgressBar,
  SearchBox,
  Tabs,
  Toggle,
  toneBg,
} from "@/components/ui";
import { PageHeader } from "@/components/Layout";
import { useToast } from "@/components/Toast";

const OS_FILTERS = ["all", "windows", "linux", "macos", "android"] as const;

const CONTAINER_VIRTUALIZATION = new Set([
  "lxc", "lxc-libvirt", "systemd-nspawn", "nspawn", "docker", "podman", "openvz", "container-other",
]);

function isContainerVirtualization(value?: string) {
  return !!value && CONTAINER_VIRTUALIZATION.has(value.trim().toLowerCase());
}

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
  const [changeTicket, setChangeTicket] = useState("");
  const [openId, setOpenId] = useState<string | null>(null);
  const [busyPatch, setBusyPatch] = useState<string | null>(null);
  const [rowSelection, setRowSelection] = useState<RowSelectionState>({});
  const [moveRing, setMoveRing] = useState("");
  const [moving, setMoving] = useState(false);

  const { nodes, rings } = fleet.snapshot;

  useEffect(() => {
    if (!moveRing && rings.length) setMoveRing(rings[0].id);
  }, [moveRing, rings]);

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
        id: "select",
        header: ({ table }) => (
          <input
            type="checkbox"
            className="h-3.5 w-3.5 cursor-pointer accent-accent"
            checked={table.getIsAllPageRowsSelected()}
            onChange={table.getToggleAllPageRowsSelectedHandler()}
            aria-label="Select all endpoints shown"
          />
        ),
        cell: ({ row }) => (
          <input
            type="checkbox"
            className="h-3.5 w-3.5 cursor-pointer accent-accent"
            checked={row.getIsSelected()}
            disabled={!row.getCanSelect()}
            onChange={row.getToggleSelectedHandler()}
            onClick={(event) => event.stopPropagation()}
            aria-label={`Select ${row.original.hostname}`}
          />
        ),
        enableSorting: false,
      },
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
                  {node.enrolled && node.os_type !== "android" && node.agent_privilege === "user" && (
                    <Badge tone="amber">no root</Badge>
                  )}
                  {node.enrolled && node.os_type === "android" && <Badge tone="cyan">hardening</Badge>}
                  {node.enrolled && node.os_type !== "android" && (node.agent_privilege === "root" || node.agent_privilege === "admin") && (
                    <Badge tone="accent">privileged</Badge>
                  )}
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
    state: { sorting, rowSelection },
    enableRowSelection: true,
    getRowId: (row) => row.id,
    onRowSelectionChange: setRowSelection,
    onSortingChange: setSorting,
    getCoreRowModel: getCoreRowModel(),
    getSortedRowModel: getSortedRowModel(),
  });

  const selectedIds = useMemo(
    () => nodes.filter((node) => rowSelection[node.id]).map((node) => node.id),
    [nodes, rowSelection],
  );

  const moveSelected = async () => {
    if (!selectedIds.length || !moveRing) return;
    setMoving(true);
    try {
      const result = await moveNodesToRing(selectedIds, moveRing);
      await queryClient.invalidateQueries({ queryKey: ["fleet"] });
      toast.push(
        "Ring updated",
        `${result.updated} endpoint${result.updated === 1 ? "" : "s"} moved to ${ringLabel(rings, moveRing)}. Queued work follows each endpoint.`,
        "success",
      );
      setRowSelection({});
    } catch (error) {
      toast.push("Could not move endpoints", error instanceof Error ? error.message : String(error), "error");
    } finally {
      setMoving(false);
    }
  };

  const selected = nodes.find((node) => node.id === openId) ?? null;
  const detailQuery = useQuery({
    queryKey: ["node", selected?.id],
    queryFn: () => loadNode(selected!.id),
    enabled: Boolean(fleet.isLive && selected && !(selected.installed_apps ?? []).length),
    refetchInterval: selected && fleet.isLive ? 8_000 : false,
    retry: false,
  });
  const detail = detailQuery.data ?? selected;

  const selectedPatches = async (
    patchIds: string[],
    action: "approve" | "push" | "ignore",
    runNow = false,
  ) => {
    if (!detail || patchIds.length === 0) return;
    setBusyPatch(action);
    try {
      let updated = 0;
      let approvals = 0;
      let reason = "";
      for (const patchId of patchIds) {
        const result = (await patchAction(detail.id, action, { patchId, runNow, changeTicket: changeTicket.trim() })) as {
          updated?: number;
          reason?: string;
          approval_required?: boolean;
        };
        if (result?.approval_required) approvals += 1;
        updated += result?.updated ?? 0;
        reason = result?.reason || reason;
      }
      await queryClient.invalidateQueries({ queryKey: ["fleet"] });
      await queryClient.invalidateQueries({ queryKey: ["approvals"] });
      await detailQuery.refetch();
      if (approvals > 0) {
        toast.push(
          "Push awaiting approval",
          `${approvals} request${approvals === 1 ? "" : "s"} created. A second operator must approve in Approvals before anything is dispatched.`,
          "info",
        );
      } else {
        toast.push(
          action === "ignore" ? "Patches ignored" : `Patch ${action} requested`,
          reason || `${updated} selected update(s) on ${detail.hostname}.`,
          updated === 0 ? "info" : "success",
        );
      }
    } catch (error) {
      toast.push(`Could not ${action}`, error instanceof Error ? error.message : String(error), "error");
    } finally {
      setBusyPatch(null);
    }
  };

  const bulk = async (
    action: "approve" | "cache" | "push" | "rollback",
    runNow = false,
  ) => {
    if (!detail) return;
    const patches = (detail.patches ?? []).filter((patch) =>
      // The self-test card owns its own install and rollback buttons. Keep its
      // history out of the bulk actions so a routine rollout cannot pick it up.
      patch.advisory_id !== "OPENPATCH-SELFTEST" &&
      (action === "rollback"
        ? patch.status === "installed"
        : patch.status !== "installed" && patch.status !== "rolled_back"),
    );
    if (!patches.length) {
      toast.push("Nothing to do", `No matching patches on ${detail.hostname}.`, "info");
      return;
    }
    setBusyPatch(action);
    try {
      const result = (await patchAction(detail.id, action, { runNow, changeTicket: changeTicket.trim() })) as {
        updated?: number;
        reason?: string;
        approval_required?: boolean;
      };
      await queryClient.invalidateQueries({ queryKey: ["fleet"] });
      await queryClient.invalidateQueries({ queryKey: ["approvals"] });
      await detailQuery.refetch();
      const message =
        result?.reason ||
        `${result?.updated ?? patches.length} eligible patch(es) on ${detail.hostname}.`;
      if (result?.approval_required) {
        toast.push("Push awaiting approval", message, "info");
      } else {
        toast.push(`Patch ${action} requested`, message, result?.updated === 0 ? "info" : "success");
      }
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
        badges={<Badge tone={nodes.length ? "accent" : "blue"} dot>{nodes.length ? "LIVE" : "NO CLIENTS YET"}</Badge>}
        actions={
          <>
            <button className="btn" onClick={() => shell.navigate("deploy")}>
              <Download className="h-3.5 w-3.5" /> Enroll endpoint
            </button>
            <button className="btn" onClick={() => fleet.refresh()}>
              <RefreshCw className="h-3.5 w-3.5" /> Refresh
            </button>
          </>
        }
      />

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

      {selectedIds.length > 0 && (
        <div className="panel mb-3 flex flex-wrap items-center gap-3 border-accent/25 bg-accent/[0.04] px-3 py-2.5">
          <span className="text-[11.5px] font-semibold text-ink">
            {selectedIds.length} endpoint{selectedIds.length === 1 ? "" : "s"} selected
          </span>
          <span className="text-[10.5px] text-muted">Move them to the next stage when this ring has passed its checks.</span>
          <div className="ml-auto flex items-center gap-2">
            <select
              className="input h-8 w-auto text-[11px]"
              value={moveRing}
              onChange={(event) => setMoveRing(event.target.value)}
              aria-label="Target patch ring"
            >
              {rings.map((ring) => (
                <option key={ring.id} value={ring.id}>{ring.name} · {ring.node_count} endpoints</option>
              ))}
            </select>
            <button className="btn-primary h-8" onClick={moveSelected} disabled={moving || !moveRing}>
              {moving ? <Loader2 className="h-3 w-3 animate-spin" /> : <Zap className="h-3 w-3" />} Move
            </button>
            <button className="btn-ghost h-8" onClick={() => setRowSelection({})}>Clear</button>
          </div>
        </div>
      )}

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
        onSelected={selectedPatches}
        busy={busyPatch}
        changeTicket={changeTicket}
        onChangeTicket={setChangeTicket}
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
  onSelected,
  busy,
  changeTicket,
  onChangeTicket,
}: {
  node: Node | null;
  open: boolean;
  loading: boolean;
  rings: { id: string; name: string }[];
  onClose: () => void;
  onBulk: (action: "approve" | "cache" | "push" | "rollback", runNow?: boolean) => void;
  onSelected: (patchIds: string[], action: "approve" | "push" | "ignore", runNow?: boolean) => Promise<void>;
  busy: string | null;
  changeTicket: string;
  onChangeTicket: (value: string) => void;
}) {
  const [tab, setTab] = useState("overview");
  const [deferOpen, setDeferOpen] = useState(false);
  const [deferHours, setDeferHours] = useState(24);
  const [deferReason, setDeferReason] = useState("");
  const [deferBusy, setDeferBusy] = useState(false);
  const [deferError, setDeferError] = useState<string | null>(null);
  const [forceNow, setForceNow] = useState(false);
  const [selected, setSelected] = useState<string[]>([]);
  const [busyTest, setBusyTest] = useState<string | null>(null);
  const [selfTestOpen, setSelfTestOpen] = useState<boolean | null>(null);
  const [rebootOpen, setRebootOpen] = useState(false);
  const [rebootNow, setRebootNow] = useState(false);
  const [rebootReason, setRebootReason] = useState("");
  const [rebootBusy, setRebootBusy] = useState(false);
  const [rebootError, setRebootError] = useState<string | null>(null);
  const [hostRebootOpen, setHostRebootOpen] = useState(false);
  const [hostRebootReason, setHostRebootReason] = useState("");
  const [hostRebootBusy, setHostRebootBusy] = useState(false);
  const [hostRebootError, setHostRebootError] = useState<string | null>(null);
  const fleet = useFleet();
  const toast = useToast();
  const queryClient = useQueryClient();
  useEffect(() => {
    if (open) {
      setTab("overview");
      setForceNow(false);
      setSelected([]);
      setSelfTestOpen(null);
      setRebootOpen(false);
      setRebootNow(false);
      setRebootReason("");
      setRebootError(null);
      setHostRebootOpen(false);
      setHostRebootReason("");
      setHostRebootError(null);
    }
  }, [open, node?.id]);

  if (!node) return null;
  const checks = node.compliance_checks ?? [];
  const passed = checks.filter((check) => check.status === "pass").length;
  const score = checks.length ? (passed / checks.length) * 100 : 0;
  const patches = node.patches ?? [];
  const vulns = node.vulnerabilities ?? [];
  const apps = node.installed_apps ?? [];
  const openPatches = patches.filter(
    (patch) =>
      patch.advisory_id !== "OPENPATCH-SELFTEST" &&
      patch.status !== "installed" &&
      patch.status !== "rolled_back",
  );
  const regularPatches = patches.filter((patch) => patch.advisory_id !== "OPENPATCH-SELFTEST");
  const pushablePatches = regularPatches.filter((patch) =>
    ["pending", "approved", "cached_ready", "failed"].includes(patch.status),
  );
  const allSelected = pushablePatches.length > 0 && selected.length === pushablePatches.length;
  const testPatches = patches.filter((patch) => patch.advisory_id === "OPENPATCH-SELFTEST");
  const latestTest = [...testPatches].sort((a, b) =>
    String(b.created_at ?? "").localeCompare(String(a.created_at ?? "")),
  )[0];
  const installedTest = testPatches.find((patch) => patch.status === "installed");
  const activeTest = testPatches.find((patch) =>
    ["scheduled", "installing"].includes(patch.status),
  );
  // Collapsed by default once an endpoint has patches or a test history; a
  // brand-new enrolled endpoint with no patches opens the diagnostics once.
  const autoOpenSelfTest = Boolean(
    node.enrolled && node.os_type !== "android" && !latestTest && regularPatches.length === 0,
  );
  const showSelfTest = selfTestOpen ?? autoOpenSelfTest;
  const ring = fleet.snapshot.rings.find((item) => item.id === node.ring_id);

  const submitDefer = async () => {
    if (!node) return;
    setDeferBusy(true);
    setDeferError(null);
    try {
      const result = await deferReboot(node.id, deferHours, deferReason.trim());
      toast.push("Reboot deferred", `Deferred until ${fmtDateTime(result.deferred_until)} (deferral #${result.deferrals}). SLA timer continues.`, "info");
      setDeferOpen(false);
      setDeferReason("");
      await queryClient.invalidateQueries({ queryKey: ["fleet"] });
    } catch (error) {
      setDeferError(error instanceof Error ? error.message : String(error));
    } finally {
      setDeferBusy(false);
    }
  };

  const openRebootModal = () => {
    setRebootError(null);
    setRebootNow(false);
    setRebootReason("");
    setRebootOpen(true);
  };

  const dispatchReboot = async () => {
    setRebootBusy(true);
    setRebootError(null);
    try {
      const result = await rebootNode(node.id, { runNow: rebootNow, reason: rebootReason.trim(), changeTicket: changeTicket.trim() });
      if (result.approval_required) {
        toast.push("Reboot awaiting approval", result.message || "A second operator must approve this reboot in Approvals.", "info");
      } else {
        toast.push(
          result.already_queued ? "Reboot already queued" : "Reboot requested",
          result.message || "The endpoint will report the task result and then restart.",
          "success",
        );
      }
      setRebootOpen(false);
      setRebootNow(false);
      setRebootReason("");
      queryClient.invalidateQueries({ queryKey: ["approvals"] });
      for (const delay of [3_000, 8_000, 15_000, 30_000, 60_000]) {
        window.setTimeout(() => {
          queryClient.invalidateQueries({ queryKey: ["fleet"] });
        }, delay);
      }
    } catch (error) {
      setRebootError(error instanceof Error ? error.message : String(error));
    } finally {
      setRebootBusy(false);
    }
  };

  const openHostRebootModal = () => {
    setHostRebootError(null);
    setHostRebootReason("");
    setHostRebootOpen(true);
  };

  const dispatchHostReboot = async () => {
    setHostRebootBusy(true);
    setHostRebootError(null);
    try {
      const result = await hostRebootNode(node.id, hostRebootReason.trim(), changeTicket.trim());
      if (result.approval_required) {
        toast.push("Host restart awaiting approval", result.message || "A second operator must approve this restart in Approvals.", "info");
      } else {
        toast.push("Proxmox restart requested", result.message || "The hypervisor is restarting the guest.", "success");
      }
      setHostRebootOpen(false);
      setHostRebootReason("");
      queryClient.invalidateQueries({ queryKey: ["approvals"] });
      for (const delay of [3_000, 8_000, 15_000, 30_000, 60_000]) {
        window.setTimeout(() => {
          queryClient.invalidateQueries({ queryKey: ["fleet"] });
        }, delay);
      }
    } catch (error) {
      setHostRebootError(error instanceof Error ? error.message : String(error));
    } finally {
      setHostRebootBusy(false);
    }
  };

  const toggleSelected = (patchID: string) => {
    setSelected((current) =>
      current.includes(patchID) ? current.filter((id) => id !== patchID) : [...current, patchID],
    );
  };
  const toggleAll = () => {
    setSelected(allSelected ? [] : pushablePatches.map((patch) => patch.id));
  };
  const pushSelected = async () => {
    await onSelected(selected, "push", forceNow);
    setSelected([]);
  };

  const runTest = async (action: "install" | "rollback") => {
    setBusyTest(action);
    try {
      const result = await runPipelineTest(node.id, action);
      toast.push(
        action === "install" ? "Pipeline self-test dispatched" : "Rollback dispatched",
        result.message || "The agent will pick this up on its next check-in.",
        "success",
      );
      // The agent checks in on its heartbeat, so poll the fleet for a couple of
      // minutes to show the real task moving from scheduled to installed or
      // rolled back without making the operator refresh the page.
      for (const delay of [5_000, 12_000, 20_000, 30_000, 40_000, 50_000, 65_000, 80_000]) {
        window.setTimeout(() => {
          queryClient.invalidateQueries({ queryKey: ["fleet"] });
        }, delay);
      }
    } catch (error) {
      toast.push(
        action === "install" ? "Could not start self-test" : "Could not roll back self-test",
        error instanceof Error ? error.message : String(error),
        "error",
      );
    } finally {
      setBusyTest(null);
    }
  };

  return (
    <>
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
            Actions are sent to the control plane and audited.
          </span>
          <div className="ml-auto flex flex-wrap items-center gap-2">
            <input
              aria-label="Change ticket"
              className="input h-8 w-44 font-mono text-[10px]"
              value={changeTicket}
              maxLength={500}
              onChange={(event) => onChangeTicket(event.target.value)}
              placeholder="Ticket (CHG-123 / URL)"
              title="Jira/ServiceNow change ticket reference, required when the ring's change-control policy asks for it"
            />
            <label className="flex items-center gap-1.5 text-[10px] text-muted" title="Dispatch immediately even when the ring's maintenance window is closed">
              <input
                type="checkbox"
                className="h-3 w-3 accent-[var(--accent)]"
                checked={forceNow}
                onChange={(event) => setForceNow(event.target.checked)}
              />
              Push now
            </label>
            <button className="btn h-8" onClick={() => onBulk("approve")}>
              <CheckCircle2 className="h-3.5 w-3.5" /> Approve all
            </button>
            <button className="btn h-8" onClick={() => onBulk("cache")}>
              <Package className="h-3.5 w-3.5" /> Attach cached
            </button>
            <button className="btn-primary h-8" onClick={() => onBulk("push", forceNow)}>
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
            { id: "patches", label: "Missing patches", count: openPatches.length },
            { id: "cves", label: "CVEs", count: vulns.length },
            { id: "hardening", label: "Hardening", count: checks.length },
            { id: "evidence", label: "Evidence" },
            { id: "ai", label: "AI risk" },
          ]}
        />
      </div>

      <div className="p-5">
        {tab === "overview" && (
          <div className="space-y-4">
            {node.pending_reboot && (
              <div className="flex flex-wrap items-start gap-2.5 rounded-xl border border-amber/25 bg-amber/[0.06] px-3 py-2.5">
                <Clock className="mt-0.5 h-4 w-4 text-amber" />
                <div className="min-w-0 flex-1 text-[11.5px] leading-relaxed text-soft">
                  <span className="font-semibold text-amber">A reboot is pending.</span> The last patch cycle
                  left a reboot marker. Request a reboot to finish the update; it is queued for the ring&apos;s next
                  maintenance window unless Reboot now is selected.
                </div>
                {node.os_type !== "android" &&
                  (ring?.reboot_policy === "never" ? (
                    <span className="shrink-0 self-center text-[10px] text-muted">
                      Ring policy is never reboot — change it in Patch rings.
                    </span>
                  ) : isContainerVirtualization(node.virtualization) ? (
                    node.hypervisor?.provider === "proxmox" ? (
                      <button className="btn-primary h-8 shrink-0" onClick={openHostRebootModal}>
                        <Power className="h-3.5 w-3.5" /> Restart via Proxmox
                      </button>
                    ) : (
                      <span className="shrink-0 self-center text-[10px] text-muted">
                        Runs in a {node.virtualization} container — map it in Deploy &amp; directory → Proxmox, or restart it on the host (pct reboot &lt;vmid&gt;).
                      </span>
                    )
                  ) : (
                    <button className="btn-primary h-8 shrink-0" onClick={openRebootModal}>
                      <Power className="h-3.5 w-3.5" /> Reboot endpoint
                    </button>
                  ))}
                {node.pending_reboot && (
                  <button className="btn h-8 shrink-0" onClick={() => { setDeferError(null); setDeferReason(""); setDeferHours(24); setDeferOpen(true); }}>
                    Defer
                  </button>
                )}
                {node.pending_reboot_since && (
                  <div className="w-full text-[10px] leading-relaxed text-muted">
                    Required since {fmtDateTime(node.pending_reboot_since)}
                    {ring ? ` · SLA ${ring.reboot_sla_hours || 24}h` : ""}
                    {node.reboot_deferrals ? ` · deferred ${node.reboot_deferrals} time${node.reboot_deferrals === 1 ? "" : "s"}` : ""}
                    {node.reboot_deferred_until ? ` · until ${fmtDateTime(node.reboot_deferred_until)}` : ""}
                  </div>
                )}
              </div>
            )}
            {node.rebooted_at && (
              <div className="flex items-start gap-2.5 rounded-xl border border-accent/25 bg-accent/[0.05] px-3 py-2.5">
                <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-accent" />
                <div className="min-w-0 flex-1 text-[11px] leading-relaxed text-soft">
                  <span className="font-semibold text-accent">Last reboot completed.</span>{" "}
                  {fmtDateTime(node.rebooted_at)} — kernel{" "}
                  <span className="font-mono text-[10px] text-ink">{node.kernel_before || "unknown"}</span>{" "}
                  → <span className="font-mono text-[10px] text-ink">{node.kernel_version || "unknown"}</span>.
                  Boot evidence is recorded in the audit trail.
                </div>
              </div>
            )}
            {node.enrolled && node.os_type !== "android" && node.agent_privilege === "user" && (
              <div className="flex items-start gap-2.5 rounded-xl border border-amber/25 bg-amber/[0.06] px-3 py-2.5">
                <ShieldAlert className="mt-0.5 h-4 w-4 text-amber" />
                <div className="text-[11.5px] leading-relaxed text-soft">
                  <span className="font-semibold text-amber">The agent is running without administrator rights.</span>{" "}
                  It can inventory this host and run the safe self-test, but real OS package updates will fail.
                  Reinstall it from <span className="text-soft">Deploy &amp; directory</span> with the root
                  installer; the console will show <span className="font-medium text-soft">privileged</span> after
                  the next heartbeat.
                </div>
              </div>
            )}
            <div className="grid grid-cols-3 gap-2">
              <MiniMetric label="Missing patches" value={openPatches.length} tone="amber" />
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
                  {
                    label: "Rollback points",
                    value:
                      node.os_type !== "linux"
                        ? "Not available on this OS yet"
                        : (node.snapshot_providers ?? []).length > 0
                          ? `${(node.snapshot_providers ?? []).join(", ")} — transactional patches can take a rollback point`
                          : "None detected — transactional patches are refused in rings that require a rollback point",
                  },
                  {
                    label: "Agent privilege",
                    value:
                      node.os_type === "android"
                        ? "Android app (no root; APK installs need on-device approval, OS updates are manual)"
                        : !node.enrolled
                          ? "Not installed"
                          : node.agent_privilege === "root" || node.agent_privilege === "admin"
                            ? "Administrator (can install system patches)"
                            : node.agent_privilege === "user"
                              ? "User only (system patches will fail)"
                              : "Unknown (older agent)",
                    mono: false,
                  },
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
              These are real upgrades reported by this endpoint's package manager. Tick the ones you want,
              then choose <span className="text-soft">Push selected</span>. A system update is installed by
              the host's own package manager, so no installer has to be uploaded first. The ring's
              maintenance window applies unless you tick <span className="text-soft">Push now</span>.
            </div>

            {pushablePatches.length > 0 && (
              <div className="flex flex-wrap items-center gap-2 rounded-xl border border-line bg-raised/40 px-3 py-2">
                <label className="flex items-center gap-1.5 text-[10.5px] text-soft">
                  <input
                    type="checkbox"
                    className="h-3.5 w-3.5 accent-[var(--accent)]"
                    checked={allSelected}
                    onChange={toggleAll}
                  />
                  Select all
                </label>
                <span className="text-[10px] text-muted">
                  <span className="font-medium text-ink tabular">{selected.length}</span> selected
                </span>
                <button className="btn h-8" onClick={() => setSelected(regularPatches.filter((p) => p.status === "failed").map((p) => p.id))} disabled={busy !== null}>Select failed</button>
                <button className="btn h-8" onClick={async () => { await onSelected(selected, "ignore", forceNow); setSelected([]); }} disabled={selected.length === 0 || busy !== null}>Ignore selected</button>
                <button
                  className="btn h-8"
                  onClick={async () => {
                    await onSelected(selected, "approve", forceNow);
                    setSelected([]);
                  }}
                  disabled={selected.length === 0 || busy !== null}
                >
                  <CheckCircle2 className="h-3.5 w-3.5" /> Approve selected
                </button>
                <button
                  className="btn-primary h-8"
                  onClick={pushSelected}
                  disabled={selected.length === 0 || busy !== null}
                >
                  {busy === "push" ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <Zap className="h-3.5 w-3.5" />
                  )}
                  Push selected
                </button>
                <span className="ml-auto text-[9.5px] text-faint">
                  {forceNow ? "Immediate dispatch" : "Follows the ring window"}
                </span>
              </div>
            )}

            {regularPatches.map((patch) => {
              const pushable = ["pending", "approved", "cached_ready", "failed"].includes(patch.status);
              const systemUpdate = (patch.advisory_id || "").toUpperCase().startsWith("OS-UPDATE");
              return (
                <div
                  key={patch.id}
                  className={`rounded-xl border p-3 ${
                    selected.includes(patch.id) ? "border-violet/40 bg-violet/[0.04]" : "border-softline"
                  }`}
                >
                  <div className="flex items-start gap-2.5">
                    {pushable ? (
                      <input
                        type="checkbox"
                        className="mt-0.5 h-3.5 w-3.5 shrink-0 accent-[var(--accent)]"
                        checked={selected.includes(patch.id)}
                        onChange={() => toggleSelected(patch.id)}
                        aria-label={`Select ${patch.package_name}`}
                      />
                    ) : (
                      <span className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                    )}
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="text-[12px] font-medium text-ink">{patch.package_name}</span>
                        {systemUpdate && <Badge tone="violet">system update</Badge>}
                        <Badge tone={severityTone(patch.severity)}>{patch.severity}</Badge>
                        <Badge tone={statusTone(patch.status)}>{humanStatus(patch.status)}</Badge>
                      </div>
                      <div className="mt-1 text-[10px] text-muted">
                        {patch.current_version || "installed"} →{" "}
                        <span className="text-soft">{patch.target_version}</span>
                        {patch.advisory_id && (
                          <span> · {patch.advisory_id.replace(/^OS-UPDATE:/i, "")}</span>
                        )}
                        {patch.is_security && <span className="ml-1 text-amber">security</span>}
                      </div>
                      {patch.status === "failed" && patch.error_log && (
                        <div className="mt-1.5 rounded-md border border-danger/20 bg-danger/[0.05] px-2 py-1 font-mono text-[9.5px] text-danger">
                          {patch.error_log}
                        </div>
                      )}
                      {patch.status !== "failed" && patch.error_log && (
                        <div className="mt-1.5 line-clamp-2 rounded-md border border-softline bg-raised/40 px-2 py-1 font-mono text-[9px] leading-relaxed text-faint">
                          {patch.error_log}
                        </div>
                      )}
                    </div>
                    {pushable && (
                      <button
                        className="btn h-7 shrink-0"
                        onClick={async () => {
                          await onSelected([patch.id], "push", forceNow);
                          setSelected((current) => current.filter((id) => id !== patch.id));
                        }}
                        disabled={busy !== null}
                        title="Push this update now, subject to the ring window"
                      >
                        <Zap className="h-3 w-3" /> Push
                      </button>
                    )}
                  </div>
                </div>
              );
            })}
            {regularPatches.length === 0 && (
              <div className="py-8 text-center text-[11px] text-muted">
                No missing patches reported. The agent asks the host's package manager for upgrades on each
                inventory, so an empty list means the endpoint is up to date.
              </div>
            )}

            {node.os_type !== "android" && (
              <div className="rounded-xl border border-softline bg-raised/20 px-3 py-2.5">
                <div className="flex flex-wrap items-center gap-2">
                  <Zap className="h-3.5 w-3.5 text-muted" />
                  <span className="text-[11px] font-medium text-ink">Pipeline diagnostics</span>
                  {latestTest && (
                    <Badge tone={statusTone(latestTest.status)}>{humanStatus(latestTest.status)}</Badge>
                  )}
                  <span className="text-[9.5px] text-muted">
                    Optional self-test — verifies cache, download, execute and report without changing a package.
                  </span>
                  <button
                    className="btn-ghost ml-auto h-7 text-[10px]"
                    onClick={() => setSelfTestOpen(!showSelfTest)}
                    aria-expanded={showSelfTest}
                  >
                    {showSelfTest ? "Hide" : "Verify pipeline"}
                  </button>
                </div>
                {showSelfTest && (
                  <div className="mt-2 border-t border-softline pt-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <button
                        className="btn-primary h-8"
                        onClick={() => runTest("install")}
                        disabled={busyTest !== null || Boolean(activeTest)}
                      >
                        {busyTest === "install" || activeTest ? (
                          <Loader2 className="h-3.5 w-3.5 animate-spin" />
                        ) : (
                          <Zap className="h-3.5 w-3.5" />
                        )}
                        {activeTest ? `Self-test ${humanStatus(activeTest.status)}` : "Run install test"}
                      </button>
                      <button
                        className="btn h-8"
                        onClick={() => runTest("rollback")}
                        disabled={busyTest !== null || !installedTest || Boolean(activeTest)}
                        title={installedTest ? "Remove the self-test marker" : "Run the install test first"}
                      >
                        {busyTest === "rollback" ? (
                          <Loader2 className="h-3.5 w-3.5 animate-spin" />
                        ) : (
                          <RotateCcw className="h-3.5 w-3.5" />
                        )}
                        Run rollback test
                      </button>
                      {latestTest && (
                        <span className="font-mono text-[9px] text-faint">
                          {latestTest.target_version}
                          {latestTest.exit_code !== null && latestTest.exit_code !== undefined
                            ? ` · exit ${latestTest.exit_code}`
                            : ""}
                        </span>
                      )}
                      <span className="ml-auto text-[9.5px] text-faint">
                        {node.status === "online" ? "agent online" : "agent will run it when it reconnects"}
                      </span>
                    </div>
                    <p className="mt-1.5 text-[10.5px] leading-relaxed text-muted">
                      Not required for normal patching. It sends a harmless checksum-verified artifact through the
                      same cache, task, download, execute and report path as a real patch: one marker file in the
                      agent's data folder, removed by rollback. No system package is changed and every step is
                      audited. Older self-test rows and artifacts are pruned after 7 days.
                    </p>
                    {latestTest?.status === "failed" && latestTest.error_log && (
                      <div className="mt-2 rounded-md border border-danger/20 bg-danger/[0.05] px-2 py-1 font-mono text-[9.5px] text-danger">
                        {latestTest.error_log}
                      </div>
                    )}
                    {latestTest && latestTest.status !== "failed" && latestTest.error_log && (
                      <div className="mt-2 rounded-md border border-softline bg-raised/40 px-2 py-1 font-mono text-[9px] leading-relaxed text-faint">
                        {latestTest.error_log}
                      </div>
                    )}
                  </div>
                )}
              </div>
            )}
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

        {tab === "evidence" && <EvidencePanel node={node} />}

        {tab === "ai" && <AiBrief node={node} />}
      </div>
    </Drawer>

    <Modal
      open={deferOpen}
      onClose={() => { if (!deferBusy) setDeferOpen(false); }}
      title="Defer pending reboot"
      subtitle={`${node.hostname} will remain pending; the SLA timer keeps running.`}
      footer={
        <>
          <button className="btn" onClick={() => setDeferOpen(false)} disabled={deferBusy}>Cancel</button>
          <button className="btn-primary" onClick={() => void submitDefer()} disabled={deferBusy}>
            {deferBusy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : null}
            Defer reboot
          </button>
        </>
      }
    >
      <div className="space-y-3">
        <div>
          <label className="label" htmlFor="defer-hours">Defer for (hours)</label>
          <input id="defer-hours" className="input mt-1" type="number" min={1} max={168} value={deferHours} onChange={(event) => setDeferHours(Number(event.target.value))} />
          <p className="mt-1 text-[9.5px] text-muted">Overdue notifications are suppressed until this time; the pending reboot remains visible and auditable.</p>
        </div>
        <div>
          <label className="label" htmlFor="defer-reason">Reason (audit trail)</label>
          <input id="defer-reason" className="input mt-1" value={deferReason} maxLength={200} onChange={(event) => setDeferReason(event.target.value)} placeholder="Business hours; defer to maintenance window" />
        </div>
        {deferError && <div className="rounded-lg border border-danger/25 bg-danger/[0.05] px-3 py-2 text-[10.5px] text-danger">{deferError}</div>}
      </div>
    </Modal>

    <Modal
      open={rebootOpen}
      onClose={() => {
        if (!rebootBusy) setRebootOpen(false);
      }}
      title="Reboot endpoint"
      subtitle={`${node.hostname} will restart and any open sessions will be interrupted.`}
      footer={
        <>
          <button className="btn" onClick={() => setRebootOpen(false)} disabled={rebootBusy}>
            Cancel
          </button>
          <button className="btn-primary" onClick={() => void dispatchReboot()} disabled={rebootBusy}>
            {rebootBusy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Power className="h-3.5 w-3.5" />}
            Request reboot
          </button>
        </>
      }
    >
      <div className="space-y-3">
        <div className="rounded-lg border border-amber/25 bg-amber/[0.05] px-3 py-2 text-[10.5px] leading-relaxed text-amber">
          This queues a REBOOT task for <span className="font-medium">{node.hostname}</span>{" "}
          ({node.os_version || node.os_type}). The agent reports the task result and then restarts the endpoint;
          the request and task are audited.
        </div>
        <label className="flex items-start gap-2 text-[11px] text-soft">
          <input
            type="checkbox"
            className="mt-0.5 h-3.5 w-3.5 accent-[var(--accent)]"
            checked={rebootNow}
            onChange={(event) => setRebootNow(event.target.checked)}
          />
          <span>
            <span className="font-medium text-ink">Reboot now</span> — override the maintenance window
            <span className="mt-0.5 block text-[9.5px] leading-relaxed text-muted">
              {ring?.reboot_policy === "never"
                ? "This ring's reboot policy is never; the server will reject the request until you change it in Patch rings."
                : rebootNow
                  ? "The restart is scheduled immediately after the agent reports the task result."
                  : `Otherwise it is queued for the ring's next maintenance window${
                      ring?.within_window
                        ? " (the window is open now)"
                        : ring?.next_window
                          ? ` (${fmtDateTime(ring.next_window)})`
                          : ""
                    }.`}
            </span>
          </span>
        </label>
        <div>
          <label className="label" htmlFor="reboot-reason">
            Reason (optional)
          </label>
          <input
            id="reboot-reason"
            className="input mt-1"
            value={rebootReason}
            maxLength={200}
            onChange={(event) => setRebootReason(event.target.value)}
            placeholder="Kernel update finished"
          />
          <p className="mt-1 text-[9.5px] text-muted">Shown in the audit trail and the task ledger.</p>
        </div>
        <div>
          <label className="label" htmlFor="reboot-ticket">Change ticket (required only when ring policy asks)</label>
          <input
            id="reboot-ticket"
            className="input mt-1 font-mono text-[11px]"
            value={changeTicket}
            maxLength={500}
            onChange={(event) => onChangeTicket(event.target.value)}
            placeholder="CHG-123 or https://jira.example/browse/CHG-123"
          />
        </div>
        {rebootError && (
          <div className="rounded-lg border border-danger/25 bg-danger/[0.05] px-3 py-2 text-[10.5px] text-danger">
            {rebootError}
          </div>
        )}
      </div>
    </Modal>
    <Modal
      open={hostRebootOpen}
      onClose={() => {
        if (!hostRebootBusy) setHostRebootOpen(false);
      }}
      title="Restart via Proxmox"
      subtitle={
        node.hypervisor
          ? `${node.hostname} is ${node.hypervisor.guest_type} ${node.hypervisor.vmid}${node.hypervisor.guest_name ? ` (${node.hypervisor.guest_name})` : ""} on Proxmox node ${node.hypervisor.host_node}.`
          : node.hostname
      }
      footer={
        <>
          <button className="btn" onClick={() => setHostRebootOpen(false)} disabled={hostRebootBusy}>
            Cancel
          </button>
          <button className="btn-primary" onClick={() => void dispatchHostReboot()} disabled={hostRebootBusy}>
            {hostRebootBusy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Power className="h-3.5 w-3.5" />}
            Restart guest
          </button>
        </>
      }
    >
      <div className="space-y-3">
        <div className="rounded-lg border border-amber/25 bg-amber/[0.05] px-3 py-2 text-[10.5px] leading-relaxed text-amber">
          This asks the Proxmox host to restart the mapped guest immediately. The container and any sessions inside it
          will go down and come back automatically. The server uses its sealed API token; no credentials are sent to the agent.
        </div>
        <div>
          <label className="label" htmlFor="host-reboot-reason">
            Reason (optional)
          </label>
          <input
            id="host-reboot-reason"
            className="input mt-1"
            value={hostRebootReason}
            maxLength={200}
            onChange={(event) => setHostRebootReason(event.target.value)}
            placeholder="Kernel update finished in LXC"
          />
          <p className="mt-1 text-[9.5px] text-muted">Recorded in the audit trail with the Proxmox task id.</p>
        </div>
        <div>
          <label className="label" htmlFor="host-reboot-ticket">Change ticket (required only when ring policy asks)</label>
          <input
            id="host-reboot-ticket"
            className="input mt-1 font-mono text-[11px]"
            value={changeTicket}
            maxLength={500}
            onChange={(event) => onChangeTicket(event.target.value)}
            placeholder="CHG-123 or https://jira.example/browse/CHG-123"
          />
        </div>
        {hostRebootError && (
          <div className="rounded-lg border border-danger/25 bg-danger/[0.05] px-3 py-2 text-[10.5px] text-danger">
            {hostRebootError}
          </div>
        )}
      </div>
    </Modal>
    </>
  );
}

function EvidencePanel({ node }: { node: Node }) {
  const toast = useToast();
  const queryClient = useQueryClient();
  const [retention, setRetention] = useState("365");
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState<string | null>(null);
  const packsQuery = useQuery({
    queryKey: ["evidence-packs", node.id],
    queryFn: () => listEvidencePacks(node.id),
  });
  const packs = packsQuery.data?.packs ?? [];
  const generate = async () => {
    setBusy("generate");
    try {
      const days = Number(retention) || 365;
      await generateEvidencePack(node.id, { retention_days: days, note: note.trim(), framework: "all" });
      setNote("");
      await queryClient.invalidateQueries({ queryKey: ["evidence-packs", node.id] });
      toast.push("Evidence pack generated", "Signed JSON and printable report are ready; audit row evidence_pack.generated recorded.", "success");
    } catch (error) {
      toast.push("Evidence pack failed", error instanceof Error ? error.message : String(error), "error");
    } finally {
      setBusy(null);
    }
  };
  const download = async (pack: (typeof packs)[number]) => {
    setBusy(`download:${pack.id}`);
    try {
      await downloadEvidencePack(pack);
    } catch (error) {
      toast.push("Download failed", error instanceof Error ? error.message : String(error), "error");
    } finally {
      setBusy(null);
    }
  };
  const openReport = async (pack: (typeof packs)[number]) => {
    setBusy(`report:${pack.id}`);
    try {
      await openEvidenceReport(pack.id);
      toast.push("Printable report opened", "Use the browser Print / Save as PDF dialog to archive it.", "success");
    } catch (error) {
      toast.push("Report failed", error instanceof Error ? error.message : String(error), "error");
    } finally {
      setBusy(null);
    }
  };
  return (
    <div className="space-y-3">
      <div className="rounded-xl border border-softline p-4">
        <div className="text-[11.5px] font-semibold text-ink">Generate signed evidence pack</div>
        <p className="mt-1 text-[10px] leading-relaxed text-muted">
          Captures the patch ledger with before/after verification, pending-reboot and completed-reboot proof,
          open CVE/KEV/EPSS posture, hardening checks, audit excerpt and mappings for RBI CSF, ISO 27001:2022 and
          PCI DSS 4.0. Mappings organise evidence only — they are not a certification. Packs are signed with Ed25519
          and expire automatically.
        </p>
        <div className="mt-3 grid grid-cols-3 gap-2">
          <div>
            <label className="label" htmlFor="ev-retention">Retention (days)</label>
            <input id="ev-retention" className="input mt-1" value={retention} onChange={(e) => setRetention(e.target.value)} />
          </div>
          <div className="col-span-2">
            <label className="label" htmlFor="ev-note">Note (optional)</label>
            <input id="ev-note" className="input mt-1" value={note} maxLength={300} onChange={(e) => setNote(e.target.value)} placeholder="Q4 audit sample" />
          </div>
        </div>
        <div className="mt-3 flex items-center gap-2">
          <button className="btn-primary h-8" onClick={() => void generate()} disabled={busy !== null}>
            {busy === "generate" ? <Loader2 className="h-3 w-3 animate-spin" /> : <FileCheck className="h-3 w-3" />} Generate &amp; sign
          </button>
          <span className="text-[9.5px] text-muted">Verify offline: <code>go run ./cmd/verify-evidence -pack evidence.json</code></span>
        </div>
      </div>
      <div className="rounded-xl border border-softline">
        <div className="flex items-center justify-between border-b border-softline px-3 py-2">
          <span className="text-[11px] font-semibold text-ink">Retained evidence packs</span>
          <span className="text-[10px] text-muted">{packs.length} shown</span>
        </div>
        <div className="max-h-[260px] overflow-y-auto">
          {packs.map((pack) => (
            <div key={pack.id} className="flex flex-wrap items-center gap-2 border-b border-softline px-3 py-2 last:border-0">
              <div className="min-w-0 flex-1">
                <div className="text-[10.5px] font-medium text-ink">{fmtDateTime(pack.generated_at)} · by {pack.generated_by}</div>
                <div className="mt-0.5 text-[9.5px] text-muted">
                  expires {fmtDateTime(pack.expires_at)} · {pack.framework} · <span className="font-mono">{pack.sha256.slice(0, 16)}…</span>
                  {pack.note ? ` · ${pack.note}` : ""}
                </div>
              </div>
              <button className="btn h-7" onClick={() => void download(pack)} disabled={busy !== null}>
                {busy === `download:${pack.id}` ? <Loader2 className="h-3 w-3 animate-spin" /> : <Download className="h-3 w-3" />} JSON
              </button>
              <button className="btn h-7" onClick={() => void openReport(pack)} disabled={busy !== null}>
                {busy === `report:${pack.id}` ? <Loader2 className="h-3 w-3 animate-spin" /> : <FileText className="h-3 w-3" />} Report
              </button>
            </div>
          ))}
          {packs.length === 0 && (
            <div className="px-3 py-8 text-center text-[10.5px] text-muted">
              No retained evidence pack for this endpoint yet. Generate one above; expired packs are pruned hourly.
            </div>
          )}
        </div>
      </div>
    </div>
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
  const patches = (node.patches ?? []).filter(
    (patch) =>
      patch.advisory_id !== "OPENPATCH-SELFTEST" &&
      patch.status !== "installed" &&
      patch.status !== "rolled_back",
  );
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
  if (os === "android") return <Smartphone className="h-3.5 w-3.5" />;
  return <Cpu className="h-3.5 w-3.5" />;
}
