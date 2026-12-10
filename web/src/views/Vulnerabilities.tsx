import { useMemo, useState } from "react";
import {
  ArrowDownUp,
  ChevronRight,
  ExternalLink,
  Flame,
  SearchX,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  TriangleAlert,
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
import { useFleet } from "@/lib/fleet";
import { useShell } from "@/lib/shell";
import { fmtDate, pct, severityTone } from "@/lib/format";
import type { Vulnerability } from "@/lib/types";
import { Badge, Card, Drawer, EmptyState, ProgressBar, SearchBox, StatCard, Toggle } from "@/components/ui";
import { PageHeader, SampleBanner } from "@/components/Layout";
import { useToast } from "@/components/Toast";

const SEVERITIES = ["all", "critical", "high", "medium", "low"] as const;

export function Vulnerabilities() {
  const fleet = useFleet();
  const shell = useShell();
  const toast = useToast();
  const { vulnerabilities, nodes, totals } = fleet.snapshot;
  const [search, setSearch] = useState("");
  const [severity, setSeverity] = useState<(typeof SEVERITIES)[number]>("all");
  const [kevOnly, setKevOnly] = useState(false);
  const [sorting, setSorting] = useState<SortingState>([{ id: "risk", desc: true }]);
  const [openCve, setOpenCve] = useState<string | null>(null);

  const findings = useMemo(
    () => nodes.reduce((sum, node) => sum + (node.vulnerabilities?.length ?? 0), 0),
    [nodes],
  );
  const critical = useMemo(
    () => nodes.reduce((sum, node) => sum + node.critical_vulnerabilities_count, 0),
    [nodes],
  );
  const avgEpss = vulnerabilities.length
    ? vulnerabilities.reduce((sum, vuln) => sum + vuln.epss_score, 0) / vulnerabilities.length
    : 0;

  const affectedByCve = useMemo(() => {
    const map = new Map<string, string[]>();
    nodes.forEach((node) =>
      (node.vulnerabilities ?? []).forEach((vuln) => {
        const list = map.get(vuln.cve_id) ?? [];
        list.push(node.hostname);
        map.set(vuln.cve_id, list);
      }),
    );
    return map;
  }, [nodes]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return vulnerabilities.filter((vuln) => {
      if (q && !`${vuln.cve_id} ${vuln.description} ${vuln.affected_cpe}`.toLowerCase().includes(q)) return false;
      if (severity !== "all" && vuln.severity !== severity) return false;
      if (kevOnly && !vuln.is_cisa_kev) return false;
      return true;
    });
  }, [vulnerabilities, search, severity, kevOnly]);

  const columns = useMemo<ColumnDef<Vulnerability>[]>(
    () => [
      {
        id: "cve",
        accessorKey: "cve_id",
        header: "Vulnerability",
        cell: ({ row }) => {
          const vuln = row.original;
          const affected = affectedByCve.get(vuln.cve_id) ?? [];
          return (
            <div className="min-w-0 max-w-[380px]">
              <div className="flex flex-wrap items-center gap-1.5">
                <span className="font-mono text-[12px] font-semibold text-ink">{vuln.cve_id}</span>
                {vuln.is_cisa_kev && <Badge tone="danger">CISA KEV</Badge>}
              </div>
              <p className="mt-0.5 line-clamp-2 text-[10.5px] leading-relaxed text-muted">{vuln.description}</p>
              <div className="mt-1 text-[9.5px] text-faint">
                {affected.length ? `${affected.length} endpoint${affected.length === 1 ? "" : "s"} affected` : "Fleet-level feed record"}
              </div>
            </div>
          );
        },
      },
      {
        id: "severity",
        accessorKey: "severity",
        header: "Severity",
        cell: ({ row }) => <Badge tone={severityTone(row.original.severity)}>{row.original.severity}</Badge>,
      },
      {
        id: "cvss",
        accessorKey: "cvss_v3_score",
        header: "CVSS",
        cell: ({ row }) => (
          <div className="w-[86px]">
            <div className="flex items-center justify-between text-[10px]">
              <span className="font-medium text-ink tabular">{row.original.cvss_v3_score.toFixed(1)}</span>
              <span className="text-muted">/ 10</span>
            </div>
            <ProgressBar
              value={row.original.cvss_v3_score * 10}
              tone={severityTone(row.original.severity)}
              className="mt-1 h-1"
            />
          </div>
        ),
      },
      {
        id: "epss",
        accessorKey: "epss_score",
        header: "EPSS",
        cell: ({ row }) => (
          <span className={`text-[11px] tabular ${row.original.epss_score > 0.5 ? "text-danger" : "text-soft"}`}>
            {pct(row.original.epss_score * 100, 1)}
          </span>
        ),
      },
      {
        id: "affected",
        header: "Affected",
        enableSorting: false,
        cell: ({ row }) => {
          const list = affectedByCve.get(row.original.cve_id) ?? [];
          if (!list.length) return <span className="text-[10.5px] text-faint">feed only</span>;
          return (
            <div className="flex flex-wrap gap-1">
              {list.slice(0, 2).map((host) => (
                <span key={host} className="chip">
                  {host}
                </span>
              ))}
              {list.length > 2 && <span className="chip">+{list.length - 2}</span>}
            </div>
          );
        },
      },
      {
        id: "fixed_version",
        accessorKey: "fixed_version",
        header: "Fixed in",
        cell: ({ row }) => (
          <span className="font-mono text-[10px] text-soft">{row.original.fixed_version || "—"}</span>
        ),
      },
      {
        id: "published_at",
        accessorFn: (vuln) => (vuln.published_at ? new Date(vuln.published_at).getTime() : 0),
        header: "Published",
        cell: ({ row }) => <span className="text-[10.5px] text-muted">{fmtDate(row.original.published_at)}</span>,
      },
      {
        id: "risk",
        accessorFn: (vuln) => vuln.cvss_v3_score * 10 + vuln.epss_score * 40 + (vuln.is_cisa_kev ? 30 : 0),
        header: "",
        enableSorting: true,
        cell: () => <ChevronRight className="h-3.5 w-3.5 text-faint" />,
      },
    ],
    [affectedByCve],
  );

  const table = useReactTable({
    data: filtered,
    columns,
    state: { sorting },
    onSortingChange: setSorting,
    getCoreRowModel: getCoreRowModel(),
    getSortedRowModel: getSortedRowModel(),
  });

  const selected = vulnerabilities.find((vuln) => vuln.cve_id === openCve) ?? null;
  const selectedAffected = selected ? affectedByCve.get(selected.cve_id) ?? [] : [];

  return (
    <>
      <PageHeader
        title="Vulnerabilities"
        subtitle="CVE exposure ranked by severity, KEV status and exploit likelihood"
        badges={<Badge tone={fleet.isLive ? "accent" : "amber"} dot>{fleet.isLive ? "LIVE" : "SAMPLE"}</Badge>}
        actions={
          <>
            <button className="btn" onClick={() => shell.navigate("cache")}>
              <Zap className="h-3.5 w-3.5" /> Sync feeds
            </button>
            <button className="btn-primary" onClick={() => shell.navigate("endpoints")}>
              <ShieldCheck className="h-3.5 w-3.5" /> Review endpoints
            </button>
          </>
        }
      />
      <SampleBanner />

      <div className="mb-3 grid grid-cols-2 gap-3 xl:grid-cols-4">
        <StatCard label="Open findings" value={findings || totals.open_vulnerabilities} hint="Across all managed endpoints" icon={<ShieldAlert className="h-4 w-4" />} tone="danger" />
        <StatCard label="Critical severity" value={critical} hint="CVSS 9.0 and above" icon={<TriangleAlert className="h-4 w-4" />} tone="amber" />
        <StatCard label="Known exploited" value={totals.kev_vulnerabilities} hint="CISA KEV catalogue" icon={<Flame className="h-4 w-4" />} tone="danger" />
        <StatCard label="Average EPSS" value={pct(avgEpss * 100, 1)} hint="30-day exploitation likelihood" icon={<Sparkles className="h-4 w-4" />} tone="violet" />
      </div>

      <div className="panel mb-3 flex flex-wrap items-center gap-2 p-3">
        <SearchBox value={search} onChange={setSearch} placeholder="Search CVE, description or CPE" className="w-full sm:w-72" />
        <div className="flex items-center gap-0.5 rounded-lg border border-line bg-input p-0.5">
          {SEVERITIES.map((level) => (
            <button
              key={level}
              onClick={() => setSeverity(level)}
              className={`rounded-md px-2.5 py-1.5 text-[11px] font-medium capitalize transition ${
                severity === level ? "bg-raised text-ink shadow-sm" : "text-muted hover:text-soft"
              }`}
            >
              {level}
            </button>
          ))}
        </div>
        <div className="flex items-center gap-2 rounded-lg border border-line bg-input px-2.5 py-1.5">
          <Toggle checked={kevOnly} onChange={setKevOnly} />
          <span className="text-[11px] text-soft">Known exploited only</span>
        </div>
        <span className="ml-auto text-[11px] text-muted">
          <span className="font-medium text-ink tabular">{filtered.length}</span> records
        </span>
      </div>

      <div className="panel overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full min-w-[980px]">
            <thead className="border-b border-softline bg-raised/30">
              {table.getHeaderGroups().map((group) => (
                <tr key={group.id}>
                  {group.headers.map((header) => (
                    <th
                      key={header.id}
                      className={`table-head px-3 py-2.5 ${
                        header.column.getCanSort() ? "cursor-pointer select-none hover:text-soft" : ""
                      }`}
                      onClick={header.column.getToggleSortingHandler()}
                    >
                      <span className="inline-flex items-center gap-1">
                        {flexRender(header.column.columnDef.header, header.getContext())}
                        {header.column.getCanSort() && (
                          <ArrowDownUp
                            className={`h-2.5 w-2.5 ${header.column.getIsSorted() ? "text-accent" : "text-faint"}`}
                          />
                        )}
                      </span>
                    </th>
                  ))}
                </tr>
              ))}
            </thead>
            <tbody>
              {table.getRowModel().rows.map((row) => (
                <tr
                  key={row.id}
                  className="cursor-pointer border-b border-softline last:border-0 hover:bg-raised/40"
                  onClick={() => setOpenCve(row.original.cve_id)}
                >
                  {row.getVisibleCells().map((cell) => (
                    <td key={cell.id} className="px-3 py-2.5 align-middle">
                      {flexRender(cell.column.columnDef.cell, cell.getContext())}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {filtered.length === 0 && (
          <div className="p-4">
            <EmptyState
              icon={<SearchX className="h-4 w-4" />}
              title="No vulnerabilities match"
              body="The local feeds may be empty, or the filters are too narrow. Trigger a feed sync on the patch cache view."
              action={
                <button className="btn" onClick={() => shell.navigate("cache")}>
                  Open patch cache
                </button>
              }
            />
          </div>
        )}
        <div className="flex flex-wrap items-center gap-3 border-t border-softline px-4 py-2.5 text-[10px] text-muted">
          <span>Ranked by CVSS + EPSS + KEV membership.</span>
          <span className="ml-auto">Feed records: {vulnerabilities.length} unique CVEs</span>
        </div>
      </div>

      <Drawer
        open={Boolean(selected)}
        onClose={() => setOpenCve(null)}
        title={selected?.cve_id ?? ""}
        subtitle={selected?.affected_cpe}
        badges={
          selected && (
            <>
              <Badge tone={severityTone(selected.severity)}>{selected.severity}</Badge>
              {selected.is_cisa_kev && <Badge tone="danger">CISA KEV</Badge>}
            </>
          )
        }
        footer={
          <div className="flex w-full items-center gap-2">
            <span className="text-[10.5px] text-muted">
              {fleet.isLive ? "Approval is sent to the control plane." : "Sample mode — nothing is sent."}
            </span>
            <button
              className="btn-primary ml-auto h-8"
              onClick={() =>
                toast.push(
                  "Patch approval queued",
                  fleet.isLive
                    ? "Open the affected endpoint and approve the matching patch."
                    : "Sample mode: no patch was approved.",
                  "info",
                )
              }
            >
              <ShieldCheck className="h-3.5 w-3.5" /> Approve remediation
            </button>
          </div>
        }
      >
        {selected && (
          <div className="space-y-4 p-5">
            <div className="grid grid-cols-3 gap-2">
              <div className="rounded-xl border border-softline p-3">
                <div className="label">CVSS v3</div>
                <div className="mt-1 text-[18px] font-semibold text-ink tabular">{selected.cvss_v3_score.toFixed(1)}</div>
              </div>
              <div className="rounded-xl border border-softline p-3">
                <div className="label">EPSS</div>
                <div className="mt-1 text-[18px] font-semibold text-ink tabular">{pct(selected.epss_score * 100, 1)}</div>
              </div>
              <div className="rounded-xl border border-softline p-3">
                <div className="label">Published</div>
                <div className="mt-1 text-[12px] font-medium text-soft">{fmtDate(selected.published_at)}</div>
              </div>
            </div>

            <div>
              <div className="label">Description</div>
              <p className="mt-1 text-[12px] leading-relaxed text-soft">{selected.description}</p>
            </div>

            <div className="rounded-xl border border-softline p-4">
              <div className="text-[12px] font-semibold text-ink">Why this rank</div>
              <ul className="mt-2 space-y-1.5 text-[11.5px] leading-relaxed text-muted">
                <li>
                  CVSS {selected.cvss_v3_score.toFixed(1)} places it in the{" "}
                  <span className="text-soft">{selected.severity}</span> band.
                </li>
                <li>
                  EPSS {pct(selected.epss_score * 100, 1)} means roughly {Math.round(selected.epss_score * 100)} in
                  100 similar findings are exploited in the next 30 days.
                </li>
                <li>
                  {selected.is_cisa_kev
                    ? "It is in the CISA KEV catalogue, so it jumps ahead of higher-scoring but unexploited issues."
                    : "It is not a known-exploited finding, so the ring and business impact decide the order."}
                </li>
              </ul>
            </div>

            <div>
              <div className="label">Affected endpoints</div>
              <div className="mt-2 space-y-1.5">
                {selectedAffected.map((host) => (
                  <button
                    key={host}
                    className="flex w-full items-center gap-2 rounded-lg border border-softline px-3 py-2 text-left text-[11.5px] text-soft hover:bg-raised"
                    onClick={() => {
                      const node = nodes.find((n) => n.hostname === host);
                      if (node) {
                        setOpenCve(null);
                        shell.openNode(node.id);
                      }
                    }}
                  >
                    <ShieldAlert className="h-3.5 w-3.5 text-danger" />
                    {host}
                    <ChevronRight className="ml-auto h-3.5 w-3.5 text-faint" />
                  </button>
                ))}
                {selectedAffected.length === 0 && (
                  <div className="rounded-lg border border-dashed border-line px-3 py-6 text-center text-[11px] text-muted">
                    No enrolled endpoint currently matches this feed record.
                  </div>
                )}
              </div>
            </div>

            <div className="rounded-xl border border-softline p-4">
              <div className="label">Remediation</div>
              <div className="mt-1 flex flex-wrap items-center gap-2 text-[11.5px] text-soft">
                Fixed in <span className="font-mono text-[11px] text-accent">{selected.fixed_version || "vendor update"}</span>
                <a
                  className="ml-auto inline-flex items-center gap-1 text-[10.5px] text-blue hover:underline"
                  href={`https://osv.dev/vulnerability/${selected.cve_id}`}
                  target="_blank"
                  rel="noreferrer"
                >
                  OSV record <ExternalLink className="h-3 w-3" />
                </a>
              </div>
            </div>
          </div>
        )}
      </Drawer>
    </>
  );
}
