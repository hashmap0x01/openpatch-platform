import { useMemo, useState } from "react";
import {
  ArrowDownToLine,
  CheckCircle2,
  Download,
  FileSpreadsheet,
  FileText,
  Filter,
  Printer,
  ScrollText,
  ShieldCheck,
  XCircle,
} from "lucide-react";
import { useFleet } from "@/lib/fleet";
import { useShell } from "@/lib/shell";
import { downloadWithToken, reportUrl } from "@/lib/api";
import { downloadCsv, fmtDateTime, humanAction, relTime } from "@/lib/format";
import { COMPLIANCE_BENCHMARKS } from "@/data/sample";
import { Badge, Card, EmptyState, Gauge, ProgressBar, SearchBox } from "@/components/ui";
import { PageHeader, SampleBanner } from "@/components/Layout";
import { useToast } from "@/components/Toast";

const ACTORS = ["all", "user", "system", "llm"] as const;

export function Audit() {
  const fleet = useFleet();
  const shell = useShell();
  const toast = useToast();
  const { audit, nodes } = fleet.snapshot;
  const [search, setSearch] = useState("");
  const [actor, setActor] = useState<(typeof ACTORS)[number]>("all");
  const [busy, setBusy] = useState<string | null>(null);

  const checks = useMemo(() => nodes.flatMap((node) => node.compliance_checks ?? []), [nodes]);
  const passed = checks.filter((check) => check.status === "pass").length;
  const score = checks.length ? (passed / checks.length) * 100 : fleet.isLive ? 0 : 75;

  const benchmarks = useMemo(() => {
    if (!checks.length) return fleet.isLive ? [] : COMPLIANCE_BENCHMARKS;
    const map = new Map<string, { pass: number; total: number }>();
    checks.forEach((check) => {
      const current = map.get(check.category) ?? { pass: 0, total: 0 };
      current.total += 1;
      if (check.status === "pass") current.pass += 1;
      map.set(check.category, current);
    });
    const names: Record<string, string> = {
      Network: "Network hardening",
      Identity: "Identity & access",
      Data: "Data protection",
      Access: "Access control",
      Patching: "Patch management",
      Monitoring: "Logging & monitoring",
    };
    return [...map.entries()].map(([key, value]) => ({
      name: names[key] ?? key,
      pass: value.pass,
      total: value.total,
    }));
  }, [checks, fleet.isLive]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return audit.filter((entry) => {
      if (actor !== "all" && entry.actor_type !== actor) return false;
      if (!q) return true;
      return `${entry.action} ${entry.actor_id} ${entry.target_type} ${entry.target_id} ${entry.ip_address}`
        .toLowerCase()
        .includes(q);
    });
  }, [audit, search, actor]);

  const exportRows = async (kind: string, filename: string) => {
    if (!fleet.isLive) {
      if (kind === "audit") {
        downloadCsv(filename, filtered as unknown as Array<Record<string, unknown>>);
        toast.push("CSV exported", `${filtered.length} audit rows written from the sample data.`, "success");
      } else if (kind === "vulnerabilities") {
        downloadCsv(filename, fleet.snapshot.vulnerabilities as unknown as Array<Record<string, unknown>>);
        toast.push("CSV exported", "Sample vulnerabilities written.", "success");
      } else {
        downloadCsv(filename, nodes as unknown as Array<Record<string, unknown>>);
        toast.push("CSV exported", "Sample endpoints written.", "success");
      }
      return;
    }
    setBusy(kind);
    try {
      const { url, token } = reportUrl(kind);
      await downloadWithToken(url, filename, token);
      toast.push("Report downloaded", "The server exported CSV data.", "success");
    } catch (error) {
      toast.push("Export failed", error instanceof Error ? error.message : String(error), "error");
    } finally {
      setBusy(null);
    }
  };

  return (
    <>
      <PageHeader
        title="Audit & reports"
        subtitle="Append-only activity trail and compliance exports"
        badges={<Badge tone={fleet.isLive ? "accent" : "amber"} dot>{fleet.isLive ? "LIVE" : "SAMPLE"}</Badge>}
        actions={
          <>
            <button className="btn" onClick={() => window.print()}>
              <Printer className="h-3.5 w-3.5" /> Print / PDF
            </button>
            <button className="btn-primary" onClick={() => exportRows("audit", "openpatch-audit.csv")} disabled={busy !== null}>
              <Download className="h-3.5 w-3.5" /> Export audit CSV
            </button>
          </>
        }
      />
      <SampleBanner />

      <div className="mb-3 grid grid-cols-1 gap-3 xl:grid-cols-12">
        <Card className="xl:col-span-4" title="CIS-aligned compliance" subtitle="Live hardening checks reported by enrolled agents">
          <Gauge value={score} label="score" tone={score >= 85 ? "accent" : score >= 70 ? "amber" : "danger"} size={116} />
          <div className="mt-3 flex items-center justify-between text-[10.5px]">
            <span className="text-muted">{checks.length ? `${passed}/${checks.length} checks passing` : fleet.isLive ? "No hardening data yet" : "Sample benchmark"}</span>
            <Badge tone={score >= 85 ? "accent" : "amber"}>{Math.round(score)}%</Badge>
          </div>
          <div className="mt-2 space-y-1.5">
            {checks.slice(0, 2).map((check) => (
              <div key={`${check.node_id}-${check.check_id}`} className="flex items-center gap-1.5 text-[10px] text-muted">
                {check.status === "pass" ? (
                  <CheckCircle2 className="h-3 w-3 text-accent" />
                ) : (
                  <XCircle className="h-3 w-3 text-danger" />
                )}
                <span className="truncate">{check.title}</span>
              </div>
            ))}
          </div>
        </Card>

        <Card className="xl:col-span-8" title="Benchmark breakdown" subtitle="Where the fleet loses points">
          <div className="space-y-3">
            {benchmarks.map((benchmark) => {
              const value = benchmark.total ? (benchmark.pass / benchmark.total) * 100 : 0;
              return (
                <div key={benchmark.name}>
                  <div className="flex items-center justify-between text-[11px]">
                    <span className="text-soft">{benchmark.name}</span>
                    <span className="text-muted tabular">{benchmark.pass}/{benchmark.total} · {Math.round(value)}%</span>
                  </div>
                  <ProgressBar
                    value={value}
                    tone={value >= 85 ? "accent" : value >= 65 ? "amber" : "danger"}
                    className="mt-1"
                  />
                </div>
              );
            })}
          </div>
          <div className="mt-3 rounded-lg border border-line bg-raised/40 px-3 py-2 text-[10px] leading-relaxed text-muted">
            Scores come from the latest agent scan. A check that has not reported is not counted as a pass.
          </div>
        </Card>
      </div>

      <div className="mb-3 grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-4">
        {[
          ["Endpoints", "nodes", "nodes", "Hostname, OS, ring, patch and CVE counts", FileSpreadsheet, "accent"],
          ["Patches", "patches", "patches", "Per-endpoint patch state and exit codes", FileText, "blue"],
          ["Vulnerabilities", "vulnerabilities", "vulnerabilities", "CVE, CVSS, EPSS, KEV and fixed version", ShieldCheck, "danger"],
          ["Audit trail", "audit", "audit", "Immutable actor, action, target and IP rows", ScrollText, "violet"],
        ].map(([label, kind, filename, text, Icon, tone]) => (
          <button
            key={String(kind)}
            className="panel group p-4 text-left transition hover:border-faint/50"
            onClick={() => exportRows(String(kind), `openpatch-${String(filename)}.csv`)}
            disabled={busy !== null}
          >
            <div className="flex items-center justify-between">
              <Icon className={`h-4 w-4 ${tone === "accent" ? "text-accent" : tone === "blue" ? "text-blue" : tone === "danger" ? "text-danger" : "text-violet"}`} />
              <ArrowDownToLine className="h-3.5 w-3.5 text-faint transition group-hover:text-soft" />
            </div>
            <div className="mt-2 text-[12px] font-semibold text-ink">{label as string} CSV</div>
            <div className="mt-0.5 text-[10px] leading-relaxed text-muted">{text as string}</div>
          </button>
        ))}
      </div>

      <Card
        title="Audit trail"
        subtitle="Append-only: entries cannot be edited or deleted through the API"
        bodyClass="p-0"
        action={
          <div className="flex flex-wrap items-center gap-2">
            <SearchBox value={search} onChange={setSearch} placeholder="Search actor, action or target" className="w-56" />
            <div className="flex items-center gap-0.5 rounded-lg border border-line bg-input p-0.5">
              {ACTORS.map((value) => (
                <button
                  key={value}
                  onClick={() => setActor(value)}
                  className={`rounded-md px-2 py-1 text-[10px] font-medium capitalize ${
                    actor === value ? "bg-raised text-ink" : "text-muted hover:text-soft"
                  }`}
                >
                  {value}
                </button>
              ))}
            </div>
          </div>
        }
      >
        <div className="overflow-x-auto">
          <table className="w-full min-w-[820px]">
            <thead className="border-b border-softline bg-raised/30">
              <tr>
                <th className="table-head px-4 py-2.5">When</th>
                <th className="table-head px-4 py-2.5">Actor</th>
                <th className="table-head px-4 py-2.5">Action</th>
                <th className="table-head px-4 py-2.5">Target</th>
                <th className="table-head px-4 py-2.5">IP address</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map((entry) => (
                <tr key={entry.id} className="border-b border-softline last:border-0 hover:bg-raised/30">
                  <td className="px-4 py-2.5">
                    <div className="text-[10.5px] text-soft">{relTime(entry.created_at)}</div>
                    <div className="text-[9px] text-faint">{fmtDateTime(entry.created_at)}</div>
                  </td>
                  <td className="px-4 py-2.5">
                    <div className="text-[10.5px] text-soft">{entry.actor_id}</div>
                    <Badge tone={entry.actor_type === "system" ? "blue" : entry.actor_type === "llm" ? "violet" : "neutral"}>
                      {entry.actor_type}
                    </Badge>
                  </td>
                  <td className="px-4 py-2.5">
                    <div className="text-[11px] font-medium text-ink">{humanAction(entry.action)}</div>
                    <div className="font-mono text-[9px] text-faint">{entry.action}</div>
                  </td>
                  <td className="px-4 py-2.5">
                    <div className="text-[10.5px] text-soft">{entry.target_type}</div>
                    <div className="font-mono text-[9.5px] text-muted">{entry.target_id}</div>
                  </td>
                  <td className="px-4 py-2.5 font-mono text-[9.5px] text-muted">{entry.ip_address}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {filtered.length === 0 && (
          <div className="p-4">
            <EmptyState
              icon={<Filter className="h-4 w-4" />}
              title="No audit rows match"
              body="Clear the filters. The audit log is append-only, so entries never disappear."
              action={<button className="btn" onClick={() => { setSearch(""); setActor("all"); }}>Clear filters</button>}
            />
          </div>
        )}
        <div className="flex flex-wrap items-center gap-3 border-t border-softline px-4 py-2.5 text-[10px] text-muted">
          <span>{filtered.length} of {audit.length} entries</span>
          <span className="ml-auto">Every operator action, system job and model call is recorded.</span>
        </div>
      </Card>

      <div className="panel mt-3 flex flex-wrap items-center gap-3 p-3 text-[10px] text-muted">
        <ShieldCheck className="h-3.5 w-3.5 text-accent" />
        <span>Reports are generated from the live database, not from this browser.</span>
        <button className="btn-ghost ml-auto" onClick={() => shell.navigate("vulnerabilities")}>
          Review exposure
        </button>
      </div>
    </>
  );
}
