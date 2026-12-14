import { useMemo } from "react";
import {
  Activity,
  ArrowRight,
  CheckCircle2,
  ChevronRight,
  CloudDownload,
  Database,
  FlaskConical,
  HardDrive,
  Layers3,
  Monitor,
  ShieldAlert,
  ShieldCheck,
  TriangleAlert,
  Wifi,
  Zap,
} from "lucide-react";
import { useFleet } from "@/lib/fleet";
import { useShell } from "@/lib/shell";
import { bytes, compact, humanAction, humanStatus, pct, relTime, ringLabel, severityTone, statusTone } from "@/lib/format";
import { Badge, Card, EmptyState, KeyValue, ProgressBar, StatCard } from "@/components/ui";
import { PageHeader } from "@/components/Layout";

export function Overview() {
  const fleet = useFleet();
  const shell = useShell();
  const { nodes, totals, rings, vulnerabilities, audit, cache, feeds, certificates } = fleet.snapshot;

  const stats = useMemo(() => {
    const online = totals.online || nodes.filter((n) => n.status !== "offline").length;
    const offline = Math.max(0, nodes.length - online);
    const missing = totals.nodes ? nodes.reduce((sum, n) => sum + n.pending_patches_count, 0) : 0;
    const critical = nodes.reduce((sum, n) => sum + n.critical_vulnerabilities_count, 0);
    const kev = totals.kev_vulnerabilities;
    const checks = nodes.flatMap((n) => n.compliance_checks ?? []);
    const passed = checks.filter((c) => c.status === "pass").length;
    const compliance = checks.length ? (passed / checks.length) * 100 : 0;
    const enrolled = nodes.filter((n) => n.enrolled).length;
    const userMode = nodes.filter((n) => n.enrolled && n.agent_privilege === "user" && n.os_type !== "android").length;
    return { online, offline, missing, critical, kev, compliance, enrolled, userMode, checks: checks.length };
  }, [nodes, totals]);

  const severity = useMemo(() => {
    const counts = { critical: 0, high: 0, medium: 0, low: 0 };
    nodes.forEach((node) =>
      (node.vulnerabilities ?? []).forEach((v) => {
        const key = (v.severity as keyof typeof counts) ?? "low";
        if (key in counts) counts[key] += 1;
      }),
    );
    // The global CVE feed is reference data, not an exposure count. Only
    // findings reported by an enrolled endpoint appear here.
    return counts;
  }, [nodes]);

  const attention = useMemo(() => {
    const enrolled = [...nodes]
      .filter((n) => n.status !== "offline")
      .sort(
        (a, b) =>
          b.critical_vulnerabilities_count - a.critical_vulnerabilities_count ||
          b.pending_patches_count - a.pending_patches_count,
      );
    if (enrolled.length) return enrolled.slice(0, 5);
    // An AD-only fleet has no heartbeat yet. Pending enrollment is the thing
    // that actually needs attention, so show those instead of an empty card.
    return nodes.filter((n) => !n.enrolled).sort((a, b) => a.hostname.localeCompare(b.hostname)).slice(0, 5);
  }, [nodes]);

  // The patch pipeline self-test is a safe, checksum-verified artifact that
  // travels through the same cache, download, execute and report path as a
  // real patch. Surface the newest result so an operator can see immediately
  // whether this installation has been verified end to end.
  const pipelineTest = useMemo(() => {
    const results = nodes.flatMap((node) =>
      (node.patches ?? [])
        .filter((patch) => patch.advisory_id === "OPENPATCH-SELFTEST")
        .map((patch) => ({ node, patch })),
    );
    results.sort((a, b) =>
      String(b.patch.created_at ?? "").localeCompare(String(a.patch.created_at ?? "")),
    );
    return results[0] ?? null;
  }, [nodes]);

  const cacheUsed = bytes(totals.cache_bytes);
  const cacheCap = 536_870_912_000;
  const cachePct = Math.min(100, (totals.cache_bytes / cacheCap) * 100);

  const liveTrend = fleet.snapshot.trend ?? [];
  const hasTrend = liveTrend.length >= 2;
  const hasExposureData = hasTrend && liveTrend.some((point) => point.vulnerabilities > 0 || point.patches > 0);
  const vulnerabilitySeries = hasTrend ? liveTrend.map((point) => point.vulnerabilities) : [];
  const patchSeries = hasTrend ? liveTrend.map((point) => point.patches) : [];

  return (
    <>
      <PageHeader
        title="Fleet overview"
        subtitle="Patch posture and exposure across the managed fleet"
        badges={
          <>
            <Badge tone={nodes.length ? "accent" : "blue"} dot>
              {nodes.length ? "LIVE" : "NO CLIENTS YET"}
            </Badge>
            {pipelineTest?.patch.status === "rolled_back" && (
              <Badge tone="violet" dot>
                INSTALL + ROLLBACK VERIFIED
              </Badge>
            )}
            {pipelineTest?.patch.status === "installed" && (
              <Badge tone="violet" dot>
                INSTALL VERIFIED
              </Badge>
            )}
          </>
        }
        actions={
          <>
            <button className="btn" onClick={() => shell.navigate("deploy")}>
              <CloudDownload className="h-3.5 w-3.5" /> Deploy agent
            </button>
            <button className="btn-primary" onClick={() => shell.navigate("cache")}>
              <Zap className="h-3.5 w-3.5" /> Sync upstream
            </button>
          </>
        }
      />

      {stats.userMode > 0 && (
        <div className="mb-3 flex flex-wrap items-center gap-3 rounded-xl border border-amber/25 bg-amber/[0.06] px-4 py-3">
          <ShieldAlert className="h-4 w-4 shrink-0 text-amber" />
          <div className="min-w-0 flex-1 text-[11px] leading-relaxed text-soft">
            <span className="font-semibold text-amber">
              {stats.userMode} enrolled agent{stats.userMode === 1 ? " runs" : "s run"} without administrator rights.
            </span>{" "}
            They can inventory a host and run the safe self-test, but real OS package updates will fail.
            Reinstall with the root installer from <span className="text-soft">Deploy &amp; directory</span>.
          </div>
          <button className="btn h-8" onClick={() => shell.navigate("deploy")}>
            Open deploy
          </button>
        </div>
      )}

      {nodes.length === 0 && (
        <div className="mb-3 flex flex-col items-start gap-3 rounded-xl border border-line bg-raised/30 px-4 py-3 sm:flex-row sm:items-center">
          <div className="min-w-0 flex-1">
            <div className="text-[12.5px] font-semibold text-ink">No endpoints yet</div>
            <p className="mt-0.5 text-[11px] leading-relaxed text-muted">
              Nothing is invented or pre-filled. Install the agent on a workgroup computer, import
              computers from a directory, or add a client by hand, and its real inventory appears here.
            </p>
          </div>
          <div className="flex shrink-0 gap-2">
            <button className="btn-primary h-8" onClick={() => shell.navigate("deploy")}>
              <CloudDownload className="h-3.5 w-3.5" /> Deploy an agent
            </button>
            <button className="btn h-8" onClick={() => shell.navigate("endpoints")}>
              Open endpoints
            </button>
          </div>
        </div>
      )}

      <div className="grid grid-cols-2 gap-3 xl:grid-cols-5">
        <StatCard
          label="Known endpoints"
          value={nodes.length}
          hint={<span>{stats.enrolled} enrolled · <span className="text-amber">{nodes.length - stats.enrolled} pending</span></span>}
          icon={<Monitor className="h-4 w-4" />}
          tone="accent"
        />
        <StatCard
          label="Online now"
          value={stats.online}
          hint={<span>{stats.offline} offline</span>}
          icon={<Wifi className="h-4 w-4" />}
          tone="blue"
        />
        <StatCard
          label="Missing patches"
          value={stats.missing}
          hint={<span>Across {nodes.filter((n) => n.pending_patches_count > 0).length} endpoint{nodes.filter((n) => n.pending_patches_count > 0).length === 1 ? "" : "s"}</span>}
          icon={<ShieldCheck className="h-4 w-4" />}
          tone="amber"
        />
        <StatCard
          label="Critical findings"
          value={stats.critical}
          hint={<span className="text-danger">{stats.kev} in CISA KEV</span>}
          icon={<TriangleAlert className="h-4 w-4" />}
          tone="danger"
        />
        <StatCard
          label="CIS compliance"
          value={checksValue(stats.compliance)}
          hint={<span>{stats.checks} hardening checks scored</span>}
          icon={<CheckCircle2 className="h-4 w-4" />}
          tone="violet"
        />
      </div>

      <div className="mt-3 grid grid-cols-1 gap-3 xl:grid-cols-12">
        <Card
          title="Exposure over the last 30 days"
          subtitle="Open findings and missing patches, derived from real detection and install timestamps"
          className="xl:col-span-8"
          action={
            <div className="flex items-center gap-3 text-[10px] text-muted">
              <span className="inline-flex items-center gap-1.5">
                <span className="h-1.5 w-1.5 rounded-full bg-danger" /> Vulnerabilities
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="h-1.5 w-1.5 rounded-full bg-amber" /> Missing patches
              </span>
            </div>
          }
        >
          {hasExposureData ? (
            <ExposureChart vulnerabilities={vulnerabilitySeries} patches={patchSeries} />
          ) : (
            <div className="flex h-[190px] flex-col items-center justify-center rounded-xl border border-dashed border-softline bg-raised/20 px-6 text-center">
              <ShieldCheck className="h-6 w-6 text-faint" />
              <div className="mt-2 text-[12px] font-medium text-soft">No exposure history yet</div>
              <div className="mt-1 max-w-sm text-[10.5px] leading-relaxed text-muted">
                Findings appear after an agent reports its inventory and the local CVE feed matches a package. Pending endpoints have no scan data yet.
              </div>
            </div>
          )}
        </Card>

        <Card title="Severity mix" subtitle="Open findings reported by managed endpoints" className="xl:col-span-4">
          <div className="flex items-center gap-5">
            <Donut counts={severity} />
            <div className="min-w-0 flex-1 space-y-2.5">
              {(
                [
                  ["critical", "Critical", "bg-danger"],
                  ["high", "High", "bg-amber"],
                  ["medium", "Medium", "bg-blue"],
                  ["low", "Low", "bg-muted"],
                ] as const
              ).map(([key, label, color]) => (
                <div key={key} className="flex items-center gap-2 text-[11.5px]">
                  <span className={`h-1.5 w-1.5 rounded-full ${color}`} />
                  <span className="text-soft">{label}</span>
                  <span className="ml-auto font-medium text-ink tabular">{severity[key]}</span>
                </div>
              ))}
              <div className="border-t border-softline pt-2 text-[10.5px] text-muted">
                {stats.kev} findings are known-exploited in the wild.
              </div>
            </div>
          </div>
        </Card>

        <Card
          title="Rollout rings"
          subtitle="Staged deployment with a failure budget on every ring"
          className="xl:col-span-7"
          action={
            <button className="btn-ghost" onClick={() => shell.navigate("rings")}>
              Manage rings <ArrowRight className="h-3 w-3" />
            </button>
          }
        >
          <div className="space-y-3">
            {rings.length === 0 && (
              <EmptyState title="No rings yet" body="Rings appear after the control plane seeds its default Canary, Pilot and Production rings." />
            )}
            {rings.map((ring) => (
              <div key={ring.id} className="rounded-xl border border-softline bg-raised/30 px-3 py-2.5">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-[12.5px] font-semibold text-ink">{ring.name}</span>
                  <Badge tone={ring.state === "paused" ? "amber" : "accent"} dot>
                    {humanStatus(ring.state)}
                  </Badge>
                  <span className="text-[10.5px] text-muted">{ring.node_count} endpoints</span>
                  <span className="ml-auto text-[10.5px] text-muted">
                    {ring.within_window ? "Inside maintenance window" : "Window closed"}
                  </span>
                  <span className="w-10 text-right text-[11px] font-medium text-ink tabular">
                    {Math.round(ring.progress)}%
                  </span>
                </div>
                <ProgressBar
                  value={ring.progress}
                  tone={ring.state === "paused" ? "amber" : ring.failures > 0 ? "blue" : "accent"}
                  className="mt-2"
                />
                <div className="mt-1.5 flex flex-wrap gap-x-4 gap-y-1 text-[10px] text-muted">
                  <span>{ring.completed_patches}/{ring.total_patches} patches installed</span>
                  <span className={ring.failures > 0 ? "text-amber" : ""}>{ring.failures} failure{ring.failures === 1 ? "" : "s"}</span>
                  <span>Failure budget {ring.max_failure_percent_threshold}%</span>
                </div>
              </div>
            ))}
          </div>
        </Card>

        <Card
          title="Needs attention"
          subtitle="Endpoints with the highest exposure first"
          className="xl:col-span-5"
          action={
            <button className="btn-ghost" onClick={() => shell.navigate("endpoints")}>
              All endpoints <ChevronRight className="h-3 w-3" />
            </button>
          }
        >
          <div className="divide-y divide-softline">
            {attention.map((node) => (
              <button
                key={node.id}
                className="flex w-full items-center gap-3 py-2.5 text-left transition first:pt-0 last:pb-0 hover:opacity-80"
                onClick={() => shell.openNode(node.id)}
              >
                <span
                  className={`flex h-7 w-7 shrink-0 items-center justify-center rounded-lg ${
                    node.critical_vulnerabilities_count > 0 ? "bg-danger/10 text-danger" : "bg-raised text-muted"
                  }`}
                >
                  <Monitor className="h-3.5 w-3.5" />
                </span>
                <span className="min-w-0 flex-1">
                  <span className="block truncate text-[12px] font-medium text-ink">{node.hostname}</span>
                  <span className="block truncate text-[10px] text-muted">
                    {node.os_version} · {ringLabel(rings, node.ring_id)}
                  </span>
                </span>
                <span className="shrink-0 text-right">
                  {node.enrolled ? (
                    <>
                      <span className="block text-[11px] font-semibold text-danger tabular">
                        {node.critical_vulnerabilities_count} critical
                      </span>
                      <span className="block text-[10px] text-muted">{node.pending_patches_count} patches</span>
                    </>
                  ) : (
                    <>
                      <span className="block text-[11px] font-semibold text-amber">Agent not installed</span>
                      <span className="block text-[10px] text-muted">Pending enrollment</span>
                    </>
                  )}
                </span>
              </button>
            ))}
            {attention.length === 0 && <div className="py-6 text-center text-[11.5px] text-muted">No endpoints reporting.</div>}
          </div>
        </Card>

        <Card
          title="Recent activity"
          subtitle="The audit trail records every operator and system action"
          className="xl:col-span-7"
          action={
            <button className="btn-ghost" onClick={() => shell.navigate("audit")}>
              Audit log <ArrowRight className="h-3 w-3" />
            </button>
          }
        >
          <div className="divide-y divide-softline">
            {audit.slice(0, 5).map((entry) => (
              <div key={entry.id} className="flex items-start gap-3 py-2.5 first:pt-0 last:pb-0">
                <span className="mt-0.5 flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-raised text-muted">
                  <Activity className="h-3 w-3" />
                </span>
                <div className="min-w-0 flex-1">
                  <div className="truncate text-[11.5px] text-soft">
                    <span className="font-medium text-ink">{humanAction(entry.action)}</span>{" "}
                    <span className="text-muted">on {entry.target_type}</span>{" "}
                    <span className="font-mono text-[10.5px] text-soft">{entry.target_id}</span>
                  </div>
                  <div className="mt-0.5 text-[10px] text-muted">
                    {entry.actor_id} · {relTime(entry.created_at)}
                  </div>
                </div>
                <Badge tone={entry.actor_type === "system" ? "blue" : entry.actor_type === "llm" ? "violet" : "neutral"}>
                  {entry.actor_type}
                </Badge>
              </div>
            ))}
            {audit.length === 0 && <div className="py-6 text-center text-[11.5px] text-muted">No audit entries yet.</div>}
          </div>
        </Card>

        <div className="space-y-3 xl:col-span-5">
          <Card
            title="Patch pipeline check"
            subtitle="Safe install and rollback through the real agent path"
            action={
              pipelineTest ? (
                <Badge tone={statusTone(pipelineTest.patch.status)}>{humanStatus(pipelineTest.patch.status)}</Badge>
              ) : (
                <Badge tone="neutral">NOT RUN</Badge>
              )
            }
          >
            {pipelineTest ? (
              <>
                <div className="flex flex-wrap items-center gap-2">
                  <span className="flex h-7 w-7 items-center justify-center rounded-lg bg-violet/10 text-violet">
                    <FlaskConical className="h-3.5 w-3.5" />
                  </span>
                  <div className="min-w-0 flex-1">
                    <div className="truncate text-[12px] font-medium text-ink">{pipelineTest.node.hostname}</div>
                    <div className="text-[10px] text-muted">
                      {pipelineTest.node.os_version || pipelineTest.node.os_type} · {relTime(pipelineTest.patch.updated_at ?? pipelineTest.patch.created_at)}
                    </div>
                  </div>
                  {pipelineTest.patch.exit_code !== null && pipelineTest.patch.exit_code !== undefined && (
                    <span className="rounded-full bg-raised px-2 py-0.5 font-mono text-[9.5px] text-muted">
                      exit {pipelineTest.patch.exit_code}
                    </span>
                  )}
                </div>
                <p className="mt-2 text-[10.5px] leading-relaxed text-muted">
                  The agent downloaded the checksum-verified test artifact, ran it and reported a real exit code.
                  {pipelineTest.patch.status === "rolled_back"
                    ? " Rollback then removed the marker, so install and rollback are both confirmed."
                    : pipelineTest.patch.status === "installed"
                      ? " It is installed; run the rollback test to confirm the reverse path."
                      : " Open the endpoint to follow the remaining steps."}
                </p>
                <div className="mt-2.5 flex flex-wrap items-center gap-2">
                  <button className="btn h-8" onClick={() => shell.openNode(pipelineTest.node.id)}>
                    <FlaskConical className="h-3.5 w-3.5" /> Open verification
                  </button>
                  <span className="text-[9.5px] text-faint">No system package is changed</span>
                </div>
              </>
            ) : (
              <div className="rounded-lg border border-dashed border-softline bg-raised/20 px-3 py-3 text-[10.5px] leading-relaxed text-muted">
                No verification has run yet. Open an online endpoint, choose <span className="text-soft">Missing patches</span>,
                then run the install and rollback tests. The agent exercises the real cache, download, execute and
                report path without changing a system package.
              </div>
            )}
          </Card>

          <Card
            title="Local patch cache"
            subtitle={`${cache.length} binaries held on this server`}
            action={
              <span className="text-[11px] font-medium text-ink tabular">{cacheUsed}</span>
            }
          >
            <ProgressBar value={cachePct} tone={cachePct > 80 ? "amber" : "accent"} className="h-2" />
            <div className="mt-1.5 flex items-center justify-between text-[10px] text-muted">
              <span>{pct(cachePct, 0)} of 500 GB configured</span>
              <span>LRU eviction at 90%</span>
            </div>
            <div className="mt-3 grid grid-cols-3 gap-2">
              {[
                ["Windows", cache.filter((c) => c.os_type === "windows").length, "text-blue"],
                ["Linux", cache.filter((c) => c.os_type === "linux").length, "text-amber"],
                ["macOS", cache.filter((c) => c.os_type === "macos").length, "text-violet"],
              ].map(([label, count, color]) => (
                <div key={String(label)} className="rounded-lg border border-softline bg-raised/40 px-2.5 py-2">
                  <div className="text-[9.5px] uppercase tracking-wider text-muted">{label}</div>
                  <div className={`mt-0.5 text-[15px] font-semibold ${color}`}>{count}</div>
                </div>
              ))}
            </div>
          </Card>

          <Card title="Upstream feeds" subtitle="Only the server needs internet access" bodyClass="p-0">
            <div className="divide-y divide-softline">
              {feeds.map((feed) => (
                <div key={feed.feed} className="flex items-center gap-2 px-4 py-2.5">
                  <span
                    className={`h-1.5 w-1.5 rounded-full ${
                      feed.status === "ok" ? "bg-accent" : feed.status === "failed" ? "bg-danger" : "bg-amber"
                    }`}
                  />
                  <span className="text-[11.5px] text-soft">{feed.feed}</span>
                  <span className="ml-auto text-[10.5px] text-muted tabular">
                    {compact(feed.records)} records
                  </span>
                </div>
              ))}
              {feeds.length === 0 && <div className="px-4 py-5 text-center text-[11px] text-muted">No feed state reported.</div>}
            </div>
          </Card>
        </div>

        <Card
          className="xl:col-span-12"
          title="Discovered is not the same as managed"
          subtitle="An AD computer known to the server is not patched until its agent enrolls"
          action={<Badge tone="blue">EXPLAINED</Badge>}
        >
          <div className="flex flex-wrap items-center gap-x-8 gap-y-4">
            <div className="min-w-[220px] flex-1">
              <KeyValue
                columns={3}
                items={[
                  { label: "Known computers", value: nodes.length },
                  { label: "Enrolled agents", value: nodes.filter((n) => n.enrolled).length },
                  { label: "Pending enrollment", value: nodes.filter((n) => !n.enrolled).length },
                  { label: "Online (recent heartbeat)", value: stats.online },
                  { label: "Offline", value: stats.offline },
                  { label: "Certificates", value: certificates.length },
                ]}
              />
            </div>
            <div className="max-w-md text-[11px] leading-relaxed text-muted">
              A powered-on LAN computer can still be offline here until the agent is installed and its
              first heartbeat arrives. Deploy the agent from the deploy view, then watch the row move
              from <span className="text-amber">pending</span> to <span className="text-accent">managed</span>.
            </div>
          </div>
          <div className="mt-3 flex flex-wrap gap-2">
            <button className="btn-primary h-8" onClick={() => shell.navigate("deploy")}>
              <RocketIcon /> Open deploy
            </button>
            <button className="btn h-8" onClick={() => shell.navigate("endpoints")}>
              Review endpoints
            </button>
            <span className="inline-flex items-center gap-1.5 rounded-full bg-raised px-2.5 text-[10px] text-muted">
              <Database className="h-3 w-3" /> {vulnerabilities.length} CVE records in the local feed
            </span>
            <span className="inline-flex items-center gap-1.5 rounded-full bg-raised px-2.5 text-[10px] text-muted">
              <HardDrive className="h-3 w-3" /> {bytes(totals.cache_bytes)} cached
            </span>
          </div>
        </Card>
      </div>
    </>
  );
}

function checksValue(value: number): string {
  return `${Math.round(value)}%`;
}

function RocketIcon() {
  return <Layers3 className="h-3.5 w-3.5" />;
}

function Donut({ counts }: { counts: { critical: number; high: number; medium: number; low: number } }) {
  const findings = counts.critical + counts.high + counts.medium + counts.low;
  const total = findings || 1;
  const radius = 34;
  const circumference = 2 * Math.PI * radius;
  const segments = [
    { value: counts.critical, color: "rgb(var(--danger))" },
    { value: counts.high, color: "rgb(var(--amber))" },
    { value: counts.medium, color: "rgb(var(--blue))" },
    { value: counts.low, color: "rgb(var(--muted))" },
  ];
  let offset = 0;
  return (
    <div className="relative h-[92px] w-[92px] shrink-0">
      <svg viewBox="0 0 92 92" className="h-full w-full -rotate-90">
        <circle cx="46" cy="46" r={radius} fill="none" stroke="rgb(var(--line))" strokeWidth="10" />
        {segments.map((segment, index) => {
          const length = (segment.value / total) * circumference;
          const dash = `${Math.max(0, length - 2)} ${circumference}`;
          const el = (
            <circle
              key={index}
              cx="46"
              cy="46"
              r={radius}
              fill="none"
              stroke={segment.color}
              strokeWidth="10"
              strokeLinecap="round"
              strokeDasharray={dash}
              strokeDashoffset={-offset}
            />
          );
          offset += length;
          return el;
        })}
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <span className="text-[19px] font-semibold leading-none text-ink tabular">{findings}</span>
        <span className="mt-0.5 max-w-[72px] text-center text-[8px] uppercase leading-tight tracking-wider text-muted">findings</span>
      </div>
    </div>
  );
}

function ExposureChart({ vulnerabilities, patches }: { vulnerabilities: number[]; patches: number[] }) {
  const width = 720;
  const height = 190;
  const pad = { top: 12, right: 8, bottom: 22, left: 30 };
  const all = [...vulnerabilities, ...patches];
  const max = Math.max(1, ...all) * 1.08;
  const step = (width - pad.left - pad.right) / (vulnerabilities.length - 1);
  const y = (value: number) => pad.top + (height - pad.top - pad.bottom) * (1 - value / max);
  const line = (values: number[]) =>
    values.map((value, index) => `${pad.left + index * step},${y(value)}`).join(" ");
  const area = `${pad.left},${height - pad.bottom} ${line(vulnerabilities)} ${width - pad.right},${height - pad.bottom}`;
  const grid = [0, 1, 2, 3].map((i) => pad.top + ((height - pad.top - pad.bottom) / 3) * i);
  const labels = ["30d ago", "20d", "10d", "today"];
  return (
    <div className="w-full">
      <svg viewBox={`0 0 ${width} ${height}`} className="h-[190px] w-full" role="img" aria-label="Exposure trend over 30 days">
        <defs>
          <linearGradient id="vuln-area" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="rgb(var(--danger))" stopOpacity="0.20" />
            <stop offset="100%" stopColor="rgb(var(--danger))" stopOpacity="0" />
          </linearGradient>
        </defs>
        {grid.map((gy, index) => (
          <g key={index}>
            <line x1={pad.left} x2={width - pad.right} y1={gy} y2={gy} stroke="rgb(var(--softline))" strokeWidth="1" />
            <text x={pad.left - 6} y={gy + 3} textAnchor="end" fontSize="8" fill="rgb(var(--faint))">
              {Math.round(max - (max / 3) * index)}
            </text>
          </g>
        ))}
        <polygon points={area} fill="url(#vuln-area)" />
        <polyline points={line(patches)} fill="none" stroke="rgb(var(--amber))" strokeWidth="1.6" strokeLinecap="round" strokeDasharray="4 3" opacity="0.9" />
        <polyline points={line(vulnerabilities)} fill="none" stroke="rgb(var(--danger))" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
        {labels.map((label, index) => (
          <text
            key={label}
            x={pad.left + ((width - pad.left - pad.right) / 3) * index}
            y={height - 6}
            textAnchor={index === 0 ? "start" : index === 3 ? "end" : "middle"}
            fontSize="8.5"
            fill="rgb(var(--faint))"
          >
            {label}
          </text>
        ))}
      </svg>
    </div>
  );
}
