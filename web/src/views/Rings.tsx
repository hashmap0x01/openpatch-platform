import { useMemo, useState } from "react";
import {
  BookOpen,
  CalendarClock,
  ChevronRight,
  CirclePause,
  History,
  Layers3,
  Loader2,
  Pencil,
  Play,
  Plus,
  RefreshCw,
  RotateCcw,
  ShieldCheck,
  Timer,
  TriangleAlert,
  Zap,
} from "lucide-react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useFleet } from "@/lib/fleet";
import { useShell } from "@/lib/shell";
import { browserTimezone, createRing, createRingProbe, deleteRingProbe, listRingProbes, loadRingActivity, patchAction, ringAction, updateRing } from "@/lib/api";
import {
  cronDescription,
  humanStatus,
  rebootPolicyLabel,
  relTime,
  ringLabel,
  statusTone,
} from "@/lib/format";
import type { HealthProbe, Ring } from "@/lib/types";
import { Badge, Card, EmptyState, Modal, ProgressBar, toneBg } from "@/components/ui";
import { PageHeader, usePermission } from "@/components/Layout";
import { useToast } from "@/components/Toast";

function windowLabel(ring: Ring): string {
  if (ring.within_window) return "Open now";
  if (!ring.next_window) return "No next opening";
  try {
    return new Date(ring.next_window).toLocaleString(undefined, {
      weekday: "short",
      hour: "2-digit",
      minute: "2-digit",
      timeZone: ring.timezone || undefined,
    });
  } catch {
    return relTime(ring.next_window);
  }
}

function taskWhen(iso?: string | null): string {
  if (!iso) return "—";
  const at = new Date(iso);
  if (Number.isNaN(at.getTime())) return "—";
  if (at.getTime() > Date.now() + 60_000) {
    return `from ${at.toLocaleString(undefined, {
      weekday: "short",
      hour: "2-digit",
      minute: "2-digit",
    })}`;
  }
  return relTime(iso);
}

function taskKind(kind: string): string {
  switch (kind) {
    case "INSTALL_PATCH":
      return "Install";
    case "ROLLBACK_PATCH":
      return "Rollback";
    case "DOWNLOAD_PATCH":
      return "Download";
    case "UPDATE_AGENT":
      return "Agent update";
    case "REBOOT":
      return "Reboot";
    default:
      return kind.replace(/_/g, " ").toLowerCase();
  }
}

function firstLine(text?: string): string {
  return (text ?? "").split(/\r?\n/).find((line) => line.trim().length > 0) ?? "";
}

function failureReason(task: { kind: string; output?: string; exit_code?: number | null; package_name?: string; advisory_id?: string }): string {
  const out = (task.output || "").trim();
  const lower = out.toLowerCase();
  if (task.kind === "REBOOT" && lower.includes("unknown task kind")) {
    return "Old agent/handler mismatch: queued reboot task type not supported on this node. Update the agent or ignore this historical task.";
  }
  if (lower.includes("download failed") && lower.includes("404")) {
    return "Patch file could not be downloaded (404). Re-cache the artifact or ignore if it was a test/obsolete patch.";
  }
  if (lower.includes("install_failed_invalid_apk") || lower.includes("inconsistent with")) {
    return "APK package mismatch. Upload the correct APK for this package and retry.";
  }
  if (lower.includes("not allowed to install apps")) {
    return "Android permission missing: allow installs for OpenPatch Agent on the device, then retry.";
  }
  if (task.exit_code === 0 && out) {
    return "Command exited 0 but verification failed (package version/source mismatch). Check package source/mirror, then retry.";
  }
  if (out) return firstLine(out);
  return "Failed with no output. Open endpoint details for logs.";
}

export function Rings() {
  const fleet = useFleet();
  const canWrite = usePermission("rings:write");
  const shell = useShell();
  const toast = useToast();
  const queryClient = useQueryClient();
  const { rings } = fleet.snapshot;
  const [busy, setBusy] = useState<string | null>(null);
  const [taskBusy, setTaskBusy] = useState<string | null>(null);
  const [editing, setEditing] = useState<Ring | "new" | null>(null);
  const [saving, setSaving] = useState(false);
  const [filter, setFilter] = useState<"all" | "active" | "errors">("all");
  const [activityPage, setActivityPage] = useState(0);
  const ACTIVITY_PAGE_SIZE = 15;
  const [form, setForm] = useState({
    name: "",
    priority_order: 1,
    auto_approve_severity: "critical",
    maintenance_window_cron: "0 2 * * 6",
    timezone: browserTimezone(),
    max_failure_percent_threshold: 8,
    reboot_policy: "prompt_user_deferrable",
    require_second_approval: false,
    require_change_ticket: false,
    reboot_window_cron: "",
    reboot_sla_hours: 24,
    transactional: false,
    auto_rollback: false,
  });
  const [probes, setProbes] = useState<HealthProbe[]>([]);
  const [probeDraft, setProbeDraft] = useState({ name: "", kind: "systemd-active" as HealthProbe["kind"], target: "", expected: "", timeout_seconds: 10, retries: 0 });
  const [probeBusy, setProbeBusy] = useState(false);

  const activityQuery = useQuery({
    queryKey: ["ring-activity"],
    queryFn: () => loadRingActivity(80),
    refetchInterval: 5_000,
    staleTime: 0,
    retry: false,
  });
  const activity = activityQuery.data?.activity ?? [];
  const summary = activityQuery.data?.summary;
  const failedTasks = activity.filter((task) => task.status === "failed");
  const activeTasks = activity.filter((task) => task.status === "pending" || task.status === "running");
  const shownTasks = filter === "errors" ? failedTasks : filter === "active" ? activeTasks : activity;
  const activityPageCount = Math.max(1, Math.ceil(shownTasks.length / ACTIVITY_PAGE_SIZE));
  const safeActivityPage = Math.min(activityPage, activityPageCount - 1);
  const pagedTasks = shownTasks.slice(safeActivityPage * ACTIVITY_PAGE_SIZE, safeActivityPage * ACTIVITY_PAGE_SIZE + ACTIVITY_PAGE_SIZE);

  const openNew = () => {
    setForm({
      name: "",
      priority_order: rings.length + 1,
      auto_approve_severity: "critical",
      maintenance_window_cron: "0 2 * * 6",
      timezone: browserTimezone(),
      max_failure_percent_threshold: 8,
      reboot_policy: "prompt_user_deferrable",
      require_second_approval: false,
      require_change_ticket: false,
      reboot_window_cron: "",
      reboot_sla_hours: 24,
      transactional: false,
      auto_rollback: false,
    });
    setProbes([]);
    setEditing("new");
  };

  const openEdit = (ring: Ring) => {
    setForm({
      name: ring.name,
      priority_order: ring.priority_order,
      auto_approve_severity: ring.auto_approve_severity,
      maintenance_window_cron: ring.maintenance_window_cron,
      timezone: ring.timezone || browserTimezone(),
      max_failure_percent_threshold: ring.max_failure_percent_threshold,
      reboot_policy: ring.reboot_policy,
      require_second_approval: Boolean(ring.require_second_approval),
      require_change_ticket: Boolean(ring.require_change_ticket),
      reboot_window_cron: ring.reboot_window_cron || "",
      reboot_sla_hours: ring.reboot_sla_hours || 24,
      transactional: Boolean(ring.transactional),
      auto_rollback: Boolean(ring.auto_rollback),
    });
    setEditing(ring);
    setProbes([]);
    void listRingProbes(ring.id).then((res) => setProbes(res.probes)).catch(() => setProbes([]));
  };

  const submit = async () => {
    if (!form.name.trim()) {
      toast.push("Name required", "Give the ring a short, unique display name.", "error");
      return;
    }
    setSaving(true);
    try {
      if (editing === "new") await createRing(form);
      else if (editing) await updateRing(editing.id, form);
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ["fleet"] }),
        queryClient.invalidateQueries({ queryKey: ["ring-activity"] }),
      ]);
      toast.push(
        editing === "new" ? "Ring created" : "Ring updated",
        `${form.name} runs ${form.maintenance_window_cron} in ${form.timezone}. Queued installs were re-timed to the new window.`,
        "success",
      );
      setEditing(null);
    } catch (error) {
      toast.push("Could not save ring", error instanceof Error ? error.message : String(error), "error");
    } finally {
      setSaving(false);
    }
  };

  const addProbe = async () => {
    if (editing === "new" || editing === null) return;
    setProbeBusy(true);
    try {
      const res = await createRingProbe(editing.id, { ...probeDraft, enabled: true });
      setProbes((current) => [...current, res.probe]);
      setProbeDraft({ ...probeDraft, name: "", target: "", expected: "" });
      toast.push("Health probe added", `${res.probe.name} will run after each patch in this ring.`, "success");
    } catch (error) {
      toast.push("Could not add probe", error instanceof Error ? error.message : String(error), "error");
    } finally {
      setProbeBusy(false);
    }
  };

  const removeProbe = async (probe: HealthProbe) => {
    if (editing === "new" || editing === null) return;
    setProbeBusy(true);
    try {
      await deleteRingProbe(editing.id, probe.id);
      setProbes((current) => current.filter((item) => item.id !== probe.id));
    } catch (error) {
      toast.push("Could not remove probe", error instanceof Error ? error.message : String(error), "error");
    } finally {
      setProbeBusy(false);
    }
  };

  const openFailedTask = (nodeId: string) => {
    if (!nodeId) return;
    shell.openNode(nodeId);
  };

  const ignoreFailedPatch = async (task: { node_id: string; patch_id?: string; id: string; package_name: string }) => {
    if (!task.node_id || !task.patch_id) {
      toast.push("Cannot ignore", "This task has no patch record to ignore.", "error");
      return;
    }
    setTaskBusy(task.id);
    try {
      await patchAction(task.node_id, "ignore", { patchId: task.patch_id });
      await Promise.all([activityQuery.refetch(), fleet.refresh()]);
      toast.push("Marked ignored", `${task.package_name || "Patch"} was marked ignored and removed from failed rollout counts.`, "success");
    } catch (error) {
      toast.push("Ignore failed", error instanceof Error ? error.message : String(error), "error");
    } finally {
      setTaskBusy(null);
    }
  };

  const act = async (ring: Ring, action: "pause" | "resume" | "retry" | "rollback", runNow = false) => {
    setBusy(`${ring.id}:${action}`);
    try {
      const outcome = (await ringAction(ring.id, action, { runNow })) as {
        reason?: string;
        updated?: number;
        state?: string;
      };
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ["fleet"] }),
        queryClient.invalidateQueries({ queryKey: ["ring-activity"] }),
      ]);
      const verb = action === "retry" ? "retried" : `${action}d`;
      toast.push(
        `${ring.name} ${verb}`,
        outcome.reason ?? `${ring.name} accepted the ${action} request.`,
        "success",
      );
    } catch (error) {
      toast.push(`Could not ${action} ${ring.name}`, error instanceof Error ? error.message : String(error), "error");
    } finally {
      setBusy(null);
    }
  };

  const windows = useMemo(() => ringWindows(rings), [rings]);
  const totalFailures = summary?.failed ?? rings.reduce((sum, ring) => sum + ring.failed_tasks, 0);
  const totalQueued = summary?.pending ?? rings.reduce((sum, ring) => sum + ring.pending_tasks, 0);
  const totalRunning = summary?.running ?? rings.reduce((sum, ring) => sum + ring.running_tasks, 0);
  const liveRings = rings.filter((ring) => ring.state === "in_progress").length;

  return (
    <>
      <PageHeader
        title="Patch rings"
        subtitle="Staged rollouts, live task activity, maintenance windows and errors"
        badges={
          <Badge tone={totalFailures ? "amber" : rings.length ? "accent" : "blue"} dot>
            {liveRings ? `${liveRings} LIVE ROLLOUT${liveRings === 1 ? "" : "S"}` : rings.length ? "LIVE" : "NO RINGS YET"}
          </Badge>
        }
        actions={
          <>
            <button className="btn" onClick={() => shell.navigate("deploy")}>
              <ShieldCheck className="h-3.5 w-3.5" /> Rollout settings
            </button>
            {canWrite && <button className="btn-primary" onClick={openNew}>
              <Plus className="h-3.5 w-3.5" /> New ring
            </button>}
          </>
        }
      />

      <div className="mb-3 flex flex-wrap items-center gap-3 rounded-xl border border-line bg-raised/30 px-4 py-2.5">
        <BookOpen className="h-4 w-4 shrink-0 text-blue" />
        <p className="min-w-0 flex-1 text-[10.5px] leading-relaxed text-muted">
          <span className="font-semibold text-ink">Canary → Pilot → Production.</span> New endpoints enroll in
          Canary. Approving and pushing in one ring does not install anything in the next: move endpoints
          forward, then approve and push there. A completed ring stays quiet until new work is queued.
        </p>
        <button className="btn h-8 shrink-0" onClick={() => shell.navigate("guide")}>
          Read the runbook <ChevronRight className="h-3 w-3" />
        </button>
      </div>

      <div className="mb-3 grid grid-cols-2 gap-3 md:grid-cols-4">
        {[
          { label: "Live rollouts", value: liveRings, tone: "text-accent", hint: "Rings in progress" },
          { label: "Queued tasks", value: totalQueued, tone: "text-blue", hint: "Waiting for a window or agent" },
          { label: "Running now", value: totalRunning, tone: "text-accent", hint: "Claimed by an agent" },
          { label: "Task errors", value: totalFailures, tone: totalFailures ? "text-danger" : "text-soft", hint: "Failed installs with output below" },
        ].map((item) => (
          <div key={item.label} className="panel px-3.5 py-3">
            <div className="text-[10px] uppercase tracking-wide text-muted">{item.label}</div>
            <div className={`mt-1 text-[22px] font-semibold leading-none tabular ${item.tone}`}>{item.value}</div>
            <div className="mt-1 text-[9.5px] text-faint">{item.hint}</div>
          </div>
        ))}
      </div>

      {rings.length === 0 ? (
        <EmptyState
          title="No rollout rings"
          body="The control plane seeds Canary, Pilot and Production rings on first start. Refresh if they are missing."
          action={<button className="btn-primary" onClick={() => fleet.refresh()}>Refresh rings</button>}
        />
      ) : (
        <div className="grid grid-cols-1 items-stretch gap-3 lg:grid-cols-3">
          {rings.map((ring, index) => {
            const tone = index === 0 ? "violet" : index === 1 ? "blue" : "accent";
            const paused = ring.state === "paused";
            const live = ring.state === "in_progress";
            const canStart = ring.state === "scheduled" || ring.state === "rolled_back";
            const startAction = ring.state === "rolled_back" ? "retry" : "resume";
            return (
              <div key={ring.id} className="panel relative flex h-full flex-col overflow-hidden p-4">
                <div className={`absolute inset-x-0 top-0 h-0.5 ${toneBg[tone]} opacity-80`} />
                <div className="flex items-start justify-between gap-2">
                  <div>
                    <div className="flex items-center gap-2">
                      <span className={`flex h-8 w-8 items-center justify-center rounded-lg ${tone === "violet" ? "bg-violet/10 text-violet" : tone === "blue" ? "bg-blue/10 text-blue" : "bg-accent/10 text-accent"}`}>
                        <Layers3 className="h-4 w-4" />
                      </span>
                      <div>
                        <div className="text-[14px] font-semibold text-ink">{ring.name}</div>
                        <div className="text-[10px] text-muted">Priority {ring.priority_order} · {ring.node_count} endpoints</div>
                      </div>
                    </div>
                  </div>
                  <div className="flex items-center gap-1">
                    <Badge tone={paused ? "amber" : live ? "accent" : "neutral"} dot>{humanStatus(ring.state)}</Badge>
                    <button className="btn-ghost h-6 w-6 p-0" onClick={() => openEdit(ring)} title="Edit this ring" aria-label={`Edit ${ring.name}`}>
                      <Pencil className="h-3 w-3" />
                    </button>
                  </div>
                </div>

                {live && (
                  <div className="mt-3 flex items-center gap-2 rounded-lg border border-accent/20 bg-accent/[0.04] px-2.5 py-1.5 text-[10px] text-accent">
                    <span className="relative flex h-1.5 w-1.5">
                      <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-accent opacity-60" />
                      <span className="relative inline-flex h-1.5 w-1.5 rounded-full bg-accent" />
                    </span>
                    Live rollout{ring.started_at ? ` · started ${relTime(ring.started_at)}` : ""}
                  </div>
                )}

                <div className="mt-4 flex items-end justify-between">
                  <div>
                    <div className="text-[26px] font-semibold leading-none text-ink tabular">{Math.round(ring.progress)}%</div>
                    <div className="mt-1 text-[10px] text-muted">{ring.completed_patches} of {ring.total_patches} patches installed</div>
                  </div>
                  <div className="text-right text-[10px] text-muted">
                    <button className={ring.failed_tasks > 0 ? "text-danger hover:underline" : ""} onClick={() => { setFilter("errors"); setActivityPage(0); }} title="Show failed tasks">{ring.failed_tasks} failed task{ring.failed_tasks === 1 ? "" : "s"}</button>
                    <div>{ring.max_failure_percent_threshold}% budget</div>
                  </div>
                </div>
                <ProgressBar
                  value={ring.progress}
                  tone={paused ? "amber" : totalFailures && ring.failed_tasks ? "danger" : "accent"}
                  className="mt-2 h-2"
                />

                <div className="mt-3 grid grid-cols-4 gap-1 rounded-lg border border-line bg-raised/30 p-1.5 text-center">
                  {[
                    ["Queued", ring.pending_tasks, "text-blue"],
                    ["Running", ring.running_tasks, "text-accent"],
                    ["Done", ring.succeeded_tasks, "text-soft"],
                    ["Failed", ring.failed_tasks, ring.failed_tasks ? "text-danger" : "text-soft"],
                  ].map(([label, value, color]) => (
                    <div key={String(label)}>
                      <div className={`text-[13px] font-semibold leading-none tabular ${color}`}>{value}</div>
                      <div className="mt-1 text-[8.5px] uppercase tracking-wide text-faint">{label}</div>
                    </div>
                  ))}
                </div>

                <dl className="mt-3 space-y-2 border-t border-softline pt-3 text-[10.5px]">
                  <div className="flex items-center justify-between gap-2">
                    <dt className="inline-flex items-center gap-1.5 text-muted"><CalendarClock className="h-3 w-3" /> Window</dt>
                    <dd className="text-right text-soft">{cronDescription(ring.maintenance_window_cron)} <span className="text-faint">· {ring.timezone}</span></dd>
                  </div>
                  <div className="flex items-center justify-between gap-2">
                    <dt className="inline-flex items-center gap-1.5 text-muted"><Zap className="h-3 w-3" /> Auto-approve</dt>
                    <dd className="text-soft">At or above {ring.auto_approve_severity}</dd>
                  </div>
                  <div className="flex items-start justify-between gap-2">
                    <dt className="inline-flex items-center gap-1.5 text-muted"><RotateCcw className="h-3 w-3" /> Reboot</dt>
                    <dd className="max-w-[62%] text-right text-soft">{rebootPolicyLabel(ring.reboot_policy)} · SLA {ring.reboot_sla_hours || 24}h{ring.reboot_window_cron ? ` · window ${ring.reboot_window_cron}` : ""}</dd>
                  </div>
                  {(ring.require_second_approval || ring.require_change_ticket) && (
                    <div className="flex items-start justify-between gap-2">
                      <dt className="inline-flex items-center gap-1.5 text-muted"><ShieldCheck className="h-3 w-3" /> Change control</dt>
                      <dd className="max-w-[62%] text-right text-soft">
                        {[ring.require_second_approval ? "Four-eyes approval" : "", ring.require_change_ticket ? "Ticket required" : ""].filter(Boolean).join(" · ")}
                      </dd>
                    </div>
                  )}
                  <div className="flex items-center justify-between gap-2">
                    <dt className="inline-flex items-center gap-1.5 text-muted"><Timer className="h-3 w-3" /> Next window</dt>
                    <dd className="text-soft">{windowLabel(ring)}</dd>
                  </div>
                </dl>

                {paused && ring.pause_reason && (
                  <div className="mt-3 flex items-start gap-2 rounded-lg border border-amber/25 bg-amber/[0.05] px-2.5 py-2 text-[10px] leading-relaxed text-amber">
                    <TriangleAlert className="mt-0.5 h-3 w-3 shrink-0" />
                    {ring.pause_reason}
                  </div>
                )}

                {ring.last_error && (
                  <details className="mt-2 rounded-lg border border-danger/25 bg-danger/[0.04] px-2.5 py-2 text-[10px] leading-relaxed text-danger">
                    <summary className="cursor-pointer list-none">
                      <span className="inline-flex items-center gap-1.5">
                        <TriangleAlert className="h-3 w-3" />
                        {ring.failed_tasks} failed task{ring.failed_tasks === 1 ? "" : "s"}
                        {ring.last_error_at ? ` · last ${relTime(ring.last_error_at)}` : ""}
                      </span>
                    </summary>
                    <pre className="mt-2 max-h-28 overflow-auto whitespace-pre-wrap break-words font-mono text-[9.5px] text-danger/90">{ring.last_error}</pre>
                  </details>
                )}

                <div className="mt-auto flex gap-2 pt-4">
                  {paused ? (
                    canWrite ? (
                      <>
                        <button className="btn-primary h-8 flex-1" onClick={() => act(ring, "resume")} disabled={busy !== null}>
                          {busy === `${ring.id}:resume` ? <Loader2 className="h-3 w-3 animate-spin" /> : <Play className="h-3 w-3" />}
                          Resume
                        </button>
                        <button
                          className="btn h-8"
                          onClick={() => act(ring, "resume", true)}
                          disabled={busy !== null}
                          title="Resume and release queued tasks immediately, overriding the maintenance window"
                        >
                          <Zap className="h-3 w-3" /> Run now
                        </button>
                      </>
                    ) : null
                  ) : live ? (
                    canWrite ? (
                      <button className="btn h-8 flex-1" onClick={() => act(ring, "pause")} disabled={busy !== null}>
                        {busy === `${ring.id}:pause` ? <Loader2 className="h-3 w-3 animate-spin" /> : <CirclePause className="h-3 w-3" />}
                        Pause
                      </button>
                    ) : null
                  ) : canStart ? (
                    canWrite ? (
                      <button className="btn-primary h-8 flex-1" onClick={() => act(ring, startAction)} disabled={busy !== null}>
                        {busy === `${ring.id}:${startAction}` ? <Loader2 className="h-3 w-3 animate-spin" /> : <Play className="h-3 w-3" />}
                        {ring.state === "rolled_back" ? "Retry rollout" : "Start rollout"}
                      </button>
                    ) : null
                  ) : (
                    <button className="btn h-8 flex-1" disabled title="Push a new approved patch to start this ring again">
                      Rollout complete
                    </button>
                  )}
                  {canWrite && (
                    <button className="btn h-8" onClick={() => act(ring, "rollback")} disabled={busy !== null} title="Rollback installed and scheduled patches in this ring">
                      <History className="h-3 w-3" /> Rollback
                    </button>
                  )}
                  <button className="btn h-8" onClick={() => shell.navigate("endpoints")} title="Review endpoints">
                    <ChevronRight className="h-3 w-3" />
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      )}

      <div className="mt-3 grid grid-cols-1 gap-3 xl:grid-cols-12 items-stretch">
        <Card
          title="Live rollout activity"
          subtitle="Queued, running and finished agent tasks, refreshed every five seconds"
          className="xl:col-span-8 flex min-h-0 flex-col"
          bodyClass="p-0 flex min-h-0 flex-1 flex-col"
          action={
            <div className="flex items-center gap-1">
              {[
                ["all", "All", activity.length],
                ["active", "Active", activeTasks.length],
                ["errors", "Errors", failedTasks.length],
              ].map(([value, label, count]) => (
                <button
                  key={String(value)}
                  className={`rounded-md px-2 py-1 text-[9.5px] font-medium ${filter === value ? "bg-raised text-ink" : "text-muted hover:text-soft"}`}
                  onClick={() => { setFilter(value as "all" | "active" | "errors"); setActivityPage(0); }}
                >
                  {label} {count}
                </button>
              ))}
              <button
                className="btn-ghost h-6 w-6 p-0"
                onClick={() => {
                  void activityQuery.refetch();
                  void fleet.refresh();
                }}
                title="Refresh now"
              >
                {activityQuery.isFetching ? <Loader2 className="h-3 w-3 animate-spin" /> : <RefreshCw className="h-3 w-3" />}
              </button>
            </div>
          }
        >
          <div className="min-h-[360px] flex-1 overflow-auto md:min-h-0">
            <table className="w-full min-w-[860px]">
              <thead className="sticky top-0 z-10 border-b border-softline bg-raised/95 backdrop-blur">
                <tr>
                  <th className="table-head px-4 py-2.5">Task</th>
                  <th className="table-head px-4 py-2.5">Endpoint</th>
                  <th className="table-head px-4 py-2.5">Ring</th>
                  <th className="table-head px-4 py-2.5">Status</th>
                  <th className="table-head px-4 py-2.5">When</th>
                  <th className="table-head px-4 py-2.5">Result</th>
                </tr>
              </thead>
              <tbody>
                {pagedTasks.map((task) => (
                  <tr key={task.id} className="border-b border-softline last:border-0 align-top">
                    <td className="px-4 py-2.5">
                      <div className="flex items-center gap-1.5">
                        <span className="text-[9px] uppercase tracking-wide text-faint">{taskKind(task.kind)}</span>
                        <span className="max-w-[180px] truncate text-[11.5px] font-medium text-ink">{task.package_name || "—"}</span>
                      </div>
                      <div className="text-[9.5px] text-muted">{task.advisory_id || task.target_version || "—"}</div>
                    </td>
                    <td className="px-4 py-2.5 text-[11px] text-soft">{task.hostname}</td>
                    <td className="px-4 py-2.5"><Badge>{ringLabel(rings, task.ring_id)}</Badge></td>
                    <td className="px-4 py-2.5">
                      <Badge tone={statusTone(task.status)} dot>{humanStatus(task.status)}</Badge>
                      {task.status === "failed" && task.output && (
                        <div className="mt-1 max-w-[180px] whitespace-pre-wrap break-words text-[9px] leading-snug text-danger/90">{firstLine(task.output)}</div>
                      )}
                    </td>
                    <td className="px-4 py-2.5 text-[10px] text-muted">{taskWhen(task.finished_at ?? task.claimed_at ?? task.available_at)}</td>
                    <td className="px-4 py-2.5">
                      {task.status === "failed" && task.exit_code === 0 ? (
                        <span className="font-mono text-[10px] text-danger">verification failed</span>
                      ) : task.exit_code != null ? (
                        <span className={`font-mono text-[10px] ${task.exit_code === 0 ? "text-accent" : "text-danger"}`}>exit {task.exit_code}</span>
                      ) : null}
                      {task.output ? (
                        <details className="mt-1">
                          <summary className="cursor-pointer text-[9.5px] text-muted">Output</summary>
                          <pre className="mt-1 max-h-32 max-w-[280px] overflow-auto whitespace-pre-wrap break-words rounded bg-black/30 p-2 font-mono text-[9px] text-soft">{task.output}</pre>
                        </details>
                      ) : (
                        task.exit_code == null && <span className="text-[10px] text-faint">—</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {shownTasks.length > 0 && (
            <div className="flex items-center justify-between gap-2 border-t border-softline px-4 py-2 text-[10px] text-muted">
              <span>Showing {safeActivityPage * ACTIVITY_PAGE_SIZE + 1}-{Math.min((safeActivityPage + 1) * ACTIVITY_PAGE_SIZE, shownTasks.length)} of {shownTasks.length}</span>
              <div className="flex items-center gap-1">
                <button type="button" className="btn h-6 px-2 text-[9.5px]" disabled={safeActivityPage === 0} onClick={() => setActivityPage((p) => Math.max(0, p - 1))}>Prev</button>
                <span className="px-1">{safeActivityPage + 1} / {activityPageCount}</span>
                <button type="button" className="btn h-6 px-2 text-[9.5px]" disabled={safeActivityPage >= activityPageCount - 1} onClick={() => setActivityPage((p) => Math.min(activityPageCount - 1, p + 1))}>Next</button>
              </div>
            </div>
          )}
          {shownTasks.length === 0 && (
            <div className="p-4">
              <EmptyState
                title={filter === "errors" ? "No rollout errors" : filter === "active" ? "No active tasks" : "No rollout tasks yet"}
                body={filter === "errors" ? "Failed installs and rollbacks appear here with the agent's own output." : "Push approved patches to a ring. Queued, running and finished tasks appear here automatically."}
              />
            </div>
          )}
        </Card>

        <div className="flex min-h-0 flex-col gap-3 xl:col-span-4">
          <Card
            title="Rollout errors"
            subtitle="The agent's own output from failed tasks"
            action={<Badge tone={failedTasks.length ? "danger" : "accent"} dot>{failedTasks.length ? `${failedTasks.length} OPEN` : "NONE"}</Badge>}
          >
            {failedTasks.length === 0 ? (
              <div className="rounded-lg border border-line bg-raised/40 px-3 py-3 text-[10.5px] leading-relaxed text-muted">
                No failed installs or rollbacks in the latest tasks. If a window is closed, queued work is waiting rather than failing.
              </div>
            ) : (
              <div className="space-y-2">
                {failedTasks.slice(0, 6).map((task) => (
                  <div key={task.id} className="rounded-lg border border-danger/25 bg-danger/[0.04] px-2.5 py-2">
                    <div className="flex items-start justify-between gap-2">
                      <button className="min-w-0 text-left" onClick={() => openFailedTask(task.node_id)} title="Open endpoint details">
                        <div className="truncate text-[10.5px] font-medium text-danger hover:underline">{task.package_name || taskKind(task.kind)}</div>
                        <div className="mt-0.5 text-[9.5px] text-muted">
                          {task.hostname} · {taskKind(task.kind)}
                          {task.advisory_id ? ` · ${task.advisory_id}` : ""}
                          {task.severity ? ` · ${task.severity}` : ""}
                          {" · "}{relTime(task.finished_at ?? task.claimed_at)}
                        </div>
                      </button>
                      <span className="shrink-0 font-mono text-[9.5px] text-danger">{task.status === "failed" && task.exit_code === 0 ? "verify failed" : task.exit_code != null ? `exit ${task.exit_code}` : "failed"}</span>
                    </div>
                    <div className="mt-2 text-[9.5px] leading-relaxed text-soft">{failureReason(task as any)}</div>
                    <details className="mt-1">
                      <summary className="cursor-pointer text-[9px] text-muted">Raw output</summary>
                      <pre className="mt-1 max-h-24 overflow-auto whitespace-pre-wrap break-words font-mono text-[9px] leading-relaxed text-danger/90">{task.output || "No output reported by agent."}</pre>
                    </details>
                    <div className="mt-2 flex items-center gap-2">
                      <button className="btn h-6 px-2 text-[9.5px]" onClick={() => openFailedTask(task.node_id)}>Inspect</button>
                      {canWrite && task.patch_id ? (
                        <button className="btn h-6 px-2 text-[9.5px]" disabled={taskBusy === task.id} onClick={() => void ignoreFailedPatch(task as any)} title="Mark as ignored (keeps audit history, removes from failed rollout counts)">
                          {taskBusy === task.id ? <Loader2 className="h-3 w-3 animate-spin" /> : null} Ignore
                        </button>
                      ) : null}
                      {canWrite && !task.patch_id ? <span className="text-[9px] text-faint">No patch record (task-only)</span> : null}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </Card>

          <Card title="How a rollout proceeds" subtitle="The orchestrator enforces this order" className="shrink-0">
            <ol className="space-y-2.5">
              {[
                ["Canary", "A few endpoints take the patch first. Any failure pauses the rollout."],
                ["Pilot", "A wider group with a slightly larger failure budget and user-deferrable reboots."],
                ["Production", "The rest of the fleet, with a conservative window and no automatic reboot."],
              ].map(([name, text], index) => (
                <li key={name} className="flex gap-2.5">
                  <span className="flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-raised text-[9px] font-semibold text-accent">
                    {index + 1}
                  </span>
                  <div>
                    <div className="text-[11.5px] font-medium text-ink">{name}</div>
                    <div className="text-[10.5px] leading-relaxed text-muted">{text}</div>
                  </div>
                </li>
              ))}
            </ol>
            <div className="mt-3 rounded-lg border border-line bg-raised/40 px-3 py-2 text-[10px] leading-relaxed text-muted">
              A push outside the window is queued with the next opening. Editing a window re-times queued
              work, and every pause, resume and failure is written to the audit log.
            </div>
          </Card>

          <Card title="Maintenance windows" subtitle="Each ring's own timezone" className="flex min-h-0 flex-1 flex-col" bodyClass="p-4 flex-1">
            <div className="grid grid-cols-7 gap-1">
              {["M", "T", "W", "T", "F", "S", "S"].map((day, index) => {
                const slots = windows[index] ?? [];
                return (
                  <div key={index} className="text-center">
                    <div className="text-[9px] text-muted">{day}</div>
                    <div
                      className={`mt-1 rounded-md border px-0.5 py-2 text-[8px] leading-tight ${
                        slots.length
                          ? "border-accent/30 bg-accent/10 text-accent"
                          : "border-softline bg-raised/30 text-faint"
                      }`}
                      title={slots.join(", ")}
                    >
                      {slots.length ? slots.slice(0, 2).join(" ") : "—"}
                      {slots.length > 2 && <div>+{slots.length - 2}</div>}
                    </div>
                  </div>
                );
              })}
            </div>
            <div className="mt-3 text-[10px] leading-relaxed text-muted">
              Windows come from each ring's cron expression on that ring's clock. A failure rate above
              the ring budget pauses the rollout automatically.
            </div>
          </Card>
        </div>
      </div>

      <Modal
        open={editing !== null}
        onClose={() => setEditing(null)}
        title={editing === "new" ? "Create a rollout ring" : `Edit ${editing ? editing.name : "ring"}`}
        subtitle="Rings gate patch installs to a maintenance window and pause automatically when failures exceed the budget."
        footer={
          <>
            <button className="btn" onClick={() => setEditing(null)} disabled={saving}>Cancel</button>
            <button className="btn-primary" onClick={submit} disabled={saving || !form.name.trim()}>
              {saving ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <ShieldCheck className="h-3.5 w-3.5" />}
              {editing === "new" ? "Create ring" : "Save changes"}
            </button>
          </>
        }
      >
        <div className="space-y-3">
          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="label" htmlFor="ring-name">Name</label>
              <input id="ring-name" className="input mt-1" value={form.name} onChange={(event) => setForm({ ...form, name: event.target.value })} placeholder="Branch office" />
            </div>
            <div>
              <label className="label" htmlFor="ring-priority">Priority order</label>
              <input id="ring-priority" className="input mt-1" type="number" min={0} value={form.priority_order} onChange={(event) => setForm({ ...form, priority_order: Number(event.target.value) })} />
            </div>
          </div>
          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="label" htmlFor="ring-cron">Maintenance window (five-field cron)</label>
              <input id="ring-cron" className="input mt-1 font-mono text-[11px]" value={form.maintenance_window_cron} onChange={(event) => setForm({ ...form, maintenance_window_cron: event.target.value })} placeholder="0 2 * * 6" />
              <p className="mt-1 text-[9.5px] text-muted">Example: <span className="font-mono">0 15 * * 5</span> means 15:00 every Friday.</p>
            </div>
            <div>
              <label className="label" htmlFor="ring-timezone">Timezone</label>
              <div className="mt-1 flex gap-2">
                <input id="ring-timezone" className="input font-mono text-[11px]" value={form.timezone} onChange={(event) => setForm({ ...form, timezone: event.target.value })} placeholder="Asia/Kolkata or local" />
                <button type="button" className="btn h-9 shrink-0 px-2 text-[10px]" onClick={() => setForm({ ...form, timezone: browserTimezone() })}>Use browser</button>
                <button type="button" className="btn h-9 shrink-0 px-2 text-[10px]" onClick={() => setForm({ ...form, timezone: "local" })}>System</button>
              </div>
              <p className="mt-1 text-[9.5px] text-muted">IANA name (e.g. <span className="font-mono">Asia/Kolkata</span>) or <span className="font-mono">local</span> for the server/system timezone. The cron is read on this clock.</p>
            </div>
          </div>
          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="label" htmlFor="ring-severity">Auto-approve at or above</label>
              <select id="ring-severity" className="input mt-1" value={form.auto_approve_severity} onChange={(event) => setForm({ ...form, auto_approve_severity: event.target.value })}>
                {["critical", "high", "medium", "low", "none"].map((value) => <option key={value} value={value}>{value}</option>)}
              </select>
            </div>
            <div>
              <label className="label" htmlFor="ring-failure">Failure budget (%)</label>
              <input id="ring-failure" className="input mt-1" type="number" min={0} max={100} step={0.5} value={form.max_failure_percent_threshold} onChange={(event) => setForm({ ...form, max_failure_percent_threshold: Number(event.target.value) })} />
            </div>
          </div>
          <div>
            <label className="label" htmlFor="ring-reboot">Reboot policy</label>
            <select id="ring-reboot" className="input mt-1" value={form.reboot_policy} onChange={(event) => setForm({ ...form, reboot_policy: event.target.value })}>
              <option value="prompt_user_deferrable">Prompt the user, allow deferral</option>
              <option value="auto_if_required">Reboot automatically when required</option>
              <option value="never">Never reboot automatically</option>
            </select>
          </div>
          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="label" htmlFor="ring-reboot-window">Reboot window (optional cron)</label>
              <input id="ring-reboot-window" className="input mt-1 font-mono text-[11px]" value={form.reboot_window_cron} onChange={(event) => setForm({ ...form, reboot_window_cron: event.target.value })} placeholder="empty = maintenance window" />
              <p className="mt-1 text-[9.5px] text-muted">Separate five-field cron for operator reboot tasks; empty uses the maintenance window.</p>
            </div>
            <div>
              <label className="label" htmlFor="ring-reboot-sla">Reboot-required SLA (hours)</label>
              <input id="ring-reboot-sla" className="input mt-1" type="number" min={1} max={168} value={form.reboot_sla_hours} onChange={(event) => setForm({ ...form, reboot_sla_hours: Number(event.target.value) })} />
              <p className="mt-1 text-[9.5px] text-muted">Pending reboots older than this are flagged overdue and alert channels subscribed to <span className="font-mono">reboot.overdue</span>.</p>
            </div>
          </div>
          <div className="rounded-lg border border-line bg-raised/40 px-3 py-2">
            <div className="label">Change control</div>
            <label className="mt-2 flex items-start gap-2 text-[10.5px] text-soft">
              <input type="checkbox" className="mt-0.5 h-3.5 w-3.5 accent-[var(--accent)]" checked={form.require_second_approval} onChange={(event) => setForm({ ...form, require_second_approval: event.target.checked })} />
              <span>
                <span className="font-medium text-ink">Require a second approver (four-eyes)</span>
                <span className="mt-0.5 block text-[9.5px] leading-relaxed text-muted">
                  Patch pushes, reboots and host restarts in this ring become pending approval requests. The requester cannot approve their own request.
                </span>
              </span>
            </label>
            <label className="mt-2 flex items-start gap-2 text-[10.5px] text-soft">
              <input type="checkbox" className="mt-0.5 h-3.5 w-3.5 accent-[var(--accent)]" checked={form.require_change_ticket} onChange={(event) => setForm({ ...form, require_change_ticket: event.target.checked })} />
              <span>
                <span className="font-medium text-ink">Require a Jira/ServiceNow change ticket</span>
                <span className="mt-0.5 block text-[9.5px] leading-relaxed text-muted">
                  Operators must supply a ticket key or URL (for example CHG-123 or a Jira link) when pushing patches, rebooting or restarting a host guest.
                </span>
              </span>
            </label>
            <label className="mt-2 flex items-start gap-2 text-[10.5px] text-soft">
              <input type="checkbox" className="mt-0.5 h-3.5 w-3.5 accent-[var(--accent)]" checked={form.transactional} onChange={(event) => setForm({ ...form, transactional: event.target.checked, auto_rollback: event.target.checked ? form.auto_rollback : false })} />
              <span>
                <span className="font-medium text-ink">Transactional patching</span>
                <span className="mt-0.5 block text-[9.5px] leading-relaxed text-muted">
                  Records a rollback point before each install and runs the ring's health probes afterwards. Probes are configured below; execution and rollback arrive in the next release.
                </span>
              </span>
            </label>
            <label className={`mt-2 flex items-start gap-2 text-[10.5px] ${form.transactional ? "text-soft" : "text-muted opacity-60"}`}>
              <input type="checkbox" className="mt-0.5 h-3.5 w-3.5 accent-[var(--accent)]" disabled={!form.transactional} checked={form.auto_rollback} onChange={(event) => setForm({ ...form, auto_rollback: event.target.checked })} />
              <span>
                <span className="font-medium text-ink">Automatically roll back on probe failure</span>
                <span className="mt-0.5 block text-[9.5px] leading-relaxed text-muted">
                  Requires transactional patching. A failed probe restores the rollback point and pauses the ring.
                </span>
              </span>
            </label>
            {editing !== "new" && editing !== null && (
              <div className="mt-3 rounded-lg border border-line bg-raised/40 p-3">
                <div className="mb-2 text-[10.5px] font-medium text-ink">Health probes</div>
                {probes.length === 0 ? (
                  <div className="text-[9.5px] text-muted">No probes yet. Add checks such as a service unit or HTTP health endpoint.</div>
                ) : (
                  <ul className="space-y-1">
                    {probes.map((probe) => (
                      <li key={probe.id} className="flex items-center justify-between gap-2 text-[10px] text-soft">
                        <span className="truncate"><span className="font-medium text-ink">{probe.name}</span> · {probe.kind} · {probe.target}</span>
                        <button className="btn h-6 px-2 text-[9.5px]" disabled={probeBusy} onClick={() => void removeProbe(probe)}>Remove</button>
                      </li>
                    ))}
                  </ul>
                )}
                <div className="mt-2 grid grid-cols-2 gap-2">
                  <input className="input h-7 text-[10px]" placeholder="Probe name" value={probeDraft.name} onChange={(event) => setProbeDraft({ ...probeDraft, name: event.target.value })} />
                  <select className="input h-7 text-[10px]" value={probeDraft.kind} onChange={(event) => setProbeDraft({ ...probeDraft, kind: event.target.value as HealthProbe["kind"] })}>
                    <option value="systemd-active">systemd unit active</option>
                    <option value="process-alive">process alive</option>
                    <option value="tcp-port">TCP port open</option>
                    <option value="http-get">HTTP GET returns 2xx</option>
                  </select>
                  <input className="input h-7 text-[10px]" placeholder={probeDraft.kind === "systemd-active" ? "nginx.service" : probeDraft.kind === "tcp-port" ? "127.0.0.1:8080" : probeDraft.kind === "http-get" ? "http://127.0.0.1:8080/healthz" : "process name"} value={probeDraft.target} onChange={(event) => setProbeDraft({ ...probeDraft, target: event.target.value })} />
                  <button className="btn-primary h-7 text-[10px]" disabled={probeBusy || !probeDraft.name || !probeDraft.target} onClick={() => void addProbe()}>
                    {probeBusy ? <Loader2 className="h-3 w-3 animate-spin" /> : null} Add probe
                  </button>
                </div>
              </div>
            )}
          </div>
          <div className="rounded-lg border border-line bg-raised/40 px-3 py-2 text-[10px] leading-relaxed text-muted">
            Changing the window or timezone re-times every queued install in this ring to the new opening.
            A new ring starts with no endpoints; map endpoints from Deploy or assign a ring to a node.
          </div>
        </div>
      </Modal>
    </>
  );
}

// ringWindows turns each ring's five-field cron expression into a weekday grid.
// Unsupported syntax simply falls back to no slot rather than inventing a time.
function ringWindows(rings: Ring[]): string[][] {
  const days: Array<Set<string>> = Array.from({ length: 7 }, () => new Set<string>());
  for (const ring of rings) {
    const parts = ring.maintenance_window_cron.trim().split(/\s+/);
    if (parts.length !== 5) continue;
    const [minute, hour, , , dow] = parts;
    const minutes = minute === "*" ? ["00"] : minute.split(",").filter((v) => /^\d+$/.test(v)).map((v) => v.padStart(2, "0"));
    const hours = hour === "*" ? [] : hour.split(",").filter((v) => /^\d+$/.test(v)).map((v) => v.padStart(2, "0"));
    if (!hours.length || !minutes.length) continue;
    const labels = hours.flatMap((h) => minutes.map((m) => `${h}:${m}`));
    let weekdays: number[] = [];
    if (dow === "*") weekdays = [0, 1, 2, 3, 4, 5, 6];
    else {
      for (const item of dow.split(",")) {
        if (/^\d+$/.test(item)) {
          const value = Number(item) % 7;
          weekdays.push(value === 0 ? 6 : value - 1);
        } else if (/^\d+-\d+$/.test(item)) {
          const [start, end] = item.split("-").map(Number);
          for (let value = start; value <= end; value += 1) {
            const normalized = value % 7;
            weekdays.push(normalized === 0 ? 6 : normalized - 1);
          }
        }
      }
    }
    weekdays = [...new Set(weekdays)];
    for (const day of weekdays) {
      for (const label of labels) days[day]?.add(label);
    }
  }
  return days.map((set) => [...set].sort());
}
