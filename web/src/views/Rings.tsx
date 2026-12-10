import { useMemo, useState } from "react";
import {
  CalendarClock,
  ChevronRight,
  CirclePause,
  History,
  Layers3,
  Loader2,
  Pencil,
  Play,
  Plus,
  RotateCcw,
  ShieldCheck,
  Timer,
  TriangleAlert,
  Zap,
} from "lucide-react";
import { useQueryClient } from "@tanstack/react-query";
import { useFleet } from "@/lib/fleet";
import { useShell } from "@/lib/shell";
import { createRing, ringAction, updateRing } from "@/lib/api";
import {
  cronDescription,
  humanStatus,
  rebootPolicyLabel,
  relTime,
  ringLabel,
  severityTone,
  statusTone,
} from "@/lib/format";
import type { Patch, Ring } from "@/lib/types";
import { Badge, Card, EmptyState, Modal, ProgressBar, toneBg } from "@/components/ui";
import { PageHeader, SampleBanner } from "@/components/Layout";
import { useToast } from "@/components/Toast";

export function Rings() {
  const fleet = useFleet();
  const shell = useShell();
  const toast = useToast();
  const queryClient = useQueryClient();
  const { rings, nodes } = fleet.snapshot;
  const [busy, setBusy] = useState<string | null>(null);
  const [editing, setEditing] = useState<Ring | "new" | null>(null);
  const [saving, setSaving] = useState(false);
  const [form, setForm] = useState({
    name: "",
    priority_order: 1,
    auto_approve_severity: "critical",
    maintenance_window_cron: "0 2 * * 6",
    max_failure_percent_threshold: 8,
    reboot_policy: "prompt_user_deferrable",
  });

  const openNew = () => {
    setForm({
      name: "",
      priority_order: rings.length + 1,
      auto_approve_severity: "critical",
      maintenance_window_cron: "0 2 * * 6",
      max_failure_percent_threshold: 8,
      reboot_policy: "prompt_user_deferrable",
    });
    setEditing("new");
  };

  const openEdit = (ring: Ring) => {
    setForm({
      name: ring.name,
      priority_order: ring.priority_order,
      auto_approve_severity: ring.auto_approve_severity,
      maintenance_window_cron: ring.maintenance_window_cron,
      max_failure_percent_threshold: ring.max_failure_percent_threshold,
      reboot_policy: ring.reboot_policy,
    });
    setEditing(ring);
  };

  const submit = async () => {
    if (!fleet.isLive) {
      toast.push("Sample ring", "Connect a server to create or edit a real ring.", "info");
      return;
    }
    if (!form.name.trim()) {
      toast.push("Name required", "Give the ring a short, unique display name.", "error");
      return;
    }
    setSaving(true);
    try {
      if (editing === "new") await createRing(form);
      else if (editing) await updateRing(editing.id, form);
      await queryClient.invalidateQueries({ queryKey: ["fleet"] });
      toast.push(editing === "new" ? "Ring created" : "Ring updated", `${form.name} now uses the ${form.maintenance_window_cron} window with a ${form.max_failure_percent_threshold}% failure budget.`, "success");
      setEditing(null);
    } catch (error) {
      toast.push("Could not save ring", error instanceof Error ? error.message : String(error), "error");
    } finally {
      setSaving(false);
    }
  };

  const act = async (ring: Ring, action: "pause" | "resume" | "rollback") => {
    if (!fleet.isLive) {
      toast.push(
        `Sample ${action}`,
        `${ring.name} was not changed. Sample mode never sends rollout actions.`,
        "info",
      );
      return;
    }
    setBusy(`${ring.id}:${action}`);
    try {
      await ringAction(ring.id, action);
      await queryClient.invalidateQueries({ queryKey: ["fleet"] });
      toast.push(`Ring ${action}d`, `${ring.name} accepted the ${action} request.`, "success");
    } catch (error) {
      toast.push(`Could not ${action} ${ring.name}`, error instanceof Error ? error.message : String(error), "error");
    } finally {
      setBusy(null);
    }
  };

  const jobs = useMemo(() => {
    const rows: Array<{ patch: Patch; hostname: string; ringId: string }> = [];
    nodes.forEach((node) =>
      (node.patches ?? []).forEach((patch) => rows.push({ patch, hostname: node.hostname, ringId: node.ring_id })),
    );
    const weight: Record<string, number> = { installing: 0, failed: 1, pending: 2, approved: 3, cached_ready: 4, scheduled: 5, installed: 6 };
    return rows
      .sort((a, b) => (weight[a.patch.status] ?? 9) - (weight[b.patch.status] ?? 9))
      .slice(0, 10);
  }, [nodes]);

  const windows = useMemo(() => ringWindows(rings), [rings]);
  const totalFailures = rings.reduce((sum, ring) => sum + ring.failures, 0);

  return (
    <>
      <PageHeader
        title="Patch rings"
        subtitle="Staged rollout rings, maintenance windows and failure budgets"
        badges={<Badge tone={fleet.isLive ? "accent" : "amber"} dot>{fleet.isLive ? "LIVE" : "SAMPLE"}</Badge>}
        actions={
          <>
            <button className="btn" onClick={() => shell.navigate("deploy")}>
              <ShieldCheck className="h-3.5 w-3.5" /> Rollout settings
            </button>
            <button className="btn-primary" onClick={openNew} disabled={!fleet.isLive}>
              <Plus className="h-3.5 w-3.5" /> New ring
            </button>
          </>
        }
      />
      <SampleBanner />

      {rings.length === 0 ? (
        <EmptyState
          title="No rollout rings"
          body="The control plane seeds Canary, Pilot and Production rings on first start. Connect a server to manage them."
          action={<button className="btn-primary" onClick={shell.openConnect}>Connect server</button>}
        />
      ) : (
        <div className="grid grid-cols-1 gap-3 lg:grid-cols-3">
          {rings.map((ring, index) => {
            const tone = index === 0 ? "violet" : index === 1 ? "blue" : "accent";
            const paused = ring.state === "paused";
            return (
              <div key={ring.id} className="panel relative flex flex-col overflow-hidden p-4">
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
                    <Badge tone={paused ? "amber" : "accent"} dot>{humanStatus(ring.state)}</Badge>
                    <button className="btn-ghost h-6 w-6 p-0" onClick={() => openEdit(ring)} disabled={!fleet.isLive} title="Edit this ring" aria-label={`Edit ${ring.name}`}>
                      <Pencil className="h-3 w-3" />
                    </button>
                  </div>
                </div>

                <div className="mt-4 flex items-end justify-between">
                  <div>
                    <div className="text-[26px] font-semibold leading-none text-ink tabular">{Math.round(ring.progress)}%</div>
                    <div className="mt-1 text-[10px] text-muted">{ring.completed_patches} of {ring.total_patches} patches</div>
                  </div>
                  <div className="text-right text-[10px] text-muted">
                    <div className={ring.failures > 0 ? "text-amber" : ""}>{ring.failures} failure{ring.failures === 1 ? "" : "s"}</div>
                    <div>{ring.max_failure_percent_threshold}% budget</div>
                  </div>
                </div>
                <ProgressBar
                  value={ring.progress}
                  tone={paused ? "amber" : "accent"}
                  className="mt-2 h-2"
                />

                <dl className="mt-4 space-y-2 border-t border-softline pt-3 text-[10.5px]">
                  <div className="flex items-center justify-between gap-2">
                    <dt className="inline-flex items-center gap-1.5 text-muted"><CalendarClock className="h-3 w-3" /> Window</dt>
                    <dd className="text-soft">{cronDescription(ring.maintenance_window_cron)}</dd>
                  </div>
                  <div className="flex items-center justify-between gap-2">
                    <dt className="inline-flex items-center gap-1.5 text-muted"><Zap className="h-3 w-3" /> Auto-approve</dt>
                    <dd className="text-soft">At or above {ring.auto_approve_severity}</dd>
                  </div>
                  <div className="flex items-start justify-between gap-2">
                    <dt className="inline-flex items-center gap-1.5 text-muted"><RotateCcw className="h-3 w-3" /> Reboot</dt>
                    <dd className="max-w-[62%] text-right text-soft">{rebootPolicyLabel(ring.reboot_policy)}</dd>
                  </div>
                  <div className="flex items-center justify-between gap-2">
                    <dt className="inline-flex items-center gap-1.5 text-muted"><Timer className="h-3 w-3" /> Next window</dt>
                    <dd className="text-soft">{ring.within_window ? "Open now" : relTime(ring.next_window)}</dd>
                  </div>
                </dl>

                {paused && ring.pause_reason && (
                  <div className="mt-3 flex items-start gap-2 rounded-lg border border-amber/25 bg-amber/[0.05] px-2.5 py-2 text-[10px] leading-relaxed text-amber">
                    <TriangleAlert className="mt-0.5 h-3 w-3 shrink-0" />
                    {ring.pause_reason}
                  </div>
                )}

                <div className="mt-auto flex gap-2 pt-4">
                  {paused ? (
                    <button className="btn-primary h-8 flex-1" onClick={() => act(ring, "resume")} disabled={busy !== null}>
                      {busy === `${ring.id}:resume` ? <Loader2 className="h-3 w-3 animate-spin" /> : <Play className="h-3 w-3" />}
                      Resume
                    </button>
                  ) : (
                    <button className="btn h-8 flex-1" onClick={() => act(ring, "pause")} disabled={busy !== null}>
                      {busy === `${ring.id}:pause` ? <Loader2 className="h-3 w-3 animate-spin" /> : <CirclePause className="h-3 w-3" />}
                      Pause
                    </button>
                  )}
                  <button className="btn h-8" onClick={() => act(ring, "rollback")} disabled={busy !== null} title="Rollback the last failed cycle">
                    <History className="h-3 w-3" /> Rollback
                  </button>
                  <button className="btn h-8" onClick={() => shell.navigate("endpoints")} title="Review endpoints">
                    <ChevronRight className="h-3 w-3" />
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      )}

      <div className="mt-3 grid grid-cols-1 gap-3 xl:grid-cols-12">
        <Card
          title="Job progress"
          subtitle="The most recent patch tasks, in the order the agent sees them"
          className="xl:col-span-8"
          bodyClass="p-0"
          action={<Badge tone={totalFailures ? "amber" : "accent"}>{totalFailures} failure{totalFailures === 1 ? "" : "s"}</Badge>}
        >
          <div className="overflow-x-auto">
            <table className="w-full min-w-[720px]">
              <thead className="border-b border-softline bg-raised/30">
                <tr>
                  <th className="table-head px-4 py-2.5">Package</th>
                  <th className="table-head px-4 py-2.5">Endpoint</th>
                  <th className="table-head px-4 py-2.5">Ring</th>
                  <th className="table-head px-4 py-2.5">Severity</th>
                  <th className="table-head px-4 py-2.5">Status</th>
                  <th className="table-head px-4 py-2.5">Exit</th>
                </tr>
              </thead>
              <tbody>
                {jobs.map(({ patch, hostname, ringId }) => (
                  <tr key={patch.id} className="border-b border-softline last:border-0">
                    <td className="px-4 py-2.5">
                      <div className="max-w-[220px] truncate text-[11.5px] font-medium text-ink">{patch.package_name}</div>
                      <div className="text-[9.5px] text-muted">{patch.advisory_id}</div>
                    </td>
                    <td className="px-4 py-2.5 text-[11px] text-soft">{hostname}</td>
                    <td className="px-4 py-2.5">
                      <Badge>{ringLabel(rings, ringId)}</Badge>
                    </td>
                    <td className="px-4 py-2.5">
                      <Badge tone={severityTone(patch.severity)}>{patch.severity}</Badge>
                    </td>
                    <td className="px-4 py-2.5">
                      <Badge tone={statusTone(patch.status)} dot>{humanStatus(patch.status)}</Badge>
                    </td>
                    <td className="px-4 py-2.5 font-mono text-[10px] text-muted">
                      {patch.exit_code == null ? "—" : patch.exit_code}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {jobs.length === 0 && <div className="p-4"><EmptyState title="No patch jobs" body="Approve a patch on an endpoint to create a task for this ring." /></div>}
        </Card>

        <div className="space-y-3 xl:col-span-4">
          <Card title="How a rollout proceeds" subtitle="The orchestrator enforces this order">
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
              A push outside the window is queued with the next opening instead of being dropped. Every
              pause and resume is written to the audit log.
            </div>
          </Card>

          <Card title="Maintenance windows" subtitle="Local time on the server">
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
              Windows come from each ring's cron expression. A failure rate above the ring budget pauses
              the rollout automatically.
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
          <div>
            <label className="label" htmlFor="ring-cron">Maintenance window (five-field cron)</label>
            <input id="ring-cron" className="input mt-1 font-mono text-[11px]" value={form.maintenance_window_cron} onChange={(event) => setForm({ ...form, maintenance_window_cron: event.target.value })} placeholder="0 2 * * 6" />
            <p className="mt-1 text-[9.5px] text-muted">Example: <span className="font-mono">0 2 * * 6</span> means 02:00 on Saturday, server local time.</p>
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
          <div className="rounded-lg border border-line bg-raised/40 px-3 py-2 text-[10px] leading-relaxed text-muted">
            A new ring starts with no endpoints. Map endpoints from the deploy/directory view or assign a ring to a node.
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
