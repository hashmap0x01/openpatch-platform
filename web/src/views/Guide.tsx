import {
  ArrowRight,
  BookOpen,
  CalendarClock,
  CheckCircle2,
  CircleAlert,
  HardDrive,
  KeyRound,
  Layers3,
  Monitor,
  Package,
  RotateCcw,
  ShieldCheck,
  Sparkles,
  Timer,
  Zap,
} from "lucide-react";
import { useFleet } from "@/lib/fleet";
import { useShell } from "@/lib/shell";
import { cronDescription, rebootPolicyLabel } from "@/lib/format";
import { Badge, Card } from "@/components/ui";
import { PageHeader } from "@/components/Layout";

const STEPS = [
  {
    title: "Confirm the control plane",
    body: "Open the fleet overview. The banner should say LIVE and every enrolled endpoint should show online within a minute.",
    view: "overview" as const,
    action: "Open overview",
    icon: ShieldCheck,
  },
  {
    title: "Enroll one test machine in Canary",
    body: "Deploy & directory → issue a one-use token → copy the install command. The ring picker above the command starts at Canary. Run it on one machine first.",
    view: "deploy" as const,
    action: "Deploy an agent",
    icon: KeyRound,
  },
  {
    title: "Read the endpoint's real inventory",
    body: "Endpoints → open the new machine. Check its OS, installed software, missing patches and hardening results. Nothing is invented: an empty list means the host reported nothing.",
    view: "endpoints" as const,
    action: "Open endpoints",
    icon: Monitor,
  },
  {
    title: "Optionally verify the patch pipeline",
    body: "In the endpoint drawer's Missing patches tab, open Pipeline diagnostics and run the self-test. It sends a harmless checksum-verified file through cache, download, execution and reporting, then removes it with rollback. Normal patching does not require it.",
    view: "endpoints" as const,
    action: "Open endpoints",
    icon: Sparkles,
  },
  {
    title: "Approve, cache and push one real patch",
    body: "Choose a low-risk update, tick it, then Approve selected → Attach cached (if it is an installer) → Push selected. Leave Push now off to test the ring's maintenance window.",
    view: "endpoints" as const,
    action: "Choose a patch",
    icon: Zap,
  },
  {
    title: "Watch the live rollout and errors",
    body: "Patch rings shows queued, running, done and failed tasks with the endpoint's own output. If the failure budget is crossed, the ring pauses instead of spreading the problem.",
    view: "rings" as const,
    action: "Watch the rollout",
    icon: Layers3,
  },
  {
    title: "Promote the change",
    body: "When Canary is clean, return to Endpoints, select those machines and Move them to Pilot. Repeat approve/cache/push there, then move the wider group to Production for the last push.",
    view: "endpoints" as const,
    action: "Move endpoints",
    icon: ArrowRight,
  },
  {
    title: "Verify rollback, reports and audit",
    body: "Roll back the test patch, export a compliance report, export an air-gap bundle and confirm each action appears in the audit trail.",
    view: "audit" as const,
    action: "Open audit",
    icon: RotateCcw,
  },
];

export function Guide() {
  const fleet = useFleet();
  const shell = useShell();
  const { rings, nodes } = fleet.snapshot;

  return (
    <>
      <PageHeader
        title="Start-to-end runbook"
        subtitle="How the three stages work, and the exact path to test every function"
        badges={<Badge tone="blue" dot>READ THIS FIRST</Badge>}
        actions={
          <>
            <button className="btn" onClick={() => shell.navigate("deploy")}>
              <KeyRound className="h-3.5 w-3.5" /> Enroll a machine
            </button>
            <button className="btn-primary" onClick={() => shell.navigate("rings")}>
              <Layers3 className="h-3.5 w-3.5" /> Patch rings
            </button>
          </>
        }
      />

      <div className="mb-3 flex flex-wrap items-start gap-3 rounded-xl border border-accent/25 bg-accent/[0.05] px-4 py-3">
        <BookOpen className="mt-0.5 h-4 w-4 shrink-0 text-accent" />
        <div className="min-w-0 flex-1 text-[11.5px] leading-relaxed text-soft">
          <span className="font-semibold text-ink">The short answer:</span> a new agent always starts in the
          earliest ring, <span className="text-soft">Canary</span>. A ring is a group of endpoints with its own
          maintenance window and failure budget. Approvals do not cascade: finishing Canary does not install
          anything in Pilot or Production. You move endpoints forward and push the approved work again in the
          next ring. Production is the last, widest group — it stays empty until you deliberately place
          endpoints there.
        </div>
      </div>

      <div className="grid grid-cols-1 gap-3 xl:grid-cols-3">
        {rings.map((ring, index) => {
          const description =
            index === 0
              ? "The smallest group. One or two representative machines prove the patch before anyone else sees it."
              : index === 1
                ? "A wider group of friendly users. It catches problems that only appear across more hardware and applications."
                : "The rest of the fleet. It gets the change only after the earlier stages are clean.";
          return (
            <div key={ring.id} className="panel relative flex flex-col p-4">
              <div className="flex items-start justify-between gap-2">
                <div className="flex items-center gap-2.5">
                  <span className="flex h-8 w-8 items-center justify-center rounded-lg bg-raised text-soft">
                    <Layers3 className="h-4 w-4" />
                  </span>
                  <div>
                    <div className="flex items-center gap-2">
                      <span className="text-[14px] font-semibold text-ink">{ring.name}</span>
                      <Badge tone={index === 0 ? "violet" : index === 1 ? "blue" : "accent"}>
                        Stage {ring.priority_order}
                      </Badge>
                    </div>
                    <div className="text-[10px] text-muted">{ring.node_count} endpoints now</div>
                  </div>
                </div>
              </div>
              <p className="mt-3 text-[10.5px] leading-relaxed text-muted">{description}</p>
              <dl className="mt-3 space-y-2 border-t border-softline pt-3 text-[10.5px]">
                <div className="flex items-center justify-between gap-2">
                  <dt className="inline-flex items-center gap-1.5 text-muted"><CalendarClock className="h-3 w-3" /> Window</dt>
                  <dd className="text-right text-soft">
                    {cronDescription(ring.maintenance_window_cron)}
                    <span className="block text-[9px] text-faint">{ring.timezone}</span>
                  </dd>
                </div>
                <div className="flex items-center justify-between gap-2">
                  <dt className="inline-flex items-center gap-1.5 text-muted"><Timer className="h-3 w-3" /> Failure budget</dt>
                  <dd className="text-soft">{ring.max_failure_percent_threshold}%</dd>
                </div>
                <div className="flex items-start justify-between gap-2">
                  <dt className="inline-flex items-center gap-1.5 text-muted"><RotateCcw className="h-3 w-3" /> Reboot</dt>
                  <dd className="max-w-[62%] text-right text-soft">{rebootPolicyLabel(ring.reboot_policy)}</dd>
                </div>
              </dl>
              <button className="btn mt-auto mt-3 h-8" onClick={() => shell.navigate("rings")}>
                Open this ring <ArrowRight className="h-3 w-3" />
              </button>
            </div>
          );
        })}
      </div>

      <div className="mt-3 grid grid-cols-1 gap-3 xl:grid-cols-12">
        <Card
          className="xl:col-span-7"
          title="Why every device landed in Pilot"
          subtitle="The install command used to name Pilot explicitly"
        >
          <div className="flex items-start gap-2.5 rounded-lg border border-amber/25 bg-amber/[0.05] px-3 py-2.5 text-[10.5px] leading-relaxed text-soft">
            <CircleAlert className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber" />
            <div>
              The old copy-paste command included <code className="font-mono text-amber">OPENPATCH_RING=pilot</code>.
              Every machine that used that command enrolled in Pilot, so Canary never saw the patch and
              Production stayed empty. The command is not wrong for a deliberate Pilot install — it was simply
              used as the default.
            </div>
          </div>
          <div className="mt-3 space-y-2 text-[10.5px] leading-relaxed text-muted">
            <p>
              <span className="font-semibold text-ink">Now:</span> the installer starts in the first ring unless
              you name another one, the Deploy screen has a ring picker above the command, and a remote push
              follows the same rule. A brand-new endpoint belongs in Canary so a bad patch is contained.
            </p>
            <p>
              <span className="font-semibold text-ink">Your existing fleet:</span> open Endpoints, filter the
              ring to Pilot, tick the machines you want to demote, choose <span className="text-soft">Move</span>{" "}
              and pick Canary. When Canary has passed, select them again and move them to Production. Moving an
              endpoint does not undo patches already installed; it only changes which window and failure budget
              govern the work queued next.
            </p>
          </div>
        </Card>

        <Card
          className="xl:col-span-5"
          title="One patch, end to end"
          subtitle="What the four patch buttons mean"
        >
          <ol className="space-y-2.5">
            {[
              ["Approve", "Marks the update allowed. Updates at or above the ring's auto-approve threshold arrive already approved; nothing installs yet."],
              ["Attach cached", "Matches the update to a verified local installer in the patch cache. System updates skip this because the host's package manager fetches them."],
              ["Push", "Queues the install task. It waits for the ring's maintenance window; tick Push now only when you mean immediate dispatch."],
              ["Rollback", "Queues the inverse operation and records the endpoint's real result."],
            ].map(([title, body], index) => (
              <li key={title} className="flex gap-2.5">
                <span className="mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-raised text-[9.5px] font-semibold text-soft">
                  {index + 1}
                </span>
                <div className="min-w-0">
                  <div className="text-[11.5px] font-medium text-ink">{title}</div>
                  <div className="mt-0.5 text-[10px] leading-relaxed text-muted">{body}</div>
                </div>
              </li>
            ))}
          </ol>
          <div className="mt-3 rounded-lg border border-line bg-raised/40 px-3 py-2 text-[9.5px] leading-relaxed text-muted">
            Approving and pushing are per endpoint and per ring. When you move an endpoint forward, repeat the
            same actions there; nothing is copied between rings for you.
          </div>
        </Card>
      </div>

      <Card
        className="mt-3"
        title="Your test plan"
        subtitle="Eight steps from an empty dashboard to a verified rollout"
        bodyClass="p-4"
        action={
          <Badge tone={nodes.length ? "accent" : "blue"} dot>
            {nodes.length ? `${nodes.length} ENDPOINTS` : "START AT STEP 2"}
          </Badge>
        }
      >
        <div className="grid gap-2 md:grid-cols-2">
          {STEPS.map((step, index) => {
            const Icon = step.icon;
            return (
              <div key={step.title} className="flex gap-3 rounded-xl border border-softline bg-raised/20 p-3">
                <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-accent/10 text-[10px] font-semibold text-accent">
                  {index + 1}
                </span>
                <div className="min-w-0 flex-1">
                  <div className="flex items-center gap-1.5">
                    <Icon className="h-3.5 w-3.5 text-muted" />
                    <span className="text-[11.5px] font-semibold text-ink">{step.title}</span>
                  </div>
                  <p className="mt-1 text-[10px] leading-relaxed text-muted">{step.body}</p>
                  <button className="btn-ghost mt-1.5 px-0 text-accent" onClick={() => shell.navigate(step.view)}>
                    {step.action} <ArrowRight className="h-3 w-3" />
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      </Card>

      <div className="mt-3 grid grid-cols-1 gap-3 md:grid-cols-3">
        <Card title="Safe checks" subtitle="No system package is touched">
          <div className="space-y-2 text-[10.5px] leading-relaxed text-muted">
            <div className="flex items-start gap-2">
              <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-accent" />
              <span>The optional pipeline self-test installs and removes a harmless marker file.</span>
            </div>
            <div className="flex items-start gap-2">
              <HardDrive className="mt-0.5 h-3.5 w-3.5 shrink-0 text-blue" />
              <span>Air-gap export and import can be tested on the same server; every bundle is hash-checked.</span>
            </div>
            <div className="flex items-start gap-2">
              <Package className="mt-0.5 h-3.5 w-3.5 shrink-0 text-violet" />
              <span>Upload a small file to the local cache to test verification without touching a host.</span>
            </div>
          </div>
        </Card>
        <Card title="What to report back" subtitle="Useful details turn a bug into a fix">
          <ul className="space-y-1.5 text-[10.5px] leading-relaxed text-muted">
            <li>• The endpoint name, ring and OS shown in the drawer.</li>
            <li>• The exact button you pressed and the status it produced.</li>
            <li>• For a failure, the endpoint's own output from Patch rings.</li>
            <li>• Whether the task waited for the window or used Push now.</li>
            <li>• The audit entry time, so the action can be traced.</li>
          </ul>
        </Card>
        <Card title="Windows and macOS" subtitle="The same flow, different helper">
          <div className="space-y-2 text-[10.5px] leading-relaxed text-muted">
            <p>
              Windows uses the PowerShell installer and a LocalSystem service; macOS uses a root LaunchDaemon.
              Both enroll into the ring picked above the command.
            </p>
            <p>
              This build was exercised live on Linux. Windows and macOS install paths, AD mapping and remote
              agent push are implemented but not proven on real hardware in this run — mark those as untested
              when you report back.
            </p>
          </div>
        </Card>
      </div>
    </>
  );
}
