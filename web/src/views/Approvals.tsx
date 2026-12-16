import { useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { CheckCircle2, ExternalLink, Loader2, RefreshCw, ShieldCheck, UserCheck, XCircle } from "lucide-react";
import { PageHeader, usePermission } from "@/components/Layout";
import { Badge, Card, EmptyState, Modal } from "@/components/ui";
import { useToast } from "@/components/Toast";
import { useShell } from "@/lib/shell";
import { decideApproval, loadApprovals } from "@/lib/api";
import { fmtDateTime, relTime } from "@/lib/format";
import type { ApprovalRequest } from "@/lib/types";

const STATUS_FILTERS = ["all", "pending", "executed", "failed", "rejected"] as const;

function actionLabel(action: string) {
  switch (action) {
    case "patch.push":
      return "Patch push";
    case "node.reboot":
      return "Endpoint reboot";
    case "node.host_reboot":
      return "Host guest restart";
    default:
      return action.replace(/[._]/g, " ");
  }
}

function statusTone(status: string): "accent" | "amber" | "danger" | "neutral" | "blue" {
  switch (status) {
    case "executed":
      return "accent";
    case "pending":
      return "amber";
    case "rejected":
    case "failed":
      return "danger";
    default:
      return "neutral";
  }
}

function ticketHref(ticket: string) {
  return /^https?:\/\//i.test(ticket) ? ticket : null;
}

export function Approvals() {
  const shell = useShell();
  const canWrite = usePermission("patches:write");
  const toast = useToast();
  const queryClient = useQueryClient();
  const [filter, setFilter] = useState<(typeof STATUS_FILTERS)[number]>("all");
  const [selected, setSelected] = useState<ApprovalRequest | null>(null);
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState<string | null>(null);

  const approvalsQuery = useQuery({
    queryKey: ["approvals", filter],
    queryFn: () => loadApprovals(filter),
    refetchInterval: 5_000,
    staleTime: 0,
    retry: false,
  });
  const requests = approvalsQuery.data?.requests ?? [];
  const pendingCount = requests.filter((item) => item.status === "pending").length;

  const openRequest = (request: ApprovalRequest) => {
    setSelected(request);
    setNote("");
  };

  const decide = async (request: ApprovalRequest, decision: "approve" | "reject") => {
    setBusy(`${request.id}:${decision}`);
    try {
      const result = await decideApproval(request.id, decision, note.trim());
      if (decision === "reject") {
        toast.push("Request rejected", `${request.summary} was rejected. No action was executed.`, "info");
      } else if (result.executed) {
        toast.push("Approved and executed", result.message || `${request.summary} executed.`, "success");
      } else {
        toast.push("Approved but execution failed", result.error?.message || "Open the request for details.", "error");
      }
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ["approvals"] }),
        queryClient.invalidateQueries({ queryKey: ["fleet"] }),
      ]);
      setSelected(null);
      await approvalsQuery.refetch();
    } catch (error) {
      toast.push(
        decision === "approve" ? "Could not approve" : "Could not reject",
        error instanceof Error ? error.message : String(error),
        "error",
      );
    } finally {
      setBusy(null);
    }
  };

  return (
    <>
      <PageHeader
        title="Approval queue"
        subtitle="Four-eyes approvals for gated patch pushes, reboots and host restarts, with Jira/ServiceNow change tickets"
        badges={
          <Badge tone={pendingCount ? "amber" : "accent"} dot>
            {pendingCount ? `${pendingCount} PENDING` : "NO PENDING REQUESTS"}
          </Badge>
        }
        actions={
          <button className="btn" onClick={() => void approvalsQuery.refetch()} disabled={approvalsQuery.isFetching}>
            {approvalsQuery.isFetching ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <RefreshCw className="h-3.5 w-3.5" />}
            Refresh
          </button>
        }
      />

      <div className="mb-3 grid grid-cols-1 gap-3 xl:grid-cols-12">
        <Card className="xl:col-span-5" title="How four-eyes works" subtitle="Enforced by the server, not just the console">
          <div className="space-y-2 text-[10.5px] leading-relaxed text-muted">
            <div className="flex gap-2">
              <ShieldCheck className="mt-0.5 h-3.5 w-3.5 shrink-0 text-accent" />
              <span>Rings with <span className="text-soft">Require a second approver</span> hold patch pushes, reboots and host restarts here until a different operator approves them.</span>
            </div>
            <div className="flex gap-2">
              <UserCheck className="mt-0.5 h-3.5 w-3.5 shrink-0 text-accent" />
              <span>The requester cannot approve their own request — even an administrator needs a second identity. Rejecting cancels the action.</span>
            </div>
            <div className="flex gap-2">
              <ExternalLink className="mt-0.5 h-3.5 w-3.5 shrink-0 text-accent" />
              <span>Rings with <span className="text-soft">Require a Jira/ServiceNow change ticket</span> reject requests without a ticket key or URL. Both approvals and tickets are audited and included in signed evidence packs.</span>
            </div>
          </div>
        </Card>
        {canWrite && <Card className="xl:col-span-7" title="Change-control settings" subtitle="Per-ring policy flags">
          <div className="flex flex-wrap items-center gap-2">
            <button className="btn" onClick={() => shell.navigate("rings")}>
              Open Patch rings
            </button>
            <span className="text-[10.5px] text-muted">
              Enable four-eyes and/or change-ticket enforcement on a ring (for example Production) to start gating its actions.
            </span>
          </div>
          <div className="mt-3 grid grid-cols-3 gap-2 text-center">
            <div className="rounded-lg border border-line bg-raised/40 px-2 py-2">
              <div className="text-[16px] font-semibold text-ink tabular">{pendingCount}</div>
              <div className="text-[9px] uppercase tracking-wide text-faint">Pending approval</div>
            </div>
            <div className="rounded-lg border border-line bg-raised/40 px-2 py-2">
              <div className="text-[16px] font-semibold text-accent tabular">{requests.filter((r) => r.status === "executed").length}</div>
              <div className="text-[9px] uppercase tracking-wide text-faint">Executed</div>
            </div>
            <div className="rounded-lg border border-line bg-raised/40 px-2 py-2">
              <div className="text-[16px] font-semibold text-soft tabular">{requests.filter((r) => r.status === "rejected").length}</div>
              <div className="text-[9px] uppercase tracking-wide text-faint">Rejected</div>
            </div>
          </div>
        </Card>}
      </div>

      <Card
        title="Change requests"
        subtitle="Newest first. Approving executes the original request under the approving operator's identity."
        action={
          <div className="flex flex-wrap gap-1">
            {STATUS_FILTERS.map((value) => (
              <button
                key={value}
                className={`rounded-md px-2 py-1 text-[10px] capitalize ${filter === value ? "bg-accent/15 text-accent" : "text-muted hover:text-soft"}`}
                onClick={() => setFilter(value)}
              >
                {value}
              </button>
            ))}
          </div>
        }
      >
        {requests.length === 0 ? (
          <EmptyState
            icon={<UserCheck className="h-5 w-5" />}
            title="No approval requests yet"
            body="Turn on four-eyes approval on a ring. Patch pushes, reboots and host restarts from that ring will collect here for a second operator."
          />
        ) : (
          <div className="space-y-2">
            {requests.map((request) => {
              const ticketLink = request.change_ticket ? ticketHref(request.change_ticket) : null;
              return (
                <button
                  key={request.id}
                  onClick={() => openRequest(request)}
                  className="flex w-full items-start gap-3 rounded-xl border border-softline bg-raised/20 px-3 py-2.5 text-left transition hover:border-line hover:bg-raised/40"
                >
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <Badge tone={statusTone(request.status)} dot>{request.status}</Badge>
                      <Badge tone="neutral">{actionLabel(request.action)}</Badge>
                      <span className="text-[11.5px] font-medium text-ink">{request.summary}</span>
                    </div>
                    <div className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1 text-[10px] text-muted">
                      <span>Requested by <span className="text-soft">{request.requested_by}</span></span>
                      <span>{relTime(request.created_at)} · {fmtDateTime(request.created_at)}</span>
                      {request.change_ticket && (
                        <span className="inline-flex items-center gap-1">
                          Ticket:{" "}
                          {ticketLink ? (
                            <a
                              href={ticketLink}
                              target="_blank"
                              rel="noreferrer"
                              className="inline-flex items-center gap-0.5 text-accent underline-offset-2 hover:underline"
                              onClick={(event) => event.stopPropagation()}
                            >
                              {request.change_ticket}
                              <ExternalLink className="h-2.5 w-2.5" />
                            </a>
                          ) : (
                            <span className="font-mono text-soft">{request.change_ticket}</span>
                          )}
                        </span>
                      )}
                    </div>
                    {request.decided_by && (
                      <div className="mt-1 text-[10px] text-muted">
                        {request.status === "rejected" ? "Rejected" : "Approved"} by <span className="text-soft">{request.decided_by}</span>
                        {request.decided_at ? ` · ${relTime(request.decided_at)}` : ""}
                        {request.decision_note ? ` · ${request.decision_note}` : ""}
                      </div>
                    )}
                    {request.error && (
                      <div className="mt-1.5 rounded-md border border-danger/20 bg-danger/[0.05] px-2 py-1 text-[10px] text-danger">
                        {request.error}
                      </div>
                    )}
                  </div>
                  <div className="shrink-0 pt-0.5">
                    {request.status === "pending" ? (
                      <Badge tone="amber">Review</Badge>
                    ) : request.status === "executed" ? (
                      <CheckCircle2 className="h-4 w-4 text-accent" />
                    ) : request.status === "rejected" || request.status === "failed" ? (
                      <XCircle className="h-4 w-4 text-danger" />
                    ) : (
                      <Badge tone="neutral">Decided</Badge>
                    )}
                  </div>
                </button>
              );
            })}
          </div>
        )}
      </Card>

      <Modal
        open={Boolean(selected)}
        onClose={() => {
          if (!busy) setSelected(null);
        }}
        title={selected ? actionLabel(selected.action) : "Approval request"}
        subtitle={selected?.summary}
        footer={
          canWrite && selected?.status === "pending" ? (
            <>
              <button className="btn" onClick={() => setSelected(null)} disabled={busy !== null}>
                Cancel
              </button>
              <button
                className="btn"
                onClick={() => selected && void decide(selected, "reject")}
                disabled={busy !== null}
              >
                {busy === `${selected.id}:reject` ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <XCircle className="h-3.5 w-3.5" />}
                Reject
              </button>
              <button
                className="btn-primary"
                onClick={() => selected && void decide(selected, "approve")}
                disabled={busy !== null}
              >
                {busy === `${selected.id}:approve` ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <CheckCircle2 className="h-3.5 w-3.5" />}
                Approve &amp; execute
              </button>
            </>
          ) : (
            <button className="btn" onClick={() => setSelected(null)}>
              Close
            </button>
          )
        }
      >
        {selected && (
          <div className="space-y-3">
            <div className="flex flex-wrap items-center gap-1.5">
              <Badge tone={statusTone(selected.status)} dot>{selected.status}</Badge>
              <Badge tone="neutral">{actionLabel(selected.action)}</Badge>
              {selected.change_ticket && <Badge tone="blue">Ticket {selected.change_ticket}</Badge>}
            </div>
            <div className="space-y-1.5 rounded-lg border border-line bg-raised/30 px-3 py-2 text-[10.5px]">
              <div className="flex justify-between gap-3">
                <span className="text-muted">Target</span>
                <span className="text-right text-soft">
                  <button className="text-accent underline-offset-2 hover:underline" onClick={() => { setSelected(null); shell.openNode(selected.target_id); }}>
                    {selected.target_name || selected.target_id}
                  </button>
                  {selected.ring_id ? ` · ring ${selected.ring_id}` : ""}
                </span>
              </div>
              <div className="flex justify-between gap-3">
                <span className="text-muted">Requested by</span>
                <span className="text-right text-soft">{selected.requested_by}{selected.requested_ip ? ` (${selected.requested_ip})` : ""}</span>
              </div>
              <div className="flex justify-between gap-3">
                <span className="text-muted">Requested at</span>
                <span className="text-right text-soft">{fmtDateTime(selected.created_at)}</span>
              </div>
              {selected.reason && (
                <div className="flex justify-between gap-3">
                  <span className="text-muted">Reason</span>
                  <span className="text-right text-soft">{selected.reason}</span>
                </div>
              )}
              {selected.change_ticket && (
                <div className="flex justify-between gap-3">
                  <span className="text-muted">Change ticket</span>
                  <span className="text-right text-soft">
                    {ticketHref(selected.change_ticket) ? (
                      <a href={ticketHref(selected.change_ticket)!} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 text-accent hover:underline">
                        {selected.change_ticket}
                        <ExternalLink className="h-3 w-3" />
                      </a>
                    ) : selected.change_ticket}
                  </span>
                </div>
              )}
              {selected.decided_by && (
                <div className="flex justify-between gap-3">
                  <span className="text-muted">Decision</span>
                  <span className="text-right text-soft">
                    {selected.status === "rejected" ? "Rejected" : "Approved"} by {selected.decided_by}
                    {selected.decided_at ? ` · ${fmtDateTime(selected.decided_at)}` : ""}
                    {selected.decision_note ? ` · ${selected.decision_note}` : ""}
                  </span>
                </div>
              )}
              {selected.executed_at && (
                <div className="flex justify-between gap-3">
                  <span className="text-muted">Executed at</span>
                  <span className="text-right text-soft">{fmtDateTime(selected.executed_at)}</span>
                </div>
              )}
            </div>
            {selected.error && (
              <div className="rounded-lg border border-danger/25 bg-danger/[0.05] px-3 py-2 text-[10.5px] text-danger">
                {selected.error}
              </div>
            )}
            {selected.payload && Object.keys(selected.payload).length > 0 && (
              <div>
                <div className="label">Stored action payload</div>
                <pre className="mt-1 overflow-x-auto rounded-lg border border-softline bg-raised/40 px-3 py-2 font-mono text-[10px] text-soft">
                  {JSON.stringify(selected.payload, null, 2)}
                </pre>
              </div>
            )}
            {selected.status === "pending" && (
              <div>
                <label className="label" htmlFor="approval-note">Decision note (optional)</label>
                <input
                  id="approval-note"
                  className="input mt-1"
                  value={note}
                  maxLength={300}
                  onChange={(event) => setNote(event.target.value)}
                  placeholder="Change advisory board approved; window checked"
                />
                <p className="mt-1 text-[9.5px] leading-relaxed text-muted">
                  The requester cannot approve their own request. Approving runs the stored action immediately using the stored arguments (including any maintenance-window override).
                </p>
              </div>
            )}
          </div>
        )}
      </Modal>
    </>
  );
}
