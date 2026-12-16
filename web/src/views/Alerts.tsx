import { useState } from "react";
import {
  AlertTriangle,
  BellRing,
  CheckCircle2,
  Copy,
  Loader2,
  Plus,
  RefreshCw,
  Send,
  ShieldCheck,
  Trash2,
  Webhook,
  XCircle,
} from "lucide-react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useFleet } from "@/lib/fleet";
import {
  createAlertChannel,
  deleteAlertChannel,
  loadAlertSettings,
  testAlertChannel,
  updateAlertChannel,
} from "@/lib/api";
import type { AlertChannelInput, NotificationChannel } from "@/lib/types";
import { Badge, Card, EmptyState, Modal, Toggle } from "@/components/ui";
import { PageHeader } from "@/components/Layout";
import { useToast } from "@/components/Toast";
import { fmtDateTime, relTime } from "@/lib/format";

const EVENT_LABELS: Record<string, string> = {
  "patch.failed": "Patch failed",
  "rollout.paused": "Rollout paused",
};

const ALL_EVENTS = ["patch.failed", "rollout.paused", "reboot.overdue"];

const PROVIDERS = [
  { id: "custom", label: "Custom webhook", hint: "Signed JSON to any endpoint", urlHint: "http://alerts.internal:9090/openpatch" },
  { id: "slack", label: "Slack", hint: "Incoming webhook", urlHint: "https://hooks.slack.com/services/T000/B000/XXXX" },
  { id: "discord", label: "Discord", hint: "Channel webhook", urlHint: "https://discord.com/api/webhooks/ID/TOKEN" },
  { id: "telegram", label: "Telegram", hint: "Bot API sendMessage", urlHint: "https://api.telegram.org/bot<TOKEN>/sendMessage" },
] as const;

function providerLabel(kind: string) {
  const found = PROVIDERS.find((item) => item.id === (kind === "webhook" ? "custom" : kind));
  return found?.label ?? "Custom webhook";
}

type Draft = {
  id?: string;
  name: string;
  kind: string;
  url: string;
  chat_id: string;
  secret: string;
  events: string[];
  enabled: boolean;
};

const emptyDraft: Draft = {
  name: "",
  kind: "custom",
  url: "",
  chat_id: "",
  secret: "",
  events: [...ALL_EVENTS],
  enabled: true,
};

export function Alerts() {
  const fleet = useFleet();
  const toast = useToast();
  const queryClient = useQueryClient();
  const [draft, setDraft] = useState<Draft | null>(null);
  const [busy, setBusy] = useState(false);
  const [testing, setTesting] = useState<string | null>(null);
  const [deleting, setDeleting] = useState<NotificationChannel | null>(null);
  const [revealed, setRevealed] = useState<{ name: string; secret: string } | null>(null);

  const settingsQuery = useQuery({
    queryKey: ["alerts", fleet.base, fleet.hasToken],
    queryFn: loadAlertSettings,
    enabled: fleet.isLive && fleet.hasToken,
    retry: false,
    staleTime: 15_000,
  });
  const channels = settingsQuery.data?.channels ?? [];
  const deliveries = settingsQuery.data?.deliveries ?? [];
  const events = settingsQuery.data?.events?.length ? settingsQuery.data.events : ALL_EVENTS;
  const error = settingsQuery.error instanceof Error ? settingsQuery.error.message : null;

  const refresh = async () => {
    await settingsQuery.refetch();
  };

  const openCreate = () => setDraft({ ...emptyDraft });
  const openEdit = (channel: NotificationChannel) =>
    setDraft({
      id: channel.id,
      name: channel.name,
      kind: channel.kind === "webhook" ? "custom" : channel.kind,
      url: channel.url,
      chat_id: channel.chat_id ?? "",
      secret: "",
      events: channel.events,
      enabled: channel.enabled,
    });

  const save = async () => {
    if (!draft) return;
    if (!draft.name.trim() || !draft.url.trim()) {
      toast.push("Missing details", "Give the channel a name and a reachable URL.", "error");
      return;
    }
    if (draft.kind === "telegram" && !draft.chat_id.trim()) {
      toast.push("Missing chat id", "Telegram needs the target chat id (for example 123456789 or @channelname).", "error");
      return;
    }
    setBusy(true);
    const payload: AlertChannelInput = {
      name: draft.name.trim(),
      kind: draft.kind,
      url: draft.url.trim(),
      chat_id: draft.kind === "telegram" ? draft.chat_id.trim() : "",
      secret: draft.kind === "custom" ? draft.secret.trim() || undefined : undefined,
      events: draft.events,
      enabled: draft.enabled,
    };
    try {
      if (draft.id) {
        await updateAlertChannel(draft.id, payload);
        toast.push("Webhook updated", `${payload.name} is saved.`, "success");
      } else {
        const result = await createAlertChannel(payload);
        if (result.signing_secret) {
          setRevealed({ name: result.channel.name, secret: result.signing_secret });
        } else {
          toast.push("Webhook added", `${result.channel.name} will receive selected alerts.`, "success");
        }
      }
      setDraft(null);
      await refresh();
      await queryClient.invalidateQueries({ queryKey: ["fleet"] });
    } catch (caught) {
      toast.push("Could not save webhook", caught instanceof Error ? caught.message : String(caught), "error");
    } finally {
      setBusy(false);
    }
  };

  const test = async (channel: NotificationChannel) => {
    setTesting(channel.id);
    try {
      const result = await testAlertChannel(channel.id);
      toast.push(
        "Test delivered",
        `${channel.name} answered ${result.status_code ?? 200} in ${result.attempts} attempt${result.attempts === 1 ? "" : "s"}.`,
        "success",
      );
    } catch (caught) {
      const message = caught instanceof Error ? caught.message : String(caught);
      toast.push(
        "Test failed",
        message.includes("not accepted")
          ? "The receiver did not accept the test. Check the URL and that the receiver answers POST."
          : message,
        "error",
      );
    } finally {
      setTesting(null);
      await refresh();
    }
  };

  const toggle = async (channel: NotificationChannel) => {
    try {
      await updateAlertChannel(channel.id, {
        name: channel.name,
        kind: channel.kind === "webhook" ? "custom" : channel.kind,
        url: channel.url,
        chat_id: channel.chat_id ?? "",
        events: channel.events,
        enabled: !channel.enabled,
      });
      toast.push(channel.enabled ? "Webhook paused" : "Webhook enabled", channel.name, "success");
      await refresh();
    } catch (caught) {
      toast.push("Could not update webhook", caught instanceof Error ? caught.message : String(caught), "error");
    }
  };

  const remove = async () => {
    if (!deleting) return;
    setBusy(true);
    try {
      await deleteAlertChannel(deleting.id);
      toast.push("Webhook deleted", deleting.name, "success");
      setDeleting(null);
      await refresh();
    } catch (caught) {
      toast.push("Could not delete webhook", caught instanceof Error ? caught.message : String(caught), "error");
    } finally {
      setBusy(false);
    }
  };

  const copy = async (value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      toast.push("Copied", "The signing secret is on your clipboard.", "success");
    } catch {
      toast.push("Copy failed", "Select the value and copy it by hand.", "error");
    }
  };

  const delivered = deliveries.filter((item) => item.status === "delivered").length;
  const failed = deliveries.filter((item) => item.status === "failed").length;

  return (
    <div className="space-y-4">
      <PageHeader
        title="Alerts"
        subtitle="Signed webhooks plus Slack, Discord and Telegram channels tell the people who run the fleet when a patch fails or a rollout pauses."
        badges={
          <>
            <Badge tone={channels.length ? "accent" : "neutral"} dot>
              {channels.length} channel{channels.length === 1 ? "" : "s"}
            </Badge>
            {deliveries.length > 0 && (
              <Badge tone={failed > 0 ? "amber" : "accent"}>
                {delivered} delivered · {failed} failed
              </Badge>
            )}
          </>
        }
        actions={
          <>
            <button className="btn" onClick={refresh} disabled={settingsQuery.isFetching}>
              {settingsQuery.isFetching ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <RefreshCw className="h-3.5 w-3.5" />
              )}
              Refresh
            </button>
            <button className="btn-primary" onClick={openCreate} disabled={!fleet.isLive}>
              <Plus className="h-3.5 w-3.5" />
              Add channel
            </button>
          </>
        }
      />

      {!fleet.isLive && (
        <Card>
          <EmptyState
            icon={<BellRing className="h-4 w-4" />}
            title="Connect a control plane to manage alerts"
            body="Alert channels and their delivery history live on the server, so sign in first."
          />
        </Card>
      )}

      {error && (
        <div className="rounded-xl border border-danger/30 bg-danger/[0.06] px-4 py-3 text-[11.5px] text-danger">
          {error}
        </div>
      )}

      <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_360px]">
        <div className="space-y-4">
          <Card
            title="Alert channels"
            subtitle="Custom webhooks are signed over the raw body; Slack, Discord and Telegram receive native message payloads."
            action={
              <Badge tone="neutral">
                {channels.filter((channel) => channel.enabled).length} enabled
              </Badge>
            }
            bodyClass="p-0"
          >
            {channels.length === 0 ? (
              <div className="p-4">
                <EmptyState
                  icon={<Webhook className="h-4 w-4" />}
                  title="No alert channels yet"
                  body="Add a custom signed webhook, or connect Slack, Discord or Telegram. Failed patches and automatic rollout pauses are delivered as JSON or a chat message."
                  action={
                    <button className="btn-primary" onClick={openCreate} disabled={!fleet.isLive}>
                      <Plus className="h-3.5 w-3.5" /> Add the first channel
                    </button>
                  }
                />
              </div>
            ) : (
              <div className="divide-y divide-softline">
                {channels.map((channel) => (
                  <div key={channel.id} className="p-4">
                    <div className="flex flex-wrap items-start justify-between gap-3">
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="text-[12.5px] font-semibold text-ink">{channel.name}</span>
                          <Badge tone={channel.enabled ? "accent" : "neutral"} dot>
                            {channel.enabled ? "Enabled" : "Paused"}
                          </Badge>
                          <Badge tone="neutral">{providerLabel(channel.kind)}</Badge>
                          {(channel.kind === "custom" || channel.kind === "webhook") &&
                            (channel.secret_set ? (
                              <Badge tone="neutral">
                                <ShieldCheck className="h-3 w-3" /> Signed
                              </Badge>
                            ) : (
                              <Badge tone="amber">Unsigned</Badge>
                            ))}
                        </div>
                        <div className="mt-1 truncate font-mono text-[10.5px] text-muted">{channel.url}</div>
                        {channel.kind === "telegram" && channel.chat_id && (
                          <div className="mt-0.5 text-[10px] text-muted">Chat ID: <span className="font-mono">{channel.chat_id}</span></div>
                        )}
                        <div className="mt-2 flex flex-wrap gap-1.5">
                          {channel.events.map((event) => (
                            <span
                              key={event}
                              className="rounded border border-line bg-raised px-1.5 py-0.5 text-[10px] text-soft"
                            >
                              {EVENT_LABELS[event] ?? event}
                            </span>
                          ))}
                        </div>
                      </div>
                      <div className="flex shrink-0 flex-wrap items-center gap-1.5">
                        <Toggle checked={channel.enabled} onChange={() => toggle(channel)} label="Enabled" />
                        <button
                          className="btn h-7 px-2 text-[10.5px]"
                          onClick={() => test(channel)}
                          disabled={testing === channel.id}
                        >
                          {testing === channel.id ? (
                            <Loader2 className="h-3 w-3 animate-spin" />
                          ) : (
                            <Send className="h-3 w-3" />
                          )}
                          Test
                        </button>
                        <button className="btn h-7 px-2 text-[10.5px]" onClick={() => openEdit(channel)}>
                          Edit
                        </button>
                        <button
                          className="btn h-7 px-2 text-[10.5px] text-danger hover:border-danger/40"
                          onClick={() => setDeleting(channel)}
                          aria-label={`Delete ${channel.name}`}
                        >
                          <Trash2 className="h-3 w-3" />
                        </button>
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </Card>

          <Card
            title="Delivery log"
            subtitle="The last 50 attempts, including test sends. Failures retry twice with a growing delay."
            bodyClass="p-0"
          >
            {deliveries.length === 0 ? (
              <div className="px-4 py-8 text-center text-[11.5px] text-muted">
                Nothing sent yet. Use Test on a channel to confirm the receiver is reachable.
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-[11px]">
                  <thead className="border-b border-softline text-[10px] uppercase tracking-wide text-muted">
                    <tr>
                      <th className="px-4 py-2 font-medium">When</th>
                      <th className="px-3 py-2 font-medium">Channel</th>
                      <th className="px-3 py-2 font-medium">Event</th>
                      <th className="px-3 py-2 font-medium">Subject</th>
                      <th className="px-3 py-2 font-medium">Result</th>
                      <th className="px-4 py-2 font-medium">Attempts</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-softline">
                    {deliveries.map((item) => (
                      <tr key={item.id} className="align-top">
                        <td className="whitespace-nowrap px-4 py-2 text-muted" title={fmtDateTime(item.created_at)}>
                          {relTime(item.created_at)}
                        </td>
                        <td className="px-3 py-2 text-soft">{item.channel_name}</td>
                        <td className="px-3 py-2 font-mono text-[10px] text-muted">{item.event}</td>
                        <td className="max-w-[240px] truncate px-3 py-2 text-soft" title={item.subject}>
                          {item.subject}
                        </td>
                        <td className="px-3 py-2">
                          {item.status === "delivered" ? (
                            <span className="inline-flex items-center gap-1 text-accent">
                              <CheckCircle2 className="h-3 w-3" />
                              {item.response_code ?? 200}
                            </span>
                          ) : (
                            <span
                              className="inline-flex items-center gap-1 text-danger"
                              title={item.error || undefined}
                            >
                              <XCircle className="h-3 w-3" />
                              {item.response_code ? `HTTP ${item.response_code}` : "No answer"}
                            </span>
                          )}
                        </td>
                        <td className="px-4 py-2 text-muted">{item.attempts}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Card>
        </div>

        <div className="space-y-4">
          <Card title="What arrives" subtitle="Custom webhooks get signed JSON; chat providers get a formatted message.">
            <div className="space-y-3 text-[11px] leading-relaxed text-muted">
              <div className="flex items-start gap-2">
                <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber" />
                <div>
                  <span className="font-medium text-soft">Patch failed</span> carries the endpoint, task,
                  patch, exit code and a short output tail.
                </div>
              </div>
              <div className="flex items-start gap-2">
                <XCircle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-danger" />
                <div>
                  <span className="font-medium text-soft">Rollout paused</span> fires when the failure
                  budget trips, with the ring, counts and reason.
                </div>
              </div>
              <div className="rounded-lg border border-line bg-raised/50 p-3 font-mono text-[10px] text-soft">
                POST /your-hook
                <br />
                X-OpenPatch-Event: patch.failed
                <br />
                X-OpenPatch-Timestamp: 1765000000
                <br />
                X-OpenPatch-Signature: sha256=…
              </div>
              <p>
                Signature = HMAC-SHA256(secret, timestamp + "." + raw body). Reject stale timestamps and
                compare with a constant-time check before trusting the event.
              </p>
            </div>
          </Card>

          <Card title="Good to know" subtitle="Alerts never block a patch job.">
            <ul className="space-y-2 text-[11px] leading-relaxed text-muted">
              <li className="flex gap-2">
                <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-accent" />
                Delivery is asynchronous with two retries after the first attempt.
              </li>
              <li className="flex gap-2">
                <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-accent" />
                Redirects are refused so a signed body cannot be replayed to another host.
              </li>
              <li className="flex gap-2">
                <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-accent" />
                Slack, Discord and Telegram channels post their native message format; no signing secret is required.
              </li>
              <li className="flex gap-2">
                <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-accent" />
                Signing secrets are sealed with the server master key and never shown after creation.
              </li>
            </ul>
          </Card>
        </div>
      </div>

      <Modal
        open={Boolean(draft)}
        onClose={() => setDraft(null)}
        title={draft?.id ? "Edit channel" : "Add channel"}
        subtitle="Choose a native chat provider or a custom signed webhook for your own relay."
        footer={
          <>
            <button className="btn" onClick={() => setDraft(null)} disabled={busy}>
              Cancel
            </button>
            <button className="btn-primary" onClick={save} disabled={busy}>
              {busy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Webhook className="h-3.5 w-3.5" />}
              {draft?.id ? "Save changes" : "Create webhook"}
            </button>
          </>
        }
      >
        {draft && (
          <div className="space-y-3">
            <div>
              <label className="label" htmlFor="alert-name">
                Name
              </label>
              <input
                id="alert-name"
                className="input mt-1"
                value={draft.name}
                onChange={(event) => setDraft({ ...draft, name: event.target.value })}
                placeholder="Ops chat relay"
              />
            </div>
            <div>
              <div className="label">Provider</div>
              <div className="mt-1 grid grid-cols-2 gap-2 sm:grid-cols-4">
                {PROVIDERS.map((provider) => (
                  <button
                    key={provider.id}
                    type="button"
                    onClick={() => setDraft({ ...draft, kind: provider.id })}
                    className={`rounded-lg border px-2.5 py-2 text-left text-[10.5px] transition ${
                      draft.kind === provider.id
                        ? "border-accent/50 bg-accent/10 text-ink"
                        : "border-line bg-raised/40 text-muted hover:text-soft"
                    }`}
                  >
                    <div className="font-medium">{provider.label}</div>
                    <div className="mt-0.5 text-[9px] opacity-75">{provider.hint}</div>
                  </button>
                ))}
              </div>
            </div>
            <div>
              <label className="label" htmlFor="alert-url">
                {draft.kind === "custom" ? "Webhook URL" : draft.kind === "telegram" ? "Telegram Bot API URL" : `${providerLabel(draft.kind)} webhook URL`}
              </label>
              <input
                id="alert-url"
                className="input mt-1 font-mono text-[11px]"
                value={draft.url}
                onChange={(event) => setDraft({ ...draft, url: event.target.value })}
                placeholder={PROVIDERS.find((item) => item.id === draft.kind)?.urlHint ?? ""}
              />
              {draft.kind === "telegram" && (
                <p className="mt-1 text-[10px] leading-relaxed text-muted">
                  Use your bot token in the URL: <span className="font-mono">https://api.telegram.org/bot&lt;TOKEN&gt;/sendMessage</span>
                </p>
              )}
            </div>
            {draft.kind === "telegram" && (
              <div>
                <label className="label" htmlFor="alert-chat-id">
                  Chat ID
                </label>
                <input
                  id="alert-chat-id"
                  className="input mt-1 font-mono text-[11px]"
                  value={draft.chat_id}
                  onChange={(event) => setDraft({ ...draft, chat_id: event.target.value })}
                  placeholder="123456789 or @channelname"
                />
                <p className="mt-1 text-[10px] leading-relaxed text-muted">
                  Telegram numeric chat ID or channel username. Send a message to the bot first, or add the bot to the channel.
                </p>
              </div>
            )}
            <div>
              <div className="label">Send me</div>
              <div className="mt-1 flex flex-wrap gap-2">
                {events.map((event) => {
                  const checked = draft.events.includes(event);
                  return (
                    <button
                      key={event}
                      type="button"
                      onClick={() =>
                        setDraft({
                          ...draft,
                          events: checked
                            ? draft.events.filter((item) => item !== event)
                            : [...draft.events, event],
                        })
                      }
                      className={`rounded-lg border px-2.5 py-1.5 text-[11px] transition ${
                        checked
                          ? "border-accent/40 bg-accent/10 text-accent"
                          : "border-line bg-raised/40 text-muted hover:text-soft"
                      }`}
                    >
                      {EVENT_LABELS[event] ?? event}
                    </button>
                  );
                })}
              </div>
            </div>
            {draft.kind === "custom" && (
            <div>
              <label className="label" htmlFor="alert-secret">
                Signing secret {draft.id ? "(leave blank to keep)" : "(optional)"}
              </label>
              <input
                id="alert-secret"
                className="input mt-1 font-mono text-[11px]"
                value={draft.secret}
                onChange={(event) => setDraft({ ...draft, secret: event.target.value })}
                placeholder={draft.id ? "Unchanged" : "Generated for you when blank"}
                type="password"
                autoComplete="off"
              />
              <p className="mt-1 text-[10.5px] leading-relaxed text-muted">
                The receiver uses this to verify the HMAC-SHA256 signature. It is stored sealed and shown
                once.
              </p>
            </div>
            )}
            <Toggle
              checked={draft.enabled}
              onChange={(next) => setDraft({ ...draft, enabled: next })}
              label="Enabled"
              description="Paused channels keep their settings and history but receive nothing."
            />
          </div>
        )}
      </Modal>

      <Modal
        open={Boolean(revealed)}
        onClose={() => setRevealed(null)}
        title="Copy the signing secret now"
        subtitle="This value is shown once. The receiver needs it to verify every alert."
      >
        {revealed && (
          <div className="space-y-3">
            <div className="rounded-lg border border-amber/30 bg-amber/[0.06] px-3 py-2 text-[11px] leading-relaxed text-amber">
              If you lose it, edit the webhook and set a new secret; the old one stops working.
            </div>
            <div className="flex gap-2">
              <input className="input font-mono text-[11px]" readOnly value={revealed.secret} />
              <button className="btn shrink-0" onClick={() => copy(revealed.secret)}>
                <Copy className="h-3.5 w-3.5" /> Copy
              </button>
            </div>
            <p className="text-[10.5px] leading-relaxed text-muted">
              Configure <span className="font-mono text-soft">X-OpenPatch-Signature</span> verification on{" "}
              {revealed.name} before the first real alert.
            </p>
          </div>
        )}
      </Modal>

      <Modal
        open={Boolean(deleting)}
        onClose={() => setDeleting(null)}
        title="Delete this webhook?"
        subtitle="Delivery history stays for audit; the endpoint stops receiving new events."
        footer={
          <>
            <button className="btn" onClick={() => setDeleting(null)} disabled={busy}>
              Cancel
            </button>
            <button className="btn-primary border-danger/40 bg-danger text-white" onClick={remove} disabled={busy}>
              {busy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Trash2 className="h-3.5 w-3.5" />}
              Delete webhook
            </button>
          </>
        }
      >
        <div className="text-[11.5px] text-muted">
          {deleting?.name} · <span className="font-mono text-[10.5px]">{deleting?.url}</span>
        </div>
      </Modal>
    </div>
  );
}
