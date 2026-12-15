export function bytes(value: number): string {
  if (!Number.isFinite(value) || value <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  const i = Math.min(Math.floor(Math.log(value) / Math.log(1024)), units.length - 1);
  const scaled = value / Math.pow(1024, i);
  const digits = scaled >= 100 ? 0 : scaled >= 10 ? 1 : 2;
  return `${scaled.toFixed(digits)} ${units[i]}`;
}

export function compact(value: number): string {
  if (value >= 1_000_000) return `${(value / 1_000_000).toFixed(1)}M`;
  if (value >= 10_000) return `${(value / 1_000).toFixed(1)}k`;
  return value.toLocaleString();
}

export function pct(value: number, digits = 0): string {
  return `${value.toFixed(digits)}%`;
}

export function relTime(iso?: string | null, secondsAgo?: number | null): string {
  let seconds = secondsAgo ?? null;
  if (seconds == null && iso) seconds = Math.max(0, (Date.now() - new Date(iso).getTime()) / 1000);
  if (seconds == null) return "Never";
  if (seconds < 45) return "just now";
  if (seconds < 90) return "1 min ago";
  if (seconds < 3600) return `${Math.round(seconds / 60)} min ago`;
  if (seconds < 7200) return "1 hour ago";
  if (seconds < 86400) return `${Math.round(seconds / 3600)} hours ago`;
  if (seconds < 172800) return "yesterday";
  if (seconds < 2_592_000) return `${Math.round(seconds / 86400)} days ago`;
  return fmtDate(iso ?? undefined);
}

export function fmtDate(iso?: string | null): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "—";
  return d.toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
}

export function fmtDateTime(iso?: string | null): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "—";
  return d.toLocaleString(undefined, {
    year: "numeric",
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

export function shortHash(hash?: string | null, head = 8, tail = 4): string {
  if (!hash) return "—";
  if (hash.length <= head + tail + 1) return hash;
  return `${hash.slice(0, head)}…${hash.slice(-tail)}`;
}

export type Tone = "neutral" | "accent" | "blue" | "amber" | "danger" | "violet" | "cyan";

export function severityTone(severity?: string | null): Tone {
  switch ((severity ?? "").toLowerCase()) {
    case "critical":
      return "danger";
    case "high":
      return "amber";
    case "medium":
      return "blue";
    case "low":
      return "neutral";
    default:
      return "neutral";
  }
}

export function statusTone(status?: string | null): Tone {
  const s = (status ?? "").toLowerCase();
  if (["online", "ok", "valid", "verified", "cached", "installed", "completed", "succeeded", "active", "pass", "connected"].includes(s)) return "accent";
  if (["patching", "installing", "downloading", "queued", "running", "scheduled", "approved", "caching", "pending", "dispatching"].includes(s)) return "blue";
  if (["reboot_required", "expiring", "used", "paused", "warning", "degraded", "blocked"].includes(s)) return "amber";
  if (["offline", "failed", "revoked", "expired", "error", "rejected"].includes(s)) return "danger";
  return "neutral";
}

export function humanStatus(status?: string | null): string {
  if (!status) return "Unknown";
  return status
    .replace(/_/g, " ")
    .replace(/\b\w/g, (c) => c.toUpperCase());
}

export function osLabel(os?: string | null): string {
  switch ((os ?? "").toLowerCase()) {
    case "windows":
      return "Windows";
    case "linux":
      return "Linux";
    case "macos":
    case "darwin":
      return "macOS";
    case "android":
      return "Android";
    default:
      return os || "Unknown";
  }
}

export function ringLabel(rings: { id: string; name: string }[], id?: string | null): string {
  if (!id) return "Unassigned";
  return rings.find((r) => r.id === id)?.name ?? id.replace(/^ring-/, "").replace(/\b\w/g, (c) => c.toUpperCase());
}

export function ringTone(rings: { id: string; name: string }[], id?: string | null): Tone {
  const name = ringLabel(rings, id).toLowerCase();
  if (name.includes("canary")) return "violet";
  if (name.includes("pilot")) return "blue";
  if (name.includes("production")) return "accent";
  return "neutral";
}

export function initials(name?: string | null): string {
  if (!name) return "OP";
  const parts = name.split(/[\s.@]+/).filter(Boolean);
  return (parts[0]?.[0] ?? "O").toUpperCase() + (parts[1]?.[0] ?? "P").toUpperCase();
}

export function humanAction(action?: string | null): string {
  if (!action) return "—";
  const map: Record<string, string> = {
    "patch.push": "Patch pushed",
    "patch.approve": "Patch approved",
    "patch.cache": "Patch cached",
    "patch.rollback": "Patch rolled back",
    "rollout.pause": "Rollout paused",
    "rollout.resume": "Rollout resumed",
    "feed.sync": "Feeds synced",
    "certificate.issue": "Certificate issued",
    "certificate.revoke": "Certificate revoked",
    "token.create": "Enrollment token created",
    "token.revoke": "Enrollment token revoked",
    "api_token.created": "API token created",
    "api_token.revoked": "API token revoked",
    "api_token.used": "API token used",
    "node.reboot_requested": "Reboot requested",
    "node.reboot_completed": "Reboot completed",
    "airgap.export": "Air-gap bundle exported",
    "airgap.import": "Air-gap bundle imported",
    "ai.brief": "AI brief generated",
    "user.login": "User signed in",
    "directory.sync": "Directory synced",
    "node.host_reboot_requested": "Host restart requested",
    "integrations.proxmox_saved": "Proxmox settings saved",
    "integrations.proxmox_tested": "Proxmox connection tested",
    "integrations.proxmox_discovered": "Proxmox guests mapped",
    "deployment.create": "Deployment created",
  };
  return map[action] ?? action.replace(/[._]/g, " ").replace(/\b\w/g, (c) => c.toUpperCase());
}

export function downloadCsv(filename: string, rows: Array<Record<string, unknown>>) {
  if (!rows.length) return;
  const headers = Object.keys(rows[0]);
  const escape = (value: unknown) => {
    const text = value == null ? "" : typeof value === "object" ? JSON.stringify(value) : String(value);
    return `"${text.replace(/"/g, '""')}"`;
  };
  const csv = [headers.join(","), ...rows.map((row) => headers.map((h) => escape(row[h])).join(","))].join("\n");
  const blob = new Blob([csv], { type: "text/csv;charset=utf-8" });
  const link = document.createElement("a");
  link.href = URL.createObjectURL(blob);
  link.download = filename;
  link.click();
  URL.revokeObjectURL(link.href);
}

export function cronDescription(cron?: string | null): string {
  if (!cron) return "No window";
  const parts = cron.trim().split(/\s+/);
  if (parts.length !== 5) return cron;
  const [minute, hour, , , dow] = parts;
  const dayNames = ["Sundays", "Mondays", "Tuesdays", "Wednesdays", "Thursdays", "Fridays", "Saturdays"];

  const timeLabel = () => {
    if (minute === "*" && hour === "*") return "every minute";
    if (minute.startsWith("*/") && hour === "*") return `every ${minute.slice(2)} minutes`;
    if (hour === "*") return `every hour at :${minute.padStart(2, "0")}`;
    if (!/^\d+$/.test(minute) || !/^\d+$/.test(hour)) return null;
    return `${hour.padStart(2, "0")}:${minute.padStart(2, "0")}`;
  };

  const dayLabel = () => {
    if (dow === "*") return "Daily";
    if (dow === "1-5") return "Weekdays";
    if (dow === "0,6" || dow === "6,0" || dow === "0,6,7") return "Weekends";
    const days: string[] = [];
    for (const item of dow.split(",")) {
      if (/^\d+$/.test(item)) {
        const index = Number(item) % 7;
        days.push(dayNames[index]);
      } else if (/^\d+-\d+$/.test(item)) {
        const [start, end] = item.split("-").map(Number);
        for (let value = start; value <= end; value += 1) days.push(dayNames[value % 7]);
      } else {
        return null;
      }
    }
    const unique = [...new Set(days)];
    if (!unique.length) return null;
    if (unique.length === 1) return unique[0];
    return `${unique.slice(0, -1).join(", ")} and ${unique[unique.length - 1]}`;
  };

  const time = timeLabel();
  const day = dayLabel();
  if (!time || !day) return cron;
  if (day === "Daily") return `Daily at ${time}`;
  return `${day} at ${time}`;
}

export function rebootPolicyLabel(policy?: string | null): string {
  switch (policy) {
    case "auto_if_required":
      return "Reboot automatically when required";
    case "prompt_user_deferrable":
      return "Prompt the user, allow deferral";
    case "never":
      return "Never reboot automatically";
    default:
      return "Not set";
  }
}
