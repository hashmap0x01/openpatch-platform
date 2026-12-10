import { useEffect, useId, useState, type CSSProperties, type ReactNode } from "react";
import { createPortal } from "react-dom";
import {
  ArrowDownRight,
  ArrowUpRight,
  Check,
  Copy,
  Inbox,
  Minus,
  Search,
  X,
} from "lucide-react";
import type { Tone } from "@/lib/format";

export const toneText: Record<Tone, string> = {
  neutral: "text-soft",
  accent: "text-accent",
  blue: "text-blue",
  amber: "text-amber",
  danger: "text-danger",
  violet: "text-violet",
  cyan: "text-cyan",
};

export const toneBg: Record<Tone, string> = {
  neutral: "bg-muted",
  accent: "bg-accent",
  blue: "bg-blue",
  amber: "bg-amber",
  danger: "bg-danger",
  violet: "bg-violet",
  cyan: "bg-cyan",
};

const badgeStyles: Record<Tone, string> = {
  neutral: "border-line bg-raised text-soft",
  accent: "border-accent/25 bg-accent/10 text-accent",
  blue: "border-blue/25 bg-blue/10 text-blue",
  amber: "border-amber/25 bg-amber/10 text-amber",
  danger: "border-danger/25 bg-danger/10 text-danger",
  violet: "border-violet/25 bg-violet/10 text-violet",
  cyan: "border-cyan/25 bg-cyan/10 text-cyan",
};

export function Badge({
  tone = "neutral",
  children,
  dot,
  className = "",
}: {
  tone?: Tone;
  children: ReactNode;
  dot?: boolean;
  className?: string;
}) {
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 text-[10.5px] font-medium leading-4 ${badgeStyles[tone]} ${className}`}
    >
      {dot && <span className={`h-1.5 w-1.5 rounded-full ${toneBg[tone]}`} />}
      {children}
    </span>
  );
}

export function Card({
  title,
  subtitle,
  action,
  children,
  className = "",
  bodyClass = "p-4",
  id,
}: {
  title?: ReactNode;
  subtitle?: ReactNode;
  action?: ReactNode;
  children: ReactNode;
  className?: string;
  bodyClass?: string;
  id?: string;
}) {
  return (
    <section id={id} className={`panel min-w-0 ${className}`}>
      {(title || action) && (
        <header className="flex items-start justify-between gap-3 border-b border-softline px-4 py-3">
          <div className="min-w-0">
            {title && <h2 className="text-[13px] font-semibold text-ink">{title}</h2>}
            {subtitle && (
              <p className="mt-0.5 text-[11.5px] leading-relaxed text-muted">{subtitle}</p>
            )}
          </div>
          {action && <div className="flex shrink-0 items-center gap-2">{action}</div>}
        </header>
      )}
      <div className={bodyClass}>{children}</div>
    </section>
  );
}

export function Sparkline({
  points,
  tone = "accent",
  height = 34,
  width = 120,
  className = "",
}: {
  points: number[];
  tone?: Tone;
  height?: number;
  width?: number;
  className?: string;
}) {
  const min = Math.min(...points);
  const max = Math.max(...points);
  const span = max - min || 1;
  const step = width / Math.max(1, points.length - 1);
  const coords = points.map((p, i) => `${(i * step).toFixed(1)},${(height - 3 - ((p - min) / span) * (height - 8)).toFixed(1)}`);
  const color = {
    neutral: "rgb(var(--muted))",
    accent: "rgb(var(--accent))",
    blue: "rgb(var(--blue))",
    amber: "rgb(var(--amber))",
    danger: "rgb(var(--danger))",
    violet: "rgb(var(--violet))",
    cyan: "rgb(var(--cyan))",
  }[tone];
  const id = useId().replace(/:/g, "");
  return (
    <svg
      viewBox={`0 0 ${width} ${height}`}
      width={width}
      height={height}
      className={`shrink-0 ${className}`}
      aria-hidden="true"
    >
      <defs>
        <linearGradient id={`sg-${id}`} x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stopColor={color} stopOpacity="0.22" />
          <stop offset="100%" stopColor={color} stopOpacity="0" />
        </linearGradient>
      </defs>
      <polygon
        points={`0,${height} ${coords.join(" ")} ${width},${height}`}
        fill={`url(#sg-${id})`}
      />
      <polyline
        points={coords.join(" ")}
        fill="none"
        stroke={color}
        strokeWidth="1.6"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

export function StatCard({
  label,
  value,
  hint,
  icon,
  tone = "accent",
  points,
  trend,
}: {
  label: string;
  value: ReactNode;
  hint?: ReactNode;
  icon?: ReactNode;
  tone?: Tone;
  points?: number[];
  trend?: { direction: "up" | "down" | "flat"; label: string; good?: boolean };
}) {
  const TrendIcon =
    trend?.direction === "up" ? ArrowUpRight : trend?.direction === "down" ? ArrowDownRight : Minus;
  return (
    <div className="panel relative overflow-hidden p-4">
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <div className="flex items-center gap-2 whitespace-nowrap text-muted">
            {icon && <span className={`${toneText[tone]}`}>{icon}</span>}
            <span className="text-[11px] font-medium">{label}</span>
          </div>
          <div className="mt-2 text-[26px] font-semibold leading-none tracking-tight text-ink tabular">
            {value}
          </div>
          {hint && <div className="mt-2 text-[11px] text-muted">{hint}</div>}
        </div>
        {points && (
          <div className="hidden sm:block">
            <Sparkline points={points} tone={tone} width={84} className="mt-1 opacity-90" />
          </div>
        )}
      </div>
      {trend && (
        <div
          className={`mt-3 inline-flex items-center gap-1 text-[10.5px] font-medium ${
            trend.good === false ? "text-danger" : "text-accent"
          }`}
        >
          <TrendIcon className="h-3 w-3" />
          {trend.label}
        </div>
      )}
    </div>
  );
}

export function ProgressBar({
  value,
  tone = "accent",
  className = "",
  showTrack = true,
}: {
  value: number;
  tone?: Tone;
  className?: string;
  showTrack?: boolean;
}) {
  return (
    <div
      className={`h-1.5 w-full overflow-hidden rounded-full ${showTrack ? "bg-softline" : ""} ${className}`}
    >
      <div
        className={`h-full rounded-full transition-[width] duration-500 ${toneBg[tone]}`}
        style={{ width: `${Math.min(100, Math.max(0, value))}%` }}
      />
    </div>
  );
}

export function Gauge({
  value,
  size = 132,
  label,
  tone = "accent",
  caption,
}: {
  value: number;
  size?: number;
  label?: string;
  tone?: Tone;
  caption?: string;
}) {
  const stroke = 9;
  const radius = (size - stroke) / 2;
  const circumference = 2 * Math.PI * radius;
  const clamped = Math.min(100, Math.max(0, value));
  const color = {
    neutral: "rgb(var(--muted))",
    accent: "rgb(var(--accent))",
    blue: "rgb(var(--blue))",
    amber: "rgb(var(--amber))",
    danger: "rgb(var(--danger))",
    violet: "rgb(var(--violet))",
    cyan: "rgb(var(--cyan))",
  }[tone];
  return (
    <div className="flex items-center gap-4">
      <div className="relative shrink-0" style={{ width: size, height: size }}>
        <svg width={size} height={size} className="-rotate-90">
          <circle
            cx={size / 2}
            cy={size / 2}
            r={radius}
            fill="none"
            stroke="rgb(var(--line))"
            strokeWidth={stroke}
          />
          <circle
            cx={size / 2}
            cy={size / 2}
            r={radius}
            fill="none"
            stroke={color}
            strokeWidth={stroke}
            strokeLinecap="round"
            strokeDasharray={`${(clamped / 100) * circumference} ${circumference}`}
            className="transition-all duration-700"
          />
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center">
          <span className="text-[24px] font-semibold leading-none text-ink tabular">
            {Math.round(clamped)}%
          </span>
          {label && <span className="mt-1 text-[9.5px] uppercase tracking-wider text-muted">{label}</span>}
        </div>
      </div>
      {caption && (
        <div className="min-w-0 text-[11.5px] leading-relaxed text-muted">{caption}</div>
      )}
    </div>
  );
}

export function Drawer({
  open,
  onClose,
  title,
  subtitle,
  badges,
  children,
  footer,
  width = "max-w-[620px]",
}: {
  open: boolean;
  onClose: () => void;
  title: ReactNode;
  subtitle?: ReactNode;
  badges?: ReactNode;
  children: ReactNode;
  footer?: ReactNode;
  width?: string;
}) {
  useEffect(() => {
    if (!open) return;
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") onClose();
    };
    document.addEventListener("keydown", onKey);
    const previous = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    return () => {
      document.removeEventListener("keydown", onKey);
      document.body.style.overflow = previous;
    };
  }, [open, onClose]);

  if (!open) return null;
  return createPortal(
    <div className="fixed inset-0 z-[60] flex justify-end">
      <button
        className="absolute inset-0 animate-fade-in bg-black/45 backdrop-blur-[2px]"
        onClick={onClose}
        aria-label="Close details"
      />
      <aside
        className={`relative flex h-full w-full ${width} animate-slide-in flex-col border-l border-line bg-surface shadow-drawer`}
        role="dialog"
        aria-modal="true"
      >
        <header className="flex items-start justify-between gap-3 border-b border-softline px-5 py-4">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="text-[16px] font-semibold text-ink">{title}</h2>
              {badges}
            </div>
            {subtitle && <div className="mt-1 text-[11.5px] text-muted">{subtitle}</div>}
          </div>
          <button className="btn-ghost shrink-0" onClick={onClose} aria-label="Close">
            <X className="h-4 w-4" />
          </button>
        </header>
        <div className="min-h-0 flex-1 overflow-y-auto">{children}</div>
        {footer && (
          <footer className="flex items-center justify-between gap-3 border-t border-softline bg-canvas/40 px-5 py-3">
            {footer}
          </footer>
        )}
      </aside>
    </div>,
    document.body,
  );
}

export function Modal({
  open,
  onClose,
  title,
  subtitle,
  children,
  footer,
  width = "max-w-lg",
}: {
  open: boolean;
  onClose: () => void;
  title: ReactNode;
  subtitle?: ReactNode;
  children: ReactNode;
  footer?: ReactNode;
  width?: string;
}) {
  useEffect(() => {
    if (!open) return;
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") onClose();
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [open, onClose]);
  if (!open) return null;
  return createPortal(
    <div className="fixed inset-0 z-[70] flex items-center justify-center p-4">
      <button className="absolute inset-0 bg-black/50 backdrop-blur-[2px]" onClick={onClose} aria-label="Close dialog" />
      <div className={`relative w-full ${width} animate-rise rounded-2xl border border-line bg-surface shadow-drawer`} role="dialog" aria-modal="true">
        <header className="flex items-start justify-between gap-3 border-b border-softline px-5 py-4">
          <div>
            <h2 className="text-[14px] font-semibold text-ink">{title}</h2>
            {subtitle && <div className="mt-1 text-[11.5px] text-muted">{subtitle}</div>}
          </div>
          <button className="btn-ghost" onClick={onClose} aria-label="Close">
            <X className="h-4 w-4" />
          </button>
        </header>
        <div className="px-5 py-4">{children}</div>
        {footer && (
          <footer className="flex items-center justify-end gap-2 border-t border-softline px-5 py-3">
            {footer}
          </footer>
        )}
      </div>
    </div>,
    document.body,
  );
}

export function EmptyState({
  title,
  body,
  action,
  icon,
}: {
  title: string;
  body: string;
  action?: ReactNode;
  icon?: ReactNode;
}) {
  return (
    <div className="flex flex-col items-center justify-center rounded-xl border border-dashed border-line bg-raised/30 px-6 py-10 text-center">
      <div className="mb-3 flex h-10 w-10 items-center justify-center rounded-full border border-line bg-surface text-muted">
        {icon ?? <Inbox className="h-4 w-4" />}
      </div>
      <div className="text-[13px] font-semibold text-ink">{title}</div>
      <p className="mt-1 max-w-sm text-[11.5px] leading-relaxed text-muted">{body}</p>
      {action && <div className="mt-4">{action}</div>}
    </div>
  );
}

export function Tabs({
  tabs,
  value,
  onChange,
  className = "",
}: {
  tabs: Array<{ id: string; label: string; count?: number }>;
  value: string;
  onChange: (id: string) => void;
  className?: string;
}) {
  return (
    <div className={`flex flex-wrap items-center gap-1 border-b border-softline ${className}`} role="tablist">
      {tabs.map((tab) => {
        const active = tab.id === value;
        return (
          <button
            key={tab.id}
            role="tab"
            aria-selected={active}
            onClick={() => onChange(tab.id)}
            className={`relative -mb-px flex items-center gap-1.5 border-b-2 px-3 py-2 text-[12px] font-medium transition ${
              active
                ? "border-accent text-ink"
                : "border-transparent text-muted hover:text-soft"
            }`}
          >
            {tab.label}
            {tab.count !== undefined && (
              <span className="rounded-full bg-raised px-1.5 py-0.5 text-[9.5px] text-muted tabular">
                {tab.count}
              </span>
            )}
          </button>
        );
      })}
    </div>
  );
}

export function Toggle({
  checked,
  onChange,
  label,
  description,
}: {
  checked: boolean;
  onChange: (next: boolean) => void;
  label?: string;
  description?: string;
}) {
  const control = (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={label}
      onClick={() => onChange(!checked)}
      className={`relative h-5 w-9 shrink-0 rounded-full border transition ${
        checked ? "border-accent/50 bg-accent/80" : "border-line bg-raised"
      }`}
    >
      <span
        className={`absolute top-0.5 h-3.5 w-3.5 rounded-full bg-white shadow transition-all ${
          checked ? "left-[18px]" : "left-0.5"
        }`}
      />
    </button>
  );
  if (!label && !description) return control;
  return (
    <div className="flex items-start justify-between gap-3">
      <div>
        {label && <div className="text-[12px] font-medium text-ink">{label}</div>}
        {description && <div className="mt-0.5 text-[11px] text-muted">{description}</div>}
      </div>
      {control}
    </div>
  );
}

export function CopyButton({
  value,
  label = "Copy",
  className = "",
}: {
  value: string;
  label?: string;
  className?: string;
}) {
  const [copied, setCopied] = useState(false);
  return (
    <button
      className={`btn-ghost ${className}`}
      onClick={async () => {
        try {
          await navigator.clipboard.writeText(value);
          setCopied(true);
          window.setTimeout(() => setCopied(false), 1600);
        } catch {
          setCopied(false);
        }
      }}
      title={label}
    >
      {copied ? <Check className="h-3.5 w-3.5 text-accent" /> : <Copy className="h-3.5 w-3.5" />}
      <span className="hidden sm:inline">{copied ? "Copied" : label}</span>
    </button>
  );
}

export function SearchBox({
  value,
  onChange,
  placeholder = "Search",
  className = "",
}: {
  value: string;
  onChange: (value: string) => void;
  placeholder?: string;
  className?: string;
}) {
  return (
    <div className={`relative ${className}`}>
      <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-faint" />
      <input
        className="input h-9 pl-8 pr-8"
        value={value}
        onChange={(event) => onChange(event.target.value)}
        placeholder={placeholder}
        aria-label={placeholder}
      />
      {value && (
        <button
          className="absolute right-2 top-1/2 -translate-y-1/2 text-faint hover:text-ink"
          onClick={() => onChange("")}
          aria-label="Clear search"
        >
          <X className="h-3.5 w-3.5" />
        </button>
      )}
    </div>
  );
}

export function Skeleton({ className = "", style }: { className?: string; style?: CSSProperties }) {
  return <div className={`animate-pulse rounded-md bg-raised ${className}`} style={style} />;
}

export function KeyValue({
  items,
  columns = 2,
}: {
  items: Array<{ label: string; value: ReactNode; mono?: boolean }>;
  columns?: 1 | 2 | 3;
}) {
  return (
    <dl
      className={`grid gap-x-6 gap-y-3 ${
        columns === 3 ? "sm:grid-cols-3" : columns === 2 ? "sm:grid-cols-2" : ""
      }`}
    >
      {items.map((item) => (
        <div key={item.label} className="min-w-0">
          <dt className="label">{item.label}</dt>
          <dd className={`mt-1 truncate text-[12px] text-soft ${item.mono ? "font-mono text-[11px]" : ""}`}>
            {item.value ?? "—"}
          </dd>
        </div>
      ))}
    </dl>
  );
}
