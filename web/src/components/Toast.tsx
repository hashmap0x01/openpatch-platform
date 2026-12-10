import {
  createContext,
  useCallback,
  useContext,
  useMemo,
  useState,
  type ReactNode,
} from "react";
import { createPortal } from "react-dom";
import { AlertTriangle, CheckCircle2, Info, X, XCircle } from "lucide-react";

type ToastTone = "success" | "error" | "info";
interface ToastItem {
  id: number;
  title: string;
  body?: string;
  tone: ToastTone;
}
interface ToastApi {
  push: (title: string, body?: string, tone?: ToastTone) => void;
}
const ToastContext = createContext<ToastApi>({ push: () => {} });

export function useToast() {
  return useContext(ToastContext);
}

let counter = 0;

export function ToastProvider({ children }: { children: ReactNode }) {
  const [items, setItems] = useState<ToastItem[]>([]);
  const push = useCallback((title: string, body?: string, tone: ToastTone = "info") => {
    const id = ++counter;
    setItems((prev) => [...prev.slice(-3), { id, title, body, tone }]);
    window.setTimeout(() => {
      setItems((prev) => prev.filter((item) => item.id !== id));
    }, 4800);
  }, []);
  const api = useMemo(() => ({ push }), [push]);
  return (
    <ToastContext.Provider value={api}>
      {children}
      {createPortal(
        <div className="pointer-events-none fixed bottom-4 right-4 z-[80] flex w-[min(92vw,380px)] flex-col gap-2">
          {items.map((item) => {
            const Icon =
              item.tone === "success" ? CheckCircle2 : item.tone === "error" ? XCircle : Info;
            const color =
              item.tone === "success"
                ? "text-accent"
                : item.tone === "error"
                  ? "text-danger"
                  : "text-blue";
            return (
              <div
                key={item.id}
                className="pointer-events-auto animate-rise rounded-xl border border-line bg-surface p-3 shadow-drawer"
                role="status"
              >
                <div className="flex items-start gap-2.5">
                  <Icon className={`mt-0.5 h-4 w-4 shrink-0 ${color}`} />
                  <div className="min-w-0 flex-1">
                    <div className="text-[12.5px] font-semibold text-ink">{item.title}</div>
                    {item.body && (
                      <div className="mt-0.5 text-[11.5px] leading-relaxed text-muted">
                        {item.body}
                      </div>
                    )}
                  </div>
                  <button
                    className="rounded p-0.5 text-faint transition hover:text-ink"
                    onClick={() => setItems((prev) => prev.filter((t) => t.id !== item.id))}
                    aria-label="Dismiss"
                  >
                    <X className="h-3.5 w-3.5" />
                  </button>
                </div>
              </div>
            );
          })}
        </div>,
        document.body,
      )}
    </ToastContext.Provider>
  );
}

export function InlineAlert({
  tone = "amber",
  title,
  children,
  action,
}: {
  tone?: "amber" | "danger" | "info" | "accent";
  title: string;
  children?: ReactNode;
  action?: ReactNode;
}) {
  const styles = {
    amber: "border-amber/25 bg-amber/[0.06] text-amber",
    danger: "border-danger/25 bg-danger/[0.06] text-danger",
    info: "border-blue/25 bg-blue/[0.06] text-blue",
    accent: "border-accent/25 bg-accent/[0.06] text-accent",
  }[tone];
  const Icon = tone === "danger" ? AlertTriangle : tone === "accent" ? CheckCircle2 : Info;
  return (
    <div className={`flex flex-wrap items-start gap-3 rounded-xl border px-4 py-3 ${styles}`}>
      <Icon className="mt-0.5 h-4 w-4 shrink-0" />
      <div className="min-w-0 flex-1">
        <div className="text-[12.5px] font-semibold">{title}</div>
        {children && (
          <div className="mt-0.5 text-[11.5px] leading-relaxed text-soft">{children}</div>
        )}
      </div>
      {action && <div className="flex shrink-0 items-center gap-2">{action}</div>}
    </div>
  );
}
