import { useCallback, useEffect, useMemo, useState } from "react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { FleetProvider } from "@/lib/fleet";
import { ToastProvider } from "@/components/Toast";
import { ShellContext, type ShellApi } from "@/lib/shell";
import type { ViewId } from "@/lib/types";
import { Layout } from "@/components/Layout";
import { Overview } from "@/views/Overview";
import { Guide } from "@/views/Guide";
import { Endpoints } from "@/views/Endpoints";
import { Vulnerabilities } from "@/views/Vulnerabilities";
import { Rings } from "@/views/Rings";
import { Cache } from "@/views/Cache";
import { AppCatalogue } from "@/views/AppCatalogue";
import { Deploy } from "@/views/Deploy";
import { Security } from "@/views/Security";
import { Approvals } from "@/views/Approvals";
import { Alerts } from "@/views/Alerts";
import { Audit } from "@/views/Audit";
import { Copilot } from "@/views/Copilot";

const queryClient = new QueryClient({
  defaultOptions: {
    queries: { refetchOnWindowFocus: false, retry: false },
  },
});

const VIEWS: ViewId[] = [
  "overview",
  "guide",
  "endpoints",
  "vulnerabilities",
  "rings",
  "cache",
  "catalogue",
  "deploy",
  "security",
  "approvals",
  "alerts",
  "audit",
  "copilot",
];

function readView(): ViewId {
  const hash = window.location.hash.replace(/^#\/?/, "");
  return (VIEWS.includes(hash as ViewId) ? hash : "overview") as ViewId;
}

export default function App() {
  const [view, setView] = useState<ViewId>(readView);
  const [pendingNode, setPendingNode] = useState<string | null>(null);
  const [connectOpen, setConnectOpen] = useState(false);
  const [theme, setTheme] = useState<"dark" | "light">(() => {
    const stored = localStorage.getItem("openpatch.theme");
    return stored === "light" ? "light" : "dark";
  });

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    document.documentElement.classList.toggle("dark", theme === "dark");
    localStorage.setItem("openpatch.theme", theme);
  }, [theme]);

  useEffect(() => {
    const onHash = () => setView(readView());
    window.addEventListener("hashchange", onHash);
    return () => window.removeEventListener("hashchange", onHash);
  }, []);

  const navigate = useCallback((next: ViewId) => {
    setView(next);
    window.location.hash = next;
    window.scrollTo({ top: 0, behavior: "smooth" });
  }, []);

  const openNode = useCallback(
    (id: string) => {
      setPendingNode(id);
      navigate("endpoints");
    },
    [navigate],
  );

  const consumePendingNode = useCallback(() => setPendingNode(null), []);

  const shell = useMemo<ShellApi>(
    () => ({
      view,
      navigate,
      openNode,
      pendingNode,
      consumePendingNode,
      connectOpen,
      openConnect: () => setConnectOpen(true),
      closeConnect: () => setConnectOpen(false),
      theme,
      toggleTheme: () => setTheme((t) => (t === "dark" ? "light" : "dark")),
    }),
    [view, navigate, openNode, pendingNode, consumePendingNode, connectOpen, theme],
  );

  return (
    <QueryClientProvider client={queryClient}>
      <FleetProvider>
        <ToastProvider>
          <ShellContext.Provider value={shell}>
            <Layout>
              {view === "overview" && <Overview />}
              {view === "guide" && <Guide />}
              {view === "endpoints" && <Endpoints />}
              {view === "vulnerabilities" && <Vulnerabilities />}
              {view === "rings" && <Rings />}
              {view === "cache" && <Cache />}
              {view === "catalogue" && <AppCatalogue />}
              {view === "deploy" && <Deploy />}
              {view === "security" && <Security />}
              {view === "approvals" && <Approvals />}
              {view === "alerts" && <Alerts />}
              {view === "audit" && <Audit />}
              {view === "copilot" && <Copilot />}
            </Layout>
          </ShellContext.Provider>
        </ToastProvider>
      </FleetProvider>
    </QueryClientProvider>
  );
}
