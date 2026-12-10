import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { checkHealth, getBase, getToken, loadSnapshot, saveConfig, validateConnection } from "@/lib/api";
import { EMPTY_SNAPSHOT, SAMPLE_SNAPSHOT } from "@/data/sample";
import type { FleetSnapshot, Mode } from "@/lib/types";

const MODE_KEY = "openpatch.mode";
const HIDDEN_KEY = "openpatch.sampleHidden";

interface FleetApi {
  mode: Mode;
  isLive: boolean;
  snapshot: FleetSnapshot;
  loading: boolean;
  error: string | null;
  lastUpdated: Date | null;
  base: string;
  hasToken: boolean;
  sampleHidden: boolean;
  connect: (base: string, token: string) => Promise<void>;
  disconnect: () => void;
  refresh: () => Promise<void>;
  hideSample: () => void;
  restoreSample: () => void;
  serverHealthy: boolean | null;
}

const FleetContext = createContext<FleetApi | null>(null);

export function useFleet(): FleetApi {
  const ctx = useContext(FleetContext);
  if (!ctx) throw new Error("useFleet must be used inside FleetProvider");
  return ctx;
}

export function FleetProvider({ children }: { children: ReactNode }) {
  const queryClient = useQueryClient();
  const [mode, setMode] = useState<Mode>(() => {
    const stored = localStorage.getItem(MODE_KEY);
    return stored === "live" && getBase() ? "live" : "sample";
  });
  const [sampleHidden, setSampleHidden] = useState(() => localStorage.getItem(HIDDEN_KEY) === "1");
  const [serverHealthy, setServerHealthy] = useState<boolean | null>(null);
  const [lastUpdated, setLastUpdated] = useState<Date | null>(null);

  const liveQuery = useQuery({
    queryKey: ["fleet", getBase(), getToken()],
    queryFn: loadSnapshot,
    enabled: mode === "live",
    refetchInterval: mode === "live" ? 30_000 : false,
    retry: false,
    staleTime: 15_000,
  });

  useEffect(() => {
    if (liveQuery.dataUpdatedAt) setLastUpdated(new Date(liveQuery.dataUpdatedAt));
  }, [liveQuery.dataUpdatedAt]);

  useEffect(() => {
    if (mode !== "live") {
      setServerHealthy(null);
      return;
    }
    let cancelled = false;
    checkHealth().then((ok) => {
      if (!cancelled) setServerHealthy(ok);
    });
    return () => {
      cancelled = true;
    };
  }, [mode, liveQuery.dataUpdatedAt]);

  const connect = useCallback(
    async (base: string, token: string) => {
      await validateConnection(base, token);
      localStorage.setItem(MODE_KEY, "live");
      setMode("live");
      await queryClient.invalidateQueries({ queryKey: ["fleet"] });
    },
    [queryClient],
  );

  const disconnect = useCallback(() => {
    localStorage.setItem(MODE_KEY, "sample");
    setMode("sample");
    setSampleHidden(false);
    localStorage.removeItem(HIDDEN_KEY);
  }, []);

  const refresh = useCallback(async () => {
    if (mode === "live") await liveQuery.refetch();
  }, [mode, liveQuery]);

  const hideSample = useCallback(() => {
    localStorage.setItem(HIDDEN_KEY, "1");
    setSampleHidden(true);
  }, []);

  const restoreSample = useCallback(() => {
    localStorage.removeItem(HIDDEN_KEY);
    setSampleHidden(false);
  }, []);

  const snapshot = useMemo(() => {
    if (mode === "live") return liveQuery.data ?? EMPTY_SNAPSHOT;
    return sampleHidden ? EMPTY_SNAPSHOT : SAMPLE_SNAPSHOT;
  }, [mode, liveQuery.data, sampleHidden]);

  const value: FleetApi = {
    mode,
    isLive: mode === "live",
    snapshot,
    loading: mode === "live" && liveQuery.isLoading,
    error:
      mode === "live" && liveQuery.error
        ? liveQuery.error instanceof Error
          ? liveQuery.error.message
          : String(liveQuery.error)
        : null,
    lastUpdated,
    base: getBase(),
    hasToken: Boolean(getToken()),
    sampleHidden,
    connect,
    disconnect,
    refresh,
    hideSample,
    restoreSample,
    serverHealthy,
  };

  return <FleetContext.Provider value={value}>{children}</FleetContext.Provider>;
}
