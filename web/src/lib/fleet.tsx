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
import {
  bootstrapLocalSession,
  checkHealth,
  clearConfig,
  getBase,
  getToken,
  loadSnapshot,
  openEventStream,
  saveConfig,
  validateConnection,
  type StreamState,
} from "@/lib/api";
import { EMPTY_SNAPSHOT } from "@/lib/empty";
import type { FleetSnapshot } from "@/lib/types";

interface FleetApi {
  /** The console is always a live view of the server. Kept for view branches. */
  isLive: boolean;
  snapshot: FleetSnapshot;
  loading: boolean;
  error: string | null;
  lastUpdated: Date | null;
  streamState: StreamState;
  base: string;
  hasToken: boolean;
  sessionReady: boolean;
  connect: (base: string, token: string) => Promise<void>;
  disconnect: () => void;
  refresh: () => Promise<void>;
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
  const [token, setTokenState] = useState<string>(() => getToken());
  const [sessionReady, setSessionReady] = useState(false);
  const [serverHealthy, setServerHealthy] = useState<boolean | null>(null);
  const [lastUpdated, setLastUpdated] = useState<Date | null>(null);
  const [streamState, setStreamState] = useState<StreamState>("offline");

  // On the server's own machine the dashboard signs in silently. On another
  // machine the request is refused and the connect dialog stays available.
  useEffect(() => {
    let cancelled = false;
    bootstrapLocalSession()
      .catch(() => null)
      .finally(() => {
        if (cancelled) return;
        setTokenState(getToken());
        setSessionReady(true);
      });
    return () => {
      cancelled = true;
    };
  }, []);

  const liveQuery = useQuery({
    queryKey: ["fleet", getBase(), token],
    queryFn: loadSnapshot,
    enabled: sessionReady && Boolean(token),
    refetchInterval: streamState === "live" ? 60_000 : 10_000,
    retry: false,
    staleTime: 5_000,
  });

  // Mutations arrive as tiny notifications. Coalesce them so a burst (an
  // inventory plus a task result) causes one snapshot refresh, not one per
  // event. The slower poll above remains the safety net.
  useEffect(() => {
    if (!sessionReady || !token) {
      setStreamState("offline");
      return;
    }
    let timer: number | undefined;
    const stop = openEventStream(
      () => {
        if (timer !== undefined) return;
        timer = window.setTimeout(() => {
          timer = undefined;
          void queryClient.invalidateQueries({ queryKey: ["fleet"] });
        }, 900);
      },
      setStreamState,
    );
    return () => {
      stop();
      if (timer !== undefined) window.clearTimeout(timer);
    };
  }, [sessionReady, token, queryClient]);

  useEffect(() => {
    if (liveQuery.dataUpdatedAt) setLastUpdated(new Date(liveQuery.dataUpdatedAt));
  }, [liveQuery.dataUpdatedAt]);

  useEffect(() => {
    if (!sessionReady) return;
    let cancelled = false;
    checkHealth().then((ok) => {
      if (!cancelled) setServerHealthy(ok);
    });
    return () => {
      cancelled = true;
    };
  }, [sessionReady, liveQuery.dataUpdatedAt]);

  const connect = useCallback(
    async (base: string, nextToken: string) => {
      await validateConnection(base, nextToken);
      saveConfig(base, nextToken);
      setTokenState(getToken());
      setSessionReady(true);
      await queryClient.invalidateQueries({ queryKey: ["fleet"] });
    },
    [queryClient],
  );

  const disconnect = useCallback(() => {
    clearConfig();
    setTokenState("");
    queryClient.clear();
  }, [queryClient]);

  const refresh = useCallback(async () => {
    await liveQuery.refetch();
  }, [liveQuery]);

  const snapshot = useMemo(() => liveQuery.data ?? EMPTY_SNAPSHOT, [liveQuery.data]);

  const error = useMemo(() => {
    if (!sessionReady) return null;
    if (!token) return "Sign in to the control plane to read this server's fleet.";
    if (liveQuery.error) {
      return liveQuery.error instanceof Error ? liveQuery.error.message : String(liveQuery.error);
    }
    return null;
  }, [sessionReady, token, liveQuery.error]);

  const value: FleetApi = {
    isLive: true,
    snapshot,
    loading: sessionReady && Boolean(token) && liveQuery.isLoading,
    error,
    lastUpdated,
    streamState,
    base: getBase(),
    hasToken: Boolean(token),
    sessionReady,
    connect,
    disconnect,
    refresh,
    serverHealthy,
  };

  return <FleetContext.Provider value={value}>{children}</FleetContext.Provider>;
}
