import type {
  AIChatResponse,
  AISettings,
  APIToken,
  APITokenList,
  BundleTransfer,
  CertificateRecord,
  DeploymentJob,
  DirectoryIntegration,
  ProxmoxIntegration,
  ProxmoxIntegrationState,
  EvidencePackRecord,
  EnrollmentToken,
  FeedState,
  FleetSnapshot,
  Node,
  PkiStatus,
  Ring,
  RingActivityResponse,
  RoleRecord,
  SessionInfo,
  TrendPoint,
  MfaStatus,
  MfaEnrollment,
  MfaConfirmResult,
  AppCatalogueResponse,
  AppRelease,
  AppReleaseInput,
  ApprovalListResponse,
  ApprovalRequest,
  AlertSettings,
  AlertChannelInput,
  AlertChannelCreateResult,
  NotificationTestResult,
  UserRecord,
  Vulnerability,
  HealthProbe,
} from "@/lib/types";

const BASE_KEY = "openpatch.base";
const TOKEN_KEY = "openpatch.token";
let memoryToken = "";

export class ApiError extends Error {
  status: number;
  code: string;
  constructor(message: string, status = 0, code = "request_failed") {
    super(message);
    this.status = status;
    this.code = code;
  }
}

export function getBase(): string {
  const raw = localStorage.getItem(BASE_KEY) ?? "";
  if (!raw) return "";
  return raw.replace(/\/+$/, "");
}

export function getToken(): string {
  if (memoryToken) return memoryToken;
  const session = sessionStorage.getItem(TOKEN_KEY);
  if (session) {
    memoryToken = session;
    return session;
  }
  // Tokens saved by an older build lived in localStorage. Read once and move
  // them to the shorter-lived session store.
  const legacy = localStorage.getItem(TOKEN_KEY);
  if (legacy) {
    memoryToken = legacy;
    sessionStorage.setItem(TOKEN_KEY, legacy);
    localStorage.removeItem(TOKEN_KEY);
    return legacy;
  }
  return "";
}

export function setSessionToken(token: string) {
  memoryToken = token.trim();
  if (memoryToken) sessionStorage.setItem(TOKEN_KEY, memoryToken);
  else sessionStorage.removeItem(TOKEN_KEY);
}

export function saveConfig(base: string, token: string) {
  const clean = base.trim().replace(/\/+$/, "");
  if (clean) localStorage.setItem(BASE_KEY, clean);
  else localStorage.removeItem(BASE_KEY);
  setSessionToken(token);
}

export function clearConfig() {
  localStorage.removeItem(BASE_KEY);
  localStorage.removeItem(TOKEN_KEY);
  setSessionToken("");
}

/**
 * On the machine that runs the server, the dashboard can obtain a short-lived
 * console token from /api/v1/auth/local without asking the operator to paste
 * the admin token. The server only answers this route when the request host is
 * localhost, so a browser on another machine still needs the normal sign-in.
 */
export async function bootstrapLocalSession(): Promise<string | null> {
  if (getToken()) return getToken();
  const base = getBase();
  if (base && typeof window !== "undefined" && base !== window.location.origin) return null;
  try {
    const response = await fetch(`${base}/api/v1/auth/local`, {
      headers: { Accept: "application/json" },
      cache: "no-store",
      credentials: "same-origin",
    });
    if (!response.ok) return null;
    const data = (await response.json()) as { token?: string };
    if (typeof data.token === "string" && data.token) {
      setSessionToken(data.token);
      return data.token;
    }
  } catch {
    return null;
  }
  return null;
}

export function apiUrl(path: string): string {
  return `${getBase()}${path}`;
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers);
  const token = getToken();
  if (token) headers.set("Authorization", `Bearer ${token}`);
  if (init.body && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  let response: Response;
  try {
    response = await fetch(apiUrl(path), { ...init, headers });
  } catch {
    throw new ApiError(
      "The control plane could not be reached. Check the server URL and that the API is running.",
      0,
      "unreachable",
    );
  }
  if (response.status === 401 || response.status === 403) {
    const body = await response.text().catch(() => "");
    throw new ApiError(
      response.status === 401
        ? "The credential was not accepted. Sign in again or use a valid API token."
        : `This credential is valid but lacks permission for ${path}. (${body.slice(0, 120)})`,
      response.status,
      response.status === 401 ? "unauthorized" : "forbidden",
    );
  }
  if (!response.ok) {
    const body = await response.text().catch(() => "");
    throw new ApiError(
      `Request failed (${response.status}). ${body.slice(0, 180)}`,
      response.status,
      "http_error",
    );
  }
  if (response.status === 204) return undefined as T;
  return (await response.json()) as T;
}

async function safeGet<T>(path: string, fallback: T): Promise<T> {
  try {
    return await request<T>(path);
  } catch (error) {
    if (error instanceof ApiError && (error.status === 401 || error.status === 0)) throw error;
    return fallback;
  }
}

function asList<T>(payload: unknown, key: string): T[] {
  if (Array.isArray(payload)) return payload as T[];
  if (payload && typeof payload === "object") {
    const value = (payload as Record<string, unknown>)[key];
    if (Array.isArray(value)) return value as T[];
  }
  return [];
}

function mapPki(raw: unknown): PkiStatus | null {
  if (!raw || typeof raw !== "object") return null;
  const data = raw as Record<string, unknown>;
  const enabled = Boolean(data.mtls_enabled ?? data.root_fingerprint ?? data.root_ca_configured);
  return {
    root_ca_configured: enabled,
    root_ca_fingerprint:
      typeof data.root_fingerprint === "string"
        ? data.root_fingerprint
        : typeof data.root_ca_fingerprint === "string"
          ? data.root_ca_fingerprint
          : undefined,
    root_ca_expires_at:
      typeof data.root_expires_at === "string"
        ? data.root_expires_at
        : typeof data.root_ca_expires_at === "string"
          ? data.root_ca_expires_at
          : undefined,
    issued_serials: Number(data.active_certificates ?? data.issued_serials ?? 0),
    revoked_serials: Number(data.revoked_certificates ?? data.revoked_serials ?? 0),
  };
}

export async function checkHealth(): Promise<boolean> {
  try {
    const res = await fetch(apiUrl("/api/v1/health"));
    return res.ok;
  } catch {
    return false;
  }
}

export type StreamState = "connecting" | "live" | "offline";

/**
 * Keep one authenticated server-sent-event stream open. The server sends a
 * small notification whenever fleet state changes; the caller refreshes the
 * snapshot (debounced) instead of polling every table on every tab.
 *
 * EventSource cannot send an Authorization header, so this uses fetch with a
 * streaming body. Reconnects use a capped exponential backoff and stop as soon
 * as the returned function is called.
 */
export function openEventStream(
  onEvent: (type: string) => void,
  onState: (state: StreamState) => void,
): () => void {
  const controller = new AbortController();
  let stopped = false;
  let attempt = 0;

  const run = async () => {
    while (!stopped) {
      onState("connecting");
      try {
        const headers = new Headers({ Accept: "text/event-stream" });
        const token = getToken();
        if (token) headers.set("Authorization", `Bearer ${token}`);
        const response = await fetch(apiUrl("/api/v1/events"), {
          headers,
          signal: controller.signal,
          cache: "no-store",
          credentials: "same-origin",
        });
        if (!response.ok || !response.body) {
          throw new Error(`event stream answered ${response.status}`);
        }
        attempt = 0;
        onState("live");
        const reader = response.body.getReader();
        const decoder = new TextDecoder();
        let buffer = "";
        for (;;) {
          const { value, done } = await reader.read();
          if (done) break;
          buffer += decoder.decode(value, { stream: true });
          let boundary = buffer.indexOf("\n\n");
          while (boundary >= 0) {
            const frame = buffer.slice(0, boundary);
            buffer = buffer.slice(boundary + 2);
            let type = "";
            for (const line of frame.split("\n")) {
              if (line.startsWith("event:")) type = line.slice(6).trim();
            }
            if (type && type !== "ready") onEvent(type);
            boundary = buffer.indexOf("\n\n");
          }
        }
      } catch {
        if (stopped) return;
      }
      if (stopped) return;
      onState("offline");
      attempt += 1;
      const wait = Math.min(30_000, 1_000 * 2 ** Math.min(attempt, 5));
      await new Promise<void>((resolve) => setTimeout(resolve, wait));
    }
  };
  void run();

  return () => {
    stopped = true;
    controller.abort();
    onState("offline");
  };
}

export async function validateConnection(base: string, token: string): Promise<void> {
  saveConfig(base, token);
  try {
    const payload = await request<unknown>("/api/v1/nodes?limit=1");
    asList<Node>(payload, "nodes");
  } catch (error) {
    if (error instanceof ApiError) throw error;
    throw new ApiError(String(error));
  }
}

/** Revoke the current server session; the caller then clears local state. */
export async function logout() {
  return request<{ signed_out: boolean }>("/api/v1/auth/logout", {
    method: "POST",
    body: JSON.stringify({}),
  });
}

export async function login(
  base: string,
  email: string,
  password: string,
): Promise<{ token?: string; mfaRequired?: boolean; challenge?: string }> {
  const clean = base.trim().replace(/\/+$/, "");
  let response: Response;
  try {
    response = await fetch(`${clean}/api/v1/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email, password }),
    });
  } catch {
    throw new ApiError("The control plane could not be reached. Check the server URL and that the API is running.", 0, "unreachable");
  }
  if (!response.ok) {
    const body = await response.text().catch(() => "");
    throw new ApiError(
      response.status === 401
        ? "That email and password were not accepted."
        : `Sign-in failed (${response.status}). ${body.slice(0, 160)}`,
      response.status,
      "unauthorized",
    );
  }
  const data = (await response.json()) as { token?: string; mfa_required?: boolean; challenge?: string };
  if (data.mfa_required && data.challenge) {
    return { mfaRequired: true, challenge: data.challenge };
  }
  if (!data.token) throw new ApiError("The server did not return a session token.", 500, "invalid_response");
  return { token: data.token };
}

/**
 * Second step of sign-in: exchange the short-lived challenge plus an
 * authenticator (or recovery) code for a session token.
 */
export async function verifyMfa(base: string, challenge: string, code: string): Promise<{ token: string }> {
  const clean = base.trim().replace(/\/+$/, "");
  let response: Response;
  try {
    response = await fetch(`${clean}/api/v1/auth/mfa/verify`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ challenge, code }),
    });
  } catch {
    throw new ApiError("The control plane could not be reached.", 0, "unreachable");
  }
  if (!response.ok) {
    const body = await response.text().catch(() => "");
    throw new ApiError(
      response.status === 401
        ? "That code was not accepted. Use the current six-digit code or an unused recovery code."
        : `Verification failed (${response.status}). ${body.slice(0, 160)}`,
      response.status,
      "unauthorized",
    );
  }
  const data = (await response.json()) as { token?: string };
  if (!data.token) throw new ApiError("The server did not return a session token.", 500, "invalid_response");
  return { token: data.token };
}

export async function loadMfaStatus(): Promise<MfaStatus> {
  return request<MfaStatus>("/api/v1/auth/mfa");
}

export async function startMfaEnrollment(): Promise<MfaEnrollment> {
  return request<MfaEnrollment>("/api/v1/auth/mfa/enroll", { method: "POST", body: "{}" });
}

export async function confirmMfaEnrollment(code: string): Promise<MfaConfirmResult> {
  return request<MfaConfirmResult>("/api/v1/auth/mfa/confirm", {
    method: "POST",
    body: JSON.stringify({ code }),
  });
}

export async function disableMfa(code: string): Promise<{ enabled: boolean }> {
  return request<{ enabled: boolean }>("/api/v1/auth/mfa/disable", {
    method: "POST",
    body: JSON.stringify({ code }),
  });
}

export async function loadAlertSettings(): Promise<AlertSettings> {
  return request<AlertSettings>("/api/v1/notifications");
}

export async function createAlertChannel(input: AlertChannelInput): Promise<AlertChannelCreateResult> {
  return request<AlertChannelCreateResult>("/api/v1/notifications/channels", {
    method: "POST",
    body: JSON.stringify(input),
  });
}

export async function updateAlertChannel(
  id: string,
  input: AlertChannelInput,
): Promise<{ channel: AlertSettings["channels"][number] }> {
  return request<{ channel: AlertSettings["channels"][number] }>(
    `/api/v1/notifications/channels/${encodeURIComponent(id)}`,
    { method: "PATCH", body: JSON.stringify(input) },
  );
}

export async function deleteAlertChannel(id: string): Promise<{ deleted: boolean }> {
  return request<{ deleted: boolean }>(`/api/v1/notifications/channels/${encodeURIComponent(id)}`, {
    method: "DELETE",
  });
}

export async function testAlertChannel(id: string): Promise<NotificationTestResult> {
  return request<NotificationTestResult>(
    `/api/v1/notifications/channels/${encodeURIComponent(id)}/test`,
    { method: "POST", body: "{}" },
  );
}

export async function loadSnapshot(): Promise<FleetSnapshot> {
  const [totals, nodesPayload, vulnerabilitiesPayload, cachePayload, ringsPayload, tokensPayload, auditPayload, certificatesPayload, deploymentsPayload, bundlesPayload, feedsPayload, directoryPayload, proxmoxPayload, pkiPayload, sessionsPayload, trendPayload, healthPayload, mePayload] =
    await Promise.all([
      safeGet("/api/v1/dashboard/totals", {
        nodes: 0,
        online: 0,
        cache_bytes: 0,
        open_vulnerabilities: 0,
        kev_vulnerabilities: 0,
        enrolled_last_24h: 0,
      }),
      request<unknown>("/api/v1/nodes?include=details&limit=500"),
      safeGet<unknown>("/api/v1/vulnerabilities?limit=500", null),
      safeGet<unknown>("/api/v1/patch-cache?limit=500", null),
      safeGet<unknown>("/api/v1/rings", null),
      safeGet<unknown>("/api/v1/tokens", null),
      safeGet<unknown>("/api/v1/audit-logs?limit=200", null),
      safeGet<unknown>("/api/v1/certificates", null),
      safeGet<unknown>("/api/v1/deployments?limit=100", null),
      safeGet<unknown>("/api/v1/airgap/bundles", null),
      safeGet<unknown>("/api/v1/feeds", null),
      safeGet<unknown>("/api/v1/integrations/directory", null),
      safeGet<unknown>("/api/v1/integrations/proxmox", null),
      safeGet<unknown>("/api/v1/pki/status", null),
      safeGet<unknown>("/api/v1/auth/sessions", null),
      safeGet<unknown>("/api/v1/dashboard/trend?days=30", null),
      safeGet<{ version?: string }>("/api/v1/health", {}),
      safeGet<{ role?: string; permissions?: string[] } | null>("/api/v1/auth/me", null),
    ]);

  const directory =
    directoryPayload && typeof directoryPayload === "object"
      ? (((directoryPayload as Record<string, unknown>).integration as DirectoryIntegration | null) ?? null)
      : null;
  const proxmoxRaw = proxmoxPayload && typeof proxmoxPayload === "object" ? (proxmoxPayload as Record<string, unknown>) : null;
  const proxmox: ProxmoxIntegrationState = {
    integration:
      proxmoxRaw && proxmoxRaw.integration && typeof proxmoxRaw.integration === "object"
        ? (proxmoxRaw.integration as ProxmoxIntegration)
        : null,
    links: Array.isArray(proxmoxRaw?.links) ? (proxmoxRaw.links as ProxmoxIntegrationState["links"]) : [],
  };
  const health =
    healthPayload && typeof healthPayload === "object"
      ? (healthPayload as { version?: string })
      : {};

  return {
    serverVersion: typeof health.version === "string" ? health.version : "",
    totals: totals as FleetSnapshot["totals"],
    nodes: asList<Node>(nodesPayload, "nodes"),
    vulnerabilities: asList<Vulnerability>(vulnerabilitiesPayload, "vulnerabilities"),
    cache: asList<FleetSnapshot["cache"][number]>(cachePayload, "patch_cache"),
    rings: asList<Ring>(ringsPayload, "rings"),
    tokens: asList<EnrollmentToken>(tokensPayload, "tokens"),
    audit: asList<FleetSnapshot["audit"][number]>(auditPayload, "audit_logs"),
    certificates: asList<CertificateRecord>(certificatesPayload, "certificates"),
    deployments: asList<DeploymentJob>(deploymentsPayload, "deployments"),
    bundles: asList<BundleTransfer>(bundlesPayload, "bundles"),
    feeds: asList<FeedState>(feedsPayload, "feeds"),
    directory,
    proxmox,
    pki: mapPki(pkiPayload),
    sessions: asList<SessionInfo>(sessionsPayload, "sessions"),
    trend: asList<TrendPoint>(trendPayload, "points"),
    role: (mePayload as { role?: string } | null)?.role ?? "",
    permissions:
      (mePayload as { permissions?: string[] } | null)?.permissions?.filter(
        (value): value is string => typeof value === "string",
      ) ?? [],
  };
}

export async function loadNode(id: string): Promise<Node> {
  return request<Node>(`/api/v1/nodes/${encodeURIComponent(id)}`);
}

export async function moveNodesToRing(nodeIds: string[], ring: string) {
  return request<{ updated: number; hosts: string[]; ring: string }>("/api/v1/nodes/ring", {
    method: "POST",
    body: JSON.stringify({ node_ids: nodeIds, ring }),
  });
}

export async function patchAction(
  nodeId: string,
  action: "approve" | "cache" | "push" | "rollback" | "ignore",
  options?: { patchId?: string; runNow?: boolean; changeTicket?: string },
) {
  return request<unknown>(`/api/v1/patches/${encodeURIComponent(nodeId)}/actions`, {
    method: "POST",
    body: JSON.stringify({
      action,
      node_id: nodeId,
      patch_id: options?.patchId,
      run_now: options?.runNow ?? false,
      change_ticket: options?.changeTicket ?? "",
    }),
  });
}

export async function runPipelineTest(nodeId: string, action: "install" | "rollback") {
  return request<{
    action: string;
    patch_id: string;
    message: string;
    outcome?: { blocked?: boolean; reason?: string };
  }>(`/api/v1/nodes/${encodeURIComponent(nodeId)}/pipeline-test`, {
    method: "POST",
    body: JSON.stringify({ action }),
  });
}

export interface RebootResult {
  queued: boolean;
  already_queued: boolean;
  task_id: string;
  within_window: boolean;
  next_window?: string | null;
  scheduled_for?: string;
  delay_seconds?: number;
  reason?: string;
  message?: string;
  approval_required?: boolean;
  approval?: ApprovalRequest;
}

export async function rebootNode(
  nodeId: string,
  options?: { runNow?: boolean; reason?: string; changeTicket?: string },
): Promise<RebootResult> {
  return request<RebootResult>(`/api/v1/nodes/${encodeURIComponent(nodeId)}/reboot`, {
    method: "POST",
    body: JSON.stringify({
      run_now: options?.runNow ?? false,
      reason: options?.reason ?? "",
      change_ticket: options?.changeTicket ?? "",
    }),
  });
}

export interface RingInput {
  name: string;
  priority_order: number;
  auto_approve_severity: string;
  maintenance_window_cron: string;
  timezone: string;
  max_failure_percent_threshold: number;
  reboot_policy: string;
  require_second_approval: boolean;
  require_change_ticket: boolean;
  reboot_window_cron: string;
  reboot_sla_hours: number;
  transactional?: boolean;
  auto_rollback?: boolean;
}

export async function listRingProbes(ringId: string) {
  return request<{ probes: HealthProbe[]; total: number }>(`/api/v1/rings/${encodeURIComponent(ringId)}/probes`);
}

export async function createRingProbe(ringId: string, input: Omit<HealthProbe, "id" | "ring_id" | "created_at" | "created_by">) {
  return request<{ probe: HealthProbe }>(`/api/v1/rings/${encodeURIComponent(ringId)}/probes`, {
    method: "POST",
    body: JSON.stringify(input),
  });
}

export async function deleteRingProbe(ringId: string, probeId: string) {
  return request<{ deleted: boolean }>(`/api/v1/rings/${encodeURIComponent(ringId)}/probes/${encodeURIComponent(probeId)}`, {
    method: "DELETE",
  });
}

export function browserTimezone(): string {
  try {
    return Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC";
  } catch {
    return "UTC";
  }
}

export async function loadRingActivity(limit = 80): Promise<RingActivityResponse> {
  return request<RingActivityResponse>(`/api/v1/rings/activity?limit=${limit}`);
}

export async function createRing(input: RingInput) {
  return request<{ ring: Ring }>("/api/v1/rings", { method: "POST", body: JSON.stringify(input) });
}

export async function updateRing(id: string, input: RingInput) {
  return request<{ ring: Ring }>(`/api/v1/rings/${encodeURIComponent(id)}`, {
    method: "PATCH",
    body: JSON.stringify(input),
  });
}

export async function ringAction(
  ringId: string,
  action: "pause" | "resume" | "rollback" | "retry",
  options?: { runNow?: boolean },
) {
  return request<unknown>(`/api/v1/rings/${encodeURIComponent(ringId)}/actions`, {
    method: "POST",
    body: JSON.stringify({ action, run_now: options?.runNow ?? false }),
  });
}

export async function createToken(note: string, maxUses: number, ttlHours: number) {
  return request<EnrollmentToken>("/api/v1/tokens", {
    method: "POST",
    body: JSON.stringify({ note, max_uses: maxUses, expires_in_hours: ttlHours }),
  });
}

export async function revokeToken(id: string) {
  return request<void>(`/api/v1/tokens/${encodeURIComponent(id)}`, { method: "DELETE" });
}

export async function loadApiTokens(): Promise<APITokenList> {
  return request<APITokenList>("/api/v1/api-tokens?limit=100");
}

export async function createApiToken(input: {
  name: string;
  scope: "read-only" | "patch-operator";
  expires_in_days: number;
}): Promise<APIToken> {
  return request<APIToken>("/api/v1/api-tokens", {
    method: "POST",
    body: JSON.stringify(input),
  });
}

export async function revokeApiToken(id: string): Promise<{ id: string; revoked: boolean }> {
  return request<{ id: string; revoked: boolean }>(`/api/v1/api-tokens/${encodeURIComponent(id)}`, {
    method: "DELETE",
  });
}

export async function revokeCertificate(serial: string, reason: string) {
  return request<unknown>(`/api/v1/certificates/${encodeURIComponent(serial)}/revoke`, {
    method: "POST",
    body: JSON.stringify({ reason }),
  });
}

export async function exportBundle() {
  return request<BundleTransfer>("/api/v1/airgap/bundles", {
    method: "POST",
    body: JSON.stringify({ note: "web console export" }),
  });
}

export async function uploadPatchCache(input: {
  file: File;
  osType: string;
  packageName: string;
  version: string;
  advisory: string;
  sha256?: string;
}) {
  const fd = new FormData();
  fd.append("file", input.file);
  fd.append("os_type", input.osType);
  fd.append("package_name", input.packageName);
  fd.append("version", input.version);
  fd.append("advisory_or_kb_id", input.advisory);
  if (input.sha256) fd.append("sha256", input.sha256);
  const headers = new Headers();
  const token = getToken();
  if (token) headers.set("Authorization", `Bearer ${token}`);
  const response = await fetch(apiUrl("/api/v1/patch-cache"), { method: "POST", headers, body: fd });
  if (!response.ok) {
    const body = await response.text().catch(() => "");
    throw new ApiError(`Upload failed (${response.status}). ${body.slice(0, 180)}`, response.status);
  }
  return response.json();
}

export async function importBundle(file: File) {
  const headers = new Headers();
  headers.set("Content-Type", "application/octet-stream");
  headers.set("X-Bundle-Filename", file.name);
  const token = getToken();
  if (token) headers.set("Authorization", `Bearer ${token}`);
  const response = await fetch(apiUrl("/api/v1/airgap/bundles/import"), {
    method: "POST",
    headers,
    body: file,
  });
  if (!response.ok) {
    const body = await response.text().catch(() => "");
    throw new ApiError(`Import failed (${response.status}). ${body.slice(0, 180)}`, response.status);
  }
  return response.json();
}

export async function saveDirectory(input: Record<string, unknown>) {
  return request<DirectoryIntegration>("/api/v1/integrations/directory", {
    method: "PUT",
    body: JSON.stringify(input),
  });
}

export async function testDirectory() {
  return request<Record<string, unknown>>("/api/v1/integrations/directory/test", {
    method: "POST",
    body: JSON.stringify({}),
  });
}

export async function discoverDirectory() {
  return request<{ computers?: unknown[]; count?: number }>(
    "/api/v1/integrations/directory/discover",
    { method: "POST", body: JSON.stringify({}) },
  );
}

export async function syncDirectory() {
  return request<Record<string, unknown>>("/api/v1/integrations/directory/sync", {
    method: "POST",
    body: JSON.stringify({}),
  });
}

export async function syncFeeds() {
  return request<unknown>("/api/v1/feeds/sync", { method: "POST", body: JSON.stringify({}) });
}

export async function getAISettings() {
  return request<{ settings: AISettings; configured: boolean }>("/api/v1/integrations/ai");
}

export async function saveAISettings(input: {
  enabled: boolean;
  base_url: string;
  model: string;
  api_key?: string;
  clear_api_key?: boolean;
}) {
  return request<{ settings: AISettings; configured: boolean }>("/api/v1/integrations/ai", {
    method: "PUT",
    body: JSON.stringify(input),
  });
}

export interface AIOverride {
  base_url?: string;
  model?: string;
  api_key?: string;
}

export async function testAI(input: AIOverride = {}) {
  return request<{ ok: boolean; model: string; response: string; latency_ms: number; source: string }>(
    "/api/v1/integrations/ai/test",
    { method: "POST", body: JSON.stringify(input) },
  );
}

export async function listAIModels(input: AIOverride = {}) {
  return request<{ models: string[]; total: number }>("/api/v1/integrations/ai/models", {
    method: "POST",
    body: JSON.stringify(input),
  });
}

export async function askCopilot(input: {
  prompt: string;
  mode?: "chat" | "fleet" | "node" | "root_cause" | "recipe";
  node_id?: string;
  stderr?: string;
  app_name?: string;
  app_os?: string;
  installer?: string;
  history?: Array<{ role: "user" | "assistant"; content: string }>;
}) {
  return request<AIChatResponse>("/api/v1/ai/chat", {
    method: "POST",
    body: JSON.stringify(input),
  });
}

export async function loadUsers() {
  return request<{ users: UserRecord[]; roles: RoleRecord[]; total: number }>("/api/v1/users");
}

export async function createUser(input: {
  email: string;
  display_name: string;
  role: string;
  password: string;
}) {
  return request<UserRecord>("/api/v1/users", { method: "POST", body: JSON.stringify(input) });
}

export async function updateUser(
  id: string,
  input: { role?: string; disabled?: boolean; password?: string; display_name?: string },
) {
  return request<UserRecord>(`/api/v1/users/${encodeURIComponent(id)}`, {
    method: "PATCH",
    body: JSON.stringify(input),
  });
}

export async function testOllama() {
  return request<Record<string, unknown>>("/api/v1/integrations/ollama", {
    method: "POST",
    body: JSON.stringify({}),
  });
}

export async function createDeployment(
  method: string,
  ring: string,
  targets: Array<{ hostname: string; fqdn?: string; os?: string; ring?: string }>,
) {
  return request<DeploymentJob>("/api/v1/deployments", {
    method: "POST",
    body: JSON.stringify({ method, ring, targets }),
  });
}

export function reportUrl(kind: string) {
  return {
    url: apiUrl(`/api/v1/reports/export?kind=${encodeURIComponent(kind)}`),
    token: getToken(),
  };
}

export function gpoUrl() {
  return { url: apiUrl("/api/v1/reports/gpo"), token: getToken() };
}

export async function downloadWithToken(url: string, filename: string, token = getToken()) {
  const response = await fetch(url, {
    headers: token ? { Authorization: `Bearer ${token}` } : undefined,
  });
  if (!response.ok) throw new ApiError(`Download failed (${response.status}).`, response.status);
  const blob = await response.blob();
  const link = document.createElement("a");
  link.href = URL.createObjectURL(blob);
  link.download = filename;
  link.click();
  URL.revokeObjectURL(link.href);
}


export async function saveProxmox(input: {
  base_url: string;
  token_id: string;
  token_secret?: string;
  tls_ca_pem?: string;
  tls_insecure?: boolean;
  enabled: boolean;
}) {
  return request<{ integration: ProxmoxIntegration }>("/api/v1/integrations/proxmox", {
    method: "PUT",
    body: JSON.stringify(input),
  });
}

export async function testProxmox() {
  return request<Record<string, unknown>>("/api/v1/integrations/proxmox/test", {
    method: "POST",
    body: JSON.stringify({}),
  });
}

export async function discoverProxmox() {
  return request<{ ok: boolean; guests: number; endpoints: number; matched: number; links?: ProxmoxIntegrationState["links"] }>(
    "/api/v1/integrations/proxmox/discover",
    { method: "POST", body: JSON.stringify({}) },
  );
}

export async function hostRebootNode(nodeId: string, reason?: string, changeTicket?: string) {
  return request<{
    accepted?: boolean; provider?: string; host_node?: string; guest_type?: string; vmid?: number;
    guest_name?: string; task_id?: string; message?: string;
    approval_required?: boolean; approval?: ApprovalRequest;
  }>(
    `/api/v1/nodes/${encodeURIComponent(nodeId)}/host-reboot`,
    { method: "POST", body: JSON.stringify({ reason: reason ?? "", change_ticket: changeTicket ?? "" }) },
  );
}

export async function loadApprovals(status = "all"): Promise<ApprovalListResponse> {
  return request<ApprovalListResponse>(`/api/v1/approvals?status=${encodeURIComponent(status)}&limit=100`);
}

export async function decideApproval(
  id: string,
  decision: "approve" | "reject",
  note = "",
) {
  return request<{ approval: ApprovalRequest; executed?: boolean; rejected?: boolean; message?: string; error?: { message: string } }>(
    `/api/v1/approvals/${encodeURIComponent(id)}/${decision}`,
    { method: "POST", body: JSON.stringify({ note }) },
  );
}


export async function listEvidencePacks(nodeId: string) {
  return request<{ packs: EvidencePackRecord[]; total: number }>(
    `/api/v1/evidence-packs?node_id=${encodeURIComponent(nodeId)}`,
  );
}

export async function generateEvidencePack(nodeId: string, input: { retention_days?: number; note?: string; framework?: string }) {
  return request<{ pack: EvidencePackRecord; download_url: string; report_url: string }>(
    `/api/v1/nodes/${encodeURIComponent(nodeId)}/evidence-packs`,
    { method: "POST", body: JSON.stringify(input) },
  );
}

export async function downloadEvidencePack(pack: EvidencePackRecord) {
  await downloadWithToken(
    apiUrl(`/api/v1/evidence-packs/${encodeURIComponent(pack.id)}/download`),
    `openpatch-evidence-${pack.node_hostname || pack.node_id}-${pack.id.slice(0, 8)}.json`,
  );
}

export async function openEvidenceReport(packId: string) {
  const response = await fetch(apiUrl(`/api/v1/evidence-packs/${encodeURIComponent(packId)}/report`), {
    headers: getToken() ? { Authorization: `Bearer ${getToken()}` } : undefined,
  });
  if (!response.ok) throw new ApiError(`Report failed (${response.status}).`, response.status);
  const blob = await response.blob();
  const url = URL.createObjectURL(blob);
  window.open(url, "_blank", "noopener");
  window.setTimeout(() => URL.revokeObjectURL(url), 60_000);
}


export async function loadAppCatalogue(): Promise<AppCatalogueResponse> {
  return request<AppCatalogueResponse>("/api/v1/app-catalogue");
}

export async function createAppRelease(input: AppReleaseInput) {
  return request<{ release: AppRelease; nodes_evaluated: number; patches_created: number }>(
    "/api/v1/app-catalogue/releases",
    { method: "POST", body: JSON.stringify(input) },
  );
}

export async function syncCatalogue() {
  return request<{ nodes_evaluated: number; patches_created: number }>("/api/v1/app-catalogue/sync", {
    method: "POST",
    body: JSON.stringify({}),
  });
}


export async function deferReboot(nodeId: string, hours: number, reason: string) {
  return request<{ deferred: boolean; deferrals: number; deferred_until: string; hours: number; reason?: string }>(
    `/api/v1/nodes/${encodeURIComponent(nodeId)}/reboot/defer`,
    { method: "POST", body: JSON.stringify({ hours, reason }) },
  );
}
