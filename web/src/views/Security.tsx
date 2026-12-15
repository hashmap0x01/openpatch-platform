import { useMemo, useState } from "react";
import {
  BadgeCheck,
  Ban,
  CheckCircle2,
  Copy,
  Download,
  Fingerprint,
  KeyRound,
  Loader2,
  Lock,
  ScrollText,
  ShieldCheck,
  UserCog,
  Users,
  Wifi,
} from "lucide-react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useFleet } from "@/lib/fleet";
import { useShell } from "@/lib/shell";
import {
  createApiToken,
  createUser,
  downloadWithToken,
  loadApiTokens,
  loadUsers,
  revokeApiToken,
  revokeCertificate,
  updateUser,
} from "@/lib/api";
import { fmtDate, fmtDateTime, humanStatus, relTime, statusTone } from "@/lib/format";
import type { APIToken, CertificateRecord, RoleRecord, UserRecord } from "@/lib/types";
import { Badge, Card, EmptyState, KeyValue, Modal, ProgressBar } from "@/components/ui";
import { PageHeader } from "@/components/Layout";
import { MfaCard } from "@/components/MfaCard";
import { useToast } from "@/components/Toast";

const FALLBACK_ROLES: RoleRecord[] = [];

export function Security() {
  const fleet = useFleet();
  const shell = useShell();
  const toast = useToast();
  const queryClient = useQueryClient();
  const { certificates, sessions, pki } = fleet.snapshot;
  const [revokeTarget, setRevokeTarget] = useState<CertificateRecord | null>(null);
  const [reason, setReason] = useState("key compromise");
  const [busy, setBusy] = useState(false);
  const [inviteOpen, setInviteOpen] = useState(false);
  const [userBusy, setUserBusy] = useState<string | null>(null);
  const [invite, setInvite] = useState({ email: "", display_name: "", role: "security_auditor", password: "" });

  const usersQuery = useQuery({
    queryKey: ["users", fleet.base],
    queryFn: loadUsers,
    enabled: fleet.isLive,
    retry: false,
    staleTime: 30_000,
  });
  const users = usersQuery.data?.users ?? [];
  const roles = usersQuery.data?.roles ?? FALLBACK_ROLES;
  const userError = usersQuery.error instanceof Error ? usersQuery.error.message : null;

  const apiTokensQuery = useQuery({
    queryKey: ["api-tokens", fleet.base],
    queryFn: loadApiTokens,
    enabled: fleet.isLive,
    retry: false,
    staleTime: 15_000,
  });
  const apiTokens = apiTokensQuery.data?.api_tokens ?? [];
  const apiTokensLoadError = apiTokensQuery.error instanceof Error ? apiTokensQuery.error.message : null;
  const [apiTokenOpen, setApiTokenOpen] = useState(false);
  const [apiTokenBusy, setApiTokenBusy] = useState(false);
  const [apiTokenRevoking, setApiTokenRevoking] = useState<string | null>(null);
  const [apiTokenError, setApiTokenError] = useState<string | null>(null);
  const [issuedApiToken, setIssuedApiToken] = useState<APIToken | null>(null);
  const [apiTokenForm, setApiTokenForm] = useState<{ name: string; scope: "read-only" | "patch-operator"; expiresDays: number }>({
    name: "",
    scope: "read-only",
    expiresDays: 90,
  });

  const openApiTokenModal = () => {
    setApiTokenError(null);
    setIssuedApiToken(null);
    setApiTokenForm({ name: "", scope: "read-only", expiresDays: 90 });
    setApiTokenOpen(true);
  };

  const closeApiTokenModal = () => {
    setApiTokenOpen(false);
    setIssuedApiToken(null);
    setApiTokenError(null);
  };

  const submitApiToken = async () => {
    setApiTokenBusy(true);
    setApiTokenError(null);
    try {
      const issued = await createApiToken({
        name: apiTokenForm.name.trim(),
        scope: apiTokenForm.scope,
        expires_in_days: apiTokenForm.expiresDays,
      });
      setIssuedApiToken(issued);
      setApiTokenForm({ name: "", scope: "read-only", expiresDays: 90 });
      await apiTokensQuery.refetch();
      toast.push("API token created", "Copy it now; the server stores only a hash.", "success");
    } catch (error) {
      setApiTokenError(error instanceof Error ? error.message : String(error));
    } finally {
      setApiTokenBusy(false);
    }
  };

  const removeApiToken = async (token: APIToken) => {
    setApiTokenRevoking(token.id);
    try {
      await revokeApiToken(token.id);
      await apiTokensQuery.refetch();
      toast.push("API token revoked", `${token.name} can no longer authenticate.`, "success");
    } catch (error) {
      toast.push("Could not revoke token", error instanceof Error ? error.message : String(error), "error");
    } finally {
      setApiTokenRevoking(null);
    }
  };

  const copyApiToken = async (value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      toast.push("Copied", "Copied to the clipboard.", "success");
    } catch {
      toast.push("Copy failed", "Select the token and copy it by hand.", "error");
    }
  };

  const changeRole = async (user: UserRecord, role: string) => {
    setUserBusy(user.id);
    try {
      await updateUser(user.id, { role });
      await usersQuery.refetch();
      toast.push("Role updated", `${user.email} is now ${role}.`, "success");
    } catch (error) {
      toast.push("Could not change role", error instanceof Error ? error.message : String(error), "error");
    } finally {
      setUserBusy(null);
    }
  };

  const toggleUser = async (user: UserRecord) => {
    if (!fleet.isLive) return;
    setUserBusy(user.id);
    try {
      await updateUser(user.id, { disabled: !user.disabled });
      await usersQuery.refetch();
      toast.push(user.disabled ? "Account enabled" : "Account disabled", user.email, "success");
    } catch (error) {
      toast.push("Could not update account", error instanceof Error ? error.message : String(error), "error");
    } finally {
      setUserBusy(null);
    }
  };

  const submitInvite = async () => {
    setUserBusy("invite");
    try {
      await createUser(invite);
      setInvite({ email: "", display_name: "", role: "security_auditor", password: "" });
      setInviteOpen(false);
      await usersQuery.refetch();
      toast.push("User created", "Share the temporary password over a secure channel; ask them to rotate it after sign-in.", "success");
    } catch (error) {
      toast.push("Could not create user", error instanceof Error ? error.message : String(error), "error");
    } finally {
      setUserBusy(null);
    }
  };

  const issued = pki?.issued_serials ?? certificates.filter((c) => c.state !== "revoked").length;
  const revoked = pki?.revoked_serials ?? certificates.filter((c) => c.state === "revoked").length;
  const expiring = certificates.filter((cert) => cert.state === "expiring").length;

  const revoke = async () => {
    if (!revokeTarget) return;
    setBusy(true);
    try {
      await revokeCertificate(revokeTarget.serial, reason);
      await queryClient.invalidateQueries({ queryKey: ["fleet"] });
      toast.push("Certificate revoked", `${revokeTarget.hostname} must re-enroll before its next heartbeat.`, "success");
      setRevokeTarget(null);
    } catch (error) {
      toast.push("Revoke failed", error instanceof Error ? error.message : String(error), "error");
    } finally {
      setBusy(false);
    }
  };

  const downloadCrl = async () => {
    try {
      await downloadWithToken(`${fleet.base}/api/v1/pki/crl.pem`, "openpatch-crl.pem", "");
    } catch (error) {
      toast.push("CRL download failed", error instanceof Error ? error.message : String(error), "error");
    }
  };

  const certHealth = useMemo(() => {
    if (!certificates.length) return 100;
    const valid = certificates.filter((cert) => cert.state === "valid").length;
    return (valid / certificates.length) * 100;
  }, [certificates]);

  return (
    <>
      <PageHeader
        title="Security & access"
        subtitle="Internal CA, agent certificates, two-step sign-in, roles and sessions"
        badges={<Badge tone={certificates.length ? "accent" : "blue"} dot>{certificates.length ? "LIVE" : "NO CERTIFICATES YET"}</Badge>}
        actions={
          <button className="btn" onClick={downloadCrl}>
            <Download className="h-3.5 w-3.5" /> Download CRL
          </button>
        }
      />

      <div className="mb-3 grid grid-cols-2 gap-3 xl:grid-cols-4">
        <div className="panel p-4">
          <div className="flex items-center gap-2 label"><ShieldCheck className="h-3.5 w-3.5 text-accent" /> Internal root CA</div>
          <div className="mt-1.5 text-[14px] font-semibold text-ink">{pki?.root_ca_configured ? "Configured" : "Not configured"}</div>
          <div className="mt-1 font-mono text-[9px] text-muted">{pki?.root_ca_fingerprint ? `${pki.root_ca_fingerprint.slice(0, 29)}…` : "No CA material"}</div>
        </div>
        <div className="panel p-4">
          <div className="label">Issued certificates</div>
          <div className="mt-1 text-[24px] font-semibold text-ink tabular">{issued}</div>
          <div className="mt-1 text-[10.5px] text-muted">Mutual TLS client certs</div>
        </div>
        <div className="panel p-4">
          <div className="label">Revoked</div>
          <div className="mt-1 text-[24px] font-semibold text-danger tabular">{revoked}</div>
          <div className="mt-1 text-[10.5px] text-muted">Listed in the signed CRL</div>
        </div>
        <div className="panel p-4">
          <div className="label">Sessions</div>
          <div className="mt-1 text-[24px] font-semibold text-ink tabular">{sessions.length}</div>
          <div className="mt-1 text-[10.5px] text-muted">{sessions.filter((session) => session.current).length} current browser</div>
        </div>
      </div>

      <div className="mb-3">
        <MfaCard />
      </div>

      <div className="grid grid-cols-1 gap-3 xl:grid-cols-12">
        <Card className="xl:col-span-8" title="Agent certificates" subtitle="Short-lived mTLS identity, one per enrolled endpoint" bodyClass="p-0">
          <div className="overflow-x-auto">
            <table className="w-full min-w-[720px]">
              <thead className="border-b border-softline bg-raised/30">
                <tr>
                  <th className="table-head px-4 py-2.5">Endpoint</th>
                  <th className="table-head px-4 py-2.5">Serial</th>
                  <th className="table-head px-4 py-2.5">Fingerprint</th>
                  <th className="table-head px-4 py-2.5">Expires</th>
                  <th className="table-head px-4 py-2.5">State</th>
                  <th className="table-head px-4 py-2.5"></th>
                </tr>
              </thead>
              <tbody>
                {certificates.map((cert) => (
                  <tr key={cert.serial} className="border-b border-softline last:border-0">
                    <td className="px-4 py-2.5">
                      <div className="text-[11.5px] font-medium text-ink">{cert.hostname}</div>
                      <div className="text-[9px] text-muted">{cert.node_id}</div>
                    </td>
                    <td className="px-4 py-2.5 font-mono text-[10px] text-soft">{cert.serial}</td>
                    <td className="px-4 py-2.5 font-mono text-[9px] text-muted">{cert.fingerprint}</td>
                    <td className="px-4 py-2.5 text-[10px] text-muted">{fmtDate(cert.expires_at)}</td>
                    <td className="px-4 py-2.5">
                      <Badge tone={statusTone(cert.state)} dot>{humanStatus(cert.state)}</Badge>
                    </td>
                    <td className="px-4 py-2.5 text-right">
                      {cert.state !== "revoked" && (
                        <button className="btn-ghost text-danger hover:text-danger" onClick={() => setRevokeTarget(cert)}>
                          Revoke
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {certificates.length === 0 && <div className="p-4"><EmptyState title="No certificates" body="Issue an enrollment token and install an agent; its client certificate will appear here." /></div>}
          <div className="flex flex-wrap items-center gap-3 border-t border-softline px-4 py-2.5 text-[10px] text-muted">
            <span className="inline-flex items-center gap-1.5"><Lock className="h-3 w-3" /> Certificates are stored hashed, never printed after issue.</span>
            <span className="ml-auto">{expiring} expiring soon</span>
          </div>
        </Card>

        <div className="space-y-3 xl:col-span-4">
          <Card title="Trust chain" subtitle="Outbound-only agent communication">
            <div className="flex items-center justify-between">
              <span className="text-[11px] text-muted">Certificate health</span>
              <span className="text-[11px] font-semibold text-ink tabular">{Math.round(certHealth)}%</span>
            </div>
            <ProgressBar value={certHealth} tone={certHealth >= 80 ? "accent" : "amber"} className="mt-1.5" />
            <div className="mt-3 space-y-2">
              {[
                [Fingerprint, "Root CA", pki?.root_ca_fingerprint ? "present" : "missing"],
                [KeyRound, "Client auth", "mTLS required"],
                [Ban, "Revocation", "signed CRL published"],
                [Wifi, "Agent ports", "outbound only"],
              ].map(([Icon, label, value]) => (
                <div key={String(label)} className="flex items-center gap-2 text-[10.5px]">
                  <Icon className="h-3.5 w-3.5 text-muted" />
                  <span className="text-soft">{label as string}</span>
                  <span className="ml-auto text-muted">{value as string}</span>
                </div>
              ))}
            </div>
            <div className="mt-3 rounded-lg border border-line bg-raised/40 px-3 py-2 text-[10px] leading-relaxed text-muted">
              The root CA stays on the server. Agents receive only a client certificate; no inbound port is
              opened on a managed endpoint.
            </div>
          </Card>

          <Card title="Current sessions" subtitle="Browser sessions issued by the API" bodyClass="p-0">
            <div className="divide-y divide-softline">
              {sessions.map((session) => (
                <div key={session.id} className="flex items-center gap-2.5 px-4 py-2.5">
                  <span className={`h-1.5 w-1.5 rounded-full ${session.current ? "bg-accent" : "bg-muted"}`} />
                  <div className="min-w-0 flex-1">
                    <div className="text-[10.5px] text-soft">{session.ip_address}</div>
                    <div className="text-[9px] text-muted">Seen {relTime(session.last_seen_at)}</div>
                  </div>
                  {session.current && <Badge tone="accent">this browser</Badge>}
                </div>
              ))}
              {sessions.length === 0 && <div className="px-4 py-5 text-center text-[10.5px] text-muted">No sessions reported.</div>}
            </div>
          </Card>
        </div>
      </div>

      <Card
        className="mt-3"
        title={<span className="flex items-center gap-2"><Users className="h-4 w-4 text-muted" /> Users and roles</span>}
        subtitle="Local accounts and directory-mapped operators. Every change is audited."
        action={
          <button className="btn-primary h-8" onClick={() => setInviteOpen(true)} disabled={!fleet.isLive}>
            <UserCog className="h-3.5 w-3.5" /> Invite user
          </button>
        }
        bodyClass="p-0"
      >
        <div className="overflow-x-auto">
          <table className="w-full min-w-[820px]">
            <thead className="border-b border-softline bg-raised/30">
              <tr>
                <th className="table-head px-4 py-2.5">User</th>
                <th className="table-head px-4 py-2.5">Role</th>
                <th className="table-head px-4 py-2.5">Source</th>
                <th className="table-head px-4 py-2.5">Last sign-in</th>
                <th className="table-head px-4 py-2.5">State</th>
                <th className="table-head px-4 py-2.5"></th>
              </tr>
            </thead>
            <tbody>
              {users.map((user) => (
                <tr key={user.id} className="border-b border-softline last:border-0">
                  <td className="px-4 py-2.5">
                    <div className="text-[11.5px] font-medium text-ink">{user.display_name || user.email}</div>
                    <div className="text-[9.5px] text-muted">{user.email}</div>
                  </td>
                  <td className="px-4 py-2.5">
                    <select
                      className="input h-7 py-0 text-[10.5px]"
                      value={user.role}
                      onChange={(event) => void changeRole(user, event.target.value)}
                      disabled={!fleet.isLive || userBusy === user.id}
                      aria-label={`Role for ${user.email}`}
                    >
                      {roles.map((role) => (
                        <option key={role.name} value={role.name}>{role.name}</option>
                      ))}
                    </select>
                  </td>
                  <td className="px-4 py-2.5"><Badge tone={user.source === "ldap" ? "blue" : "neutral"}>{user.source}</Badge></td>
                  <td className="px-4 py-2.5 text-[10px] text-muted">{user.last_login_at ? relTime(user.last_login_at) : "never"}</td>
                  <td className="px-4 py-2.5">
                    <Badge tone={user.disabled ? "danger" : "accent"} dot>{user.disabled ? "disabled" : "active"}</Badge>
                  </td>
                  <td className="px-4 py-2.5 text-right">
                    <button
                      className={`btn-ghost h-7 text-[10px] ${user.disabled ? "text-accent" : "text-danger"}`}
                      onClick={() => void toggleUser(user)}
                      disabled={!fleet.isLive || userBusy === user.id}
                    >
                      {userBusy === user.id ? <Loader2 className="h-3 w-3 animate-spin" /> : user.disabled ? "Enable" : "Disable"}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {!fleet.isLive && (
          <div className="px-4 py-5 text-center text-[11px] text-muted">Connect the server to read and manage real accounts.</div>
        )}
        {fleet.isLive && users.length === 0 && !userError && <div className="px-4 py-5 text-center text-[11px] text-muted">No local users yet; the admin token or a bootstrap account still works.</div>}
        {userError && (
          <div className="border-t border-softline px-4 py-3 text-[10.5px] leading-relaxed text-amber">
            {userError} — your role may be read-only. A super admin can grant users:read and users:write.
          </div>
        )}
        <div className="flex flex-wrap items-center gap-3 border-t border-softline px-4 py-2.5 text-[10px] text-muted">
          <KeyRound className="h-3 w-3" />
          <span>Passwords are bcrypt hashes. Disabling an account revokes its sessions on the next request.</span>
          <span className="ml-auto">{users.length} account{users.length === 1 ? "" : "s"}</span>
        </div>
      </Card>

      <Card
        className="mt-3"
        title={<span className="flex items-center gap-2"><KeyRound className="h-4 w-4 text-muted" /> API tokens</span>}
        subtitle="Scoped automation credentials for CI, scripts and monitoring. Only a hash is stored and every use is audited."
        action={
          <button className="btn-primary h-8" onClick={openApiTokenModal} disabled={!fleet.isLive}>
            <KeyRound className="h-3.5 w-3.5" /> New API token
          </button>
        }
        bodyClass="p-0"
      >
        <div className="overflow-x-auto">
          <table className="w-full min-w-[820px]">
            <thead className="border-b border-softline bg-raised/30">
              <tr>
                <th className="table-head px-4 py-2.5">Name</th>
                <th className="table-head px-4 py-2.5">Prefix</th>
                <th className="table-head px-4 py-2.5">Scope</th>
                <th className="table-head px-4 py-2.5">Expires</th>
                <th className="table-head px-4 py-2.5">Last used</th>
                <th className="table-head px-4 py-2.5">State</th>
                <th className="table-head px-4 py-2.5"></th>
              </tr>
            </thead>
            <tbody>
              {apiTokens.map((token) => (
                <tr key={token.id} className="border-b border-softline last:border-0">
                  <td className="px-4 py-2.5">
                    <div className="text-[11.5px] font-medium text-ink">{token.name}</div>
                    <div className="text-[9px] text-muted">{token.created_by || "—"}</div>
                  </td>
                  <td className="px-4 py-2.5 font-mono text-[10px] text-soft">{token.token_prefix}</td>
                  <td className="px-4 py-2.5">
                    <Badge tone={token.scope === "patch-operator" ? "accent" : "blue"}>{token.scope}</Badge>
                  </td>
                  <td className="px-4 py-2.5 text-[10px] text-muted">{token.expires_at ? fmtDate(token.expires_at) : "never"}</td>
                  <td className="px-4 py-2.5 text-[10px] text-muted">{token.last_used_at ? relTime(token.last_used_at) : "never"}</td>
                  <td className="px-4 py-2.5">
                    <Badge tone={token.state === "active" ? "accent" : token.state === "revoked" ? "danger" : "amber"} dot>
                      {token.state}
                    </Badge>
                  </td>
                  <td className="px-4 py-2.5 text-right">
                    {token.state === "active" && (
                      <button
                        className="btn-ghost h-7 text-[10px] text-danger"
                        onClick={() => void removeApiToken(token)}
                        disabled={apiTokenRevoking === token.id}
                      >
                        {apiTokenRevoking === token.id ? <Loader2 className="h-3 w-3 animate-spin" /> : "Revoke"}
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {apiTokens.length === 0 && !apiTokensLoadError && (
          <div className="p-4">
            <EmptyState
              icon={<KeyRound className="h-4 w-4" />}
              title="No API tokens"
              body="Create a read-only or patch-operator token for automation. The shared admin token is break-glass only."
              action={<button className="btn-primary" onClick={openApiTokenModal} disabled={!fleet.isLive}>New API token</button>}
            />
          </div>
        )}
        {apiTokensLoadError && (
          <div className="border-t border-softline px-4 py-3 text-[10.5px] leading-relaxed text-amber">
            {apiTokensLoadError} — only super admins can manage API tokens.
          </div>
        )}
        <div className="flex flex-wrap items-center gap-3 border-t border-softline px-4 py-2.5 text-[10px] text-muted">
          <Lock className="h-3 w-3" />
          <span>read-only can inspect the fleet, audit trail and /metrics. patch-operator can also approve, cache, push and roll back.</span>
          <span className="ml-auto">OpenAPI: /api/v1/openapi.json</span>
        </div>
      </Card>

      <div className="mt-3 grid grid-cols-1 gap-3 lg:grid-cols-3">
        {roles.map((role) => (
          <Card key={role.name} title={<span className="flex items-center gap-2"><UserCog className="h-4 w-4 text-muted" /> {role.name.replaceAll("_", " ")}</span>} subtitle={role.description}>
            <div className="flex items-center justify-between">
              <Badge tone={role.name === "super_admin" ? "violet" : role.name === "patch_operator" ? "accent" : "blue"}>{role.name}</Badge>
              <span className="text-[10px] text-muted">{role.user_count} user{role.user_count === 1 ? "" : "s"}</span>
            </div>
            <div className="mt-3 flex flex-wrap gap-1.5">
              {(Array.isArray(role.permissions) ? role.permissions : []).map((permission) => (
                <span key={permission} className="chip font-mono text-[9px]">{permission}</span>
              ))}
            </div>
          </Card>
        ))}
      </div>

      <div className="panel mt-3 flex flex-wrap items-center gap-3 p-3 text-[10px] text-muted">
        <BadgeCheck className="h-3.5 w-3.5 text-accent" />
        <span>Roles map to API scopes. LDAP groups can grant a role on sign-in when directory sync is enabled.</span>
        <button className="btn-ghost ml-auto" onClick={() => shell.navigate("audit")}>
          <ScrollText className="h-3 w-3" /> See who changed what
        </button>
      </div>

      <Modal
        open={Boolean(revokeTarget)}
        onClose={() => setRevokeTarget(null)}
        title={`Revoke ${revokeTarget?.hostname ?? "certificate"}?`}
        subtitle="The agent will fail its next mutual-TLS request and must re-enroll."
        footer={
          <>
            <button className="btn" onClick={() => setRevokeTarget(null)} disabled={busy}>Cancel</button>
            <button className="btn-primary border-danger/40 bg-danger text-white" onClick={revoke} disabled={busy}>
              {busy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Ban className="h-3.5 w-3.5" />}
              Revoke certificate
            </button>
          </>
        }
      >
        <div className="space-y-3">
          <KeyValue
            items={[
              { label: "Serial", value: revokeTarget?.serial, mono: true },
              { label: "Expires", value: fmtDate(revokeTarget?.expires_at) },
            ]}
          />
          <div>
            <label className="label" htmlFor="revoke-reason">Reason</label>
            <input id="revoke-reason" className="input mt-1" value={reason} onChange={(event) => setReason(event.target.value)} />
          </div>
          <div className="rounded-lg border border-danger/25 bg-danger/[0.05] px-3 py-2 text-[10.5px] leading-relaxed text-danger">
            The serial is added to the signed certificate revocation list. This cannot be undone.
          </div>
        </div>
      </Modal>

      <Modal
        open={inviteOpen}
        onClose={() => setInviteOpen(false)}
        title="Invite a local user"
        subtitle="They receive a role immediately; give them the temporary password over a secure channel."
        footer={
          <>
            <button className="btn" onClick={() => setInviteOpen(false)} disabled={userBusy === "invite"}>
              Cancel
            </button>
            <button
              className="btn-primary"
              onClick={submitInvite}
              disabled={userBusy === "invite" || !invite.email.trim() || invite.password.length < 10}
            >
              {userBusy === "invite" ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <UserCog className="h-3.5 w-3.5" />}
              Create user
            </button>
          </>
        }
      >
        <div className="space-y-3">
          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="label" htmlFor="invite-name">Display name</label>
              <input id="invite-name" className="input mt-1" value={invite.display_name} onChange={(event) => setInvite({ ...invite, display_name: event.target.value })} placeholder="Alex Operator" />
            </div>
            <div>
              <label className="label" htmlFor="invite-email">Email</label>
              <input id="invite-email" className="input mt-1" type="email" value={invite.email} onChange={(event) => setInvite({ ...invite, email: event.target.value })} placeholder="alex@example.internal" />
            </div>
          </div>
          <div>
            <label className="label" htmlFor="invite-role">Role</label>
            <select id="invite-role" className="input mt-1" value={invite.role} onChange={(event) => setInvite({ ...invite, role: event.target.value })}>
              {roles.map((role) => (
                <option key={role.name} value={role.name}>{role.name} — {role.description}</option>
              ))}
            </select>
          </div>
          <div>
            <label className="label" htmlFor="invite-password">Temporary password</label>
            <input id="invite-password" className="input mt-1 font-mono text-[11px]" type="password" value={invite.password} onChange={(event) => setInvite({ ...invite, password: event.target.value })} placeholder="At least 10 characters" />
            <p className="mt-1 text-[9.5px] leading-relaxed text-muted">The password is hashed with bcrypt and never shown again. Minimum 10 characters.</p>
          </div>
          {userError && <div className="rounded-lg border border-danger/25 bg-danger/[0.05] px-3 py-2 text-[10.5px] text-danger">{userError}</div>}
        </div>
      </Modal>

      <Modal
        open={apiTokenOpen}
        onClose={closeApiTokenModal}
        title={issuedApiToken ? "Copy your API token" : "Create an API token"}
        subtitle={issuedApiToken ? "This plaintext token is shown once and is not stored by the server." : "Pick the smallest scope the automation needs."}
        footer={
          issuedApiToken ? (
            <>
              <button className="btn" onClick={() => void copyApiToken(issuedApiToken.token ?? "")}>
                <Copy className="h-3.5 w-3.5" /> Copy token
              </button>
              <button className="btn-primary" onClick={closeApiTokenModal}>
                I saved it
              </button>
            </>
          ) : (
            <>
              <button className="btn" onClick={closeApiTokenModal} disabled={apiTokenBusy}>
                Cancel
              </button>
              <button
                className="btn-primary"
                onClick={() => void submitApiToken()}
                disabled={apiTokenBusy || !apiTokenForm.name.trim()}
              >
                {apiTokenBusy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <KeyRound className="h-3.5 w-3.5" />}
                Create token
              </button>
            </>
          )
        }
      >
        {issuedApiToken ? (
          <div className="space-y-3">
            <div>
              <div className="label">Bearer token</div>
              <div className="mt-1 flex gap-2">
                <input
                  className="input font-mono text-[10.5px]"
                  readOnly
                  value={issuedApiToken.token ?? ""}
                  onFocus={(event) => event.target.select()}
                />
                <button className="btn shrink-0" onClick={() => void copyApiToken(issuedApiToken.token ?? "")}>
                  <Copy className="h-3.5 w-3.5" /> Copy
                </button>
              </div>
            </div>
            <div className="rounded-lg border border-amber/25 bg-amber/[0.05] px-3 py-2 text-[10.5px] leading-relaxed text-amber">
              Use it as <span className="font-mono">Authorization: Bearer &lt;token&gt;</span>. Store it in a secret manager;
              it will not be shown again. Revoke it from this screen if it leaks.
            </div>
            <div className="flex flex-wrap gap-2 text-[10px] text-muted">
              <span className="chip font-mono text-[9px]">{issuedApiToken.token_prefix}</span>
              <span className="chip font-mono text-[9px]">{issuedApiToken.scope}</span>
              <span className="chip font-mono text-[9px]">
                expires {issuedApiToken.expires_at ? fmtDate(issuedApiToken.expires_at) : "never"}
              </span>
            </div>
          </div>
        ) : (
          <div className="space-y-3">
            <div>
              <label className="label" htmlFor="api-token-name">Name</label>
              <input
                id="api-token-name"
                className="input mt-1"
                value={apiTokenForm.name}
                onChange={(event) => setApiTokenForm({ ...apiTokenForm, name: event.target.value })}
                placeholder="nightly-patch-runner"
                maxLength={120}
              />
              <p className="mt-1 text-[9.5px] text-muted">What this token is for; shown in the list and audit trail.</p>
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="label" htmlFor="api-token-scope">Scope</label>
                <select
                  id="api-token-scope"
                  className="input mt-1"
                  value={apiTokenForm.scope}
                  onChange={(event) =>
                    setApiTokenForm({ ...apiTokenForm, scope: event.target.value as "read-only" | "patch-operator" })
                  }
                >
                  <option value="read-only">read-only</option>
                  <option value="patch-operator">patch-operator</option>
                </select>
              </div>
              <div>
                <label className="label" htmlFor="api-token-expiry">Expires</label>
                <select
                  id="api-token-expiry"
                  className="input mt-1"
                  value={apiTokenForm.expiresDays}
                  onChange={(event) => setApiTokenForm({ ...apiTokenForm, expiresDays: Number(event.target.value) })}
                >
                  <option value={30}>30 days</option>
                  <option value={90}>90 days</option>
                  <option value={180}>180 days</option>
                  <option value={365}>365 days</option>
                  <option value={730}>730 days</option>
                  <option value={0}>Never</option>
                </select>
              </div>
            </div>
            <div className="rounded-lg border border-line bg-raised/40 px-3 py-2 text-[10px] leading-relaxed text-muted">
              <span className="font-mono">read-only</span> can read endpoints, findings, rings, audit and Prometheus
              metrics. <span className="font-mono">patch-operator</span> can also approve, cache, push and roll back
              patches and manage enrollment tokens. Neither can create tokens or change users.
            </div>
            {apiTokenError && (
              <div className="rounded-lg border border-danger/25 bg-danger/[0.05] px-3 py-2 text-[10.5px] text-danger">
                {apiTokenError}
              </div>
            )}
          </div>
        )}
      </Modal>
    </>
  );
}
