import { useMemo, useState } from "react";
import {
  BadgeCheck,
  Ban,
  CheckCircle2,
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
import { createUser, downloadWithToken, loadUsers, revokeCertificate, updateUser } from "@/lib/api";
import { fmtDate, fmtDateTime, humanStatus, relTime, statusTone } from "@/lib/format";
import type { CertificateRecord, RoleRecord, UserRecord } from "@/lib/types";
import { Badge, Card, EmptyState, KeyValue, Modal, ProgressBar } from "@/components/ui";
import { PageHeader, SampleBanner } from "@/components/Layout";
import { useToast } from "@/components/Toast";

const SAMPLE_ROLES: RoleRecord[] = [
  {
    name: "super_admin",
    description: "Full control, including users, tokens, certificates and settings.",
    permissions: ["users:write", "tokens:write", "certificates:write", "directory:write", "audit:read", "*"],
    user_count: 1,
  },
  {
    name: "patch_operator",
    description: "Runs the fleet: approves and pushes patches, manages rings and the cache.",
    permissions: ["nodes:read", "patches:write", "cache:write", "rings:write", "deployment:write"],
    user_count: 3,
  },
  {
    name: "security_auditor",
    description: "Read-only access to exposure, hardening evidence, audit and reports.",
    permissions: ["nodes:read", "vulnerabilities:read", "audit:read", "reports:read"],
    user_count: 2,
  },
];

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
  const roles = usersQuery.data?.roles ?? SAMPLE_ROLES;
  const userError = usersQuery.error instanceof Error ? usersQuery.error.message : null;

  const changeRole = async (user: UserRecord, role: string) => {
    if (!fleet.isLive) return;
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
    if (!fleet.isLive) {
      toast.push("Sample revoke", `${revokeTarget.hostname} was not changed. Sample mode never revokes a certificate.`, "info");
      setRevokeTarget(null);
      return;
    }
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
        subtitle="Internal CA, agent certificates, roles and sessions"
        badges={<Badge tone={fleet.isLive ? "accent" : "amber"} dot>{fleet.isLive ? "LIVE" : "SAMPLE"}</Badge>}
        actions={
          <button className="btn" onClick={downloadCrl}>
            <Download className="h-3.5 w-3.5" /> Download CRL
          </button>
        }
      />
      <SampleBanner />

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
    </>
  );
}
