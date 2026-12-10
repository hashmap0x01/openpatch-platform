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
import { useQueryClient } from "@tanstack/react-query";
import { useFleet } from "@/lib/fleet";
import { useShell } from "@/lib/shell";
import { downloadWithToken, revokeCertificate } from "@/lib/api";
import { fmtDate, fmtDateTime, humanStatus, relTime, statusTone } from "@/lib/format";
import type { CertificateRecord } from "@/lib/types";
import { Badge, Card, EmptyState, KeyValue, Modal, ProgressBar } from "@/components/ui";
import { PageHeader, SampleBanner } from "@/components/Layout";
import { useToast } from "@/components/Toast";

const ROLES = [
  {
    name: "super_admin",
    label: "Super admin",
    description: "Full control, including users, tokens, certificates and settings.",
    tone: "violet" as const,
    permissions: ["users:write", "tokens:write", "certificates:write", "directory:write", "audit:read", "*"],
    users: 1,
  },
  {
    name: "patch_operator",
    label: "Patch operator",
    description: "Runs the fleet: approves and pushes patches, manages rings and the cache.",
    tone: "accent" as const,
    permissions: ["nodes:read", "patches:write", "cache:write", "rings:write", "deployment:write"],
    users: 3,
  },
  {
    name: "security_auditor",
    label: "Security auditor",
    description: "Read-only access to exposure, hardening evidence, audit and reports.",
    tone: "blue" as const,
    permissions: ["nodes:read", "vulnerabilities:read", "audit:read", "reports:read"],
    users: 2,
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

      <div className="mt-3 grid grid-cols-1 gap-3 lg:grid-cols-3">
        {ROLES.map((role) => (
          <Card key={role.name} title={<span className="flex items-center gap-2"><UserCog className="h-4 w-4 text-muted" /> {role.label}</span>} subtitle={role.description}>
            <div className="flex items-center justify-between">
              <Badge tone={role.tone}>{role.name}</Badge>
              <span className="text-[10px] text-muted">{role.users} user{role.users === 1 ? "" : "s"}</span>
            </div>
            <div className="mt-3 flex flex-wrap gap-1.5">
              {role.permissions.map((permission) => (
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
    </>
  );
}
