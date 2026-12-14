import { useState } from "react";
import {
  CheckCircle2,
  Copy,
  Fingerprint,
  KeyRound,
  Loader2,
  Lock,
  ShieldCheck,
  ShieldOff,
  Smartphone,
} from "lucide-react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useFleet } from "@/lib/fleet";
import { confirmMfaEnrollment, disableMfa, loadMfaStatus, startMfaEnrollment } from "@/lib/api";
import type { MfaEnrollment } from "@/lib/types";
import { Badge, Card, Modal } from "@/components/ui";
import { useToast } from "@/components/Toast";
import { fmtDateTime } from "@/lib/format";

function groupSecret(secret: string): string {
  return secret.replace(/(.{4})/g, "$1 ").trim();
}

export function MfaCard() {
  const fleet = useFleet();
  const toast = useToast();
  const queryClient = useQueryClient();
  const [enrollment, setEnrollment] = useState<MfaEnrollment | null>(null);
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [recoveryCodes, setRecoveryCodes] = useState<string[] | null>(null);
  const [disableOpen, setDisableOpen] = useState(false);
  const [disableCode, setDisableCode] = useState("");

  const statusQuery = useQuery({
    queryKey: ["mfa", fleet.base, fleet.hasToken],
    queryFn: loadMfaStatus,
    enabled: fleet.isLive && fleet.hasToken,
    retry: false,
    staleTime: 30_000,
  });
  const status = statusQuery.data;
  const enabled = Boolean(status?.enabled);
  const canEnroll = Boolean(status?.can_enroll) && !enabled;

  const reload = async () => {
    await statusQuery.refetch();
    await queryClient.invalidateQueries({ queryKey: ["fleet"] });
  };

  const begin = async () => {
    setBusy(true);
    try {
      const result = await startMfaEnrollment();
      setEnrollment(result);
      setCode("");
    } catch (error) {
      toast.push("Could not start setup", error instanceof Error ? error.message : String(error), "error");
    } finally {
      setBusy(false);
    }
  };

  const confirm = async () => {
    setBusy(true);
    try {
      const result = await confirmMfaEnrollment(code.trim());
      setRecoveryCodes(result.recovery_codes);
      setEnrollment(null);
      setCode("");
      toast.push("Two-step sign-in enabled", "Keep the recovery codes somewhere safe.", "success");
      await reload();
    } catch (error) {
      toast.push("Code not accepted", error instanceof Error ? error.message : String(error), "error");
    } finally {
      setBusy(false);
    }
  };

  const turnOff = async () => {
    setBusy(true);
    try {
      await disableMfa(disableCode.trim());
      setDisableOpen(false);
      setDisableCode("");
      toast.push("Two-step sign-in turned off", "A password alone can sign in again.", "success");
      await reload();
    } catch (error) {
      toast.push("Could not turn off", error instanceof Error ? error.message : String(error), "error");
    } finally {
      setBusy(false);
    }
  };

  const copyText = async (value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      toast.push("Copied", "Copied to the clipboard.", "success");
    } catch {
      toast.push("Copy failed", "Select the text and copy it by hand.", "error");
    }
  };

  return (
    <>
      <Card
        title={
          <span className="inline-flex items-center gap-2">
            <Fingerprint className="h-3.5 w-3.5 text-accent" /> Two-step sign-in
          </span>
        }
        subtitle="Require a six-digit code from an authenticator app after the password step."
        action={
          enabled ? (
            <Badge tone="accent" dot>
              On
            </Badge>
          ) : status?.can_enroll ? (
            <Badge tone="neutral">Off</Badge>
          ) : (
            <Badge tone="amber">Not available for this session</Badge>
          )
        }
      >
        {enabled ? (
          <div className="space-y-3">
            <div className="flex items-start gap-2 rounded-lg border border-accent/25 bg-accent/[0.05] px-3 py-2.5">
              <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-accent" />
              <div className="text-[11px] leading-relaxed text-soft">
                This account now needs an authenticator code at every sign-in. Enabled{" "}
                {status?.confirmed_at ? fmtDateTime(status.confirmed_at) : "recently"} · last code used{" "}
                {status?.last_used_at ? fmtDateTime(status.last_used_at) : "not yet"}.
              </div>
            </div>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-[11px] text-muted">
                <KeyRound className="h-3.5 w-3.5" />
                {status?.recovery_codes_remaining ?? 0} unused recovery codes
                {(status?.recovery_codes_remaining ?? 0) === 0 && (
                  <span className="text-amber">— generate new ones by turning it off and on again</span>
                )}
              </div>
              <button className="btn" onClick={() => setDisableOpen(true)}>
                <ShieldOff className="h-3.5 w-3.5" /> Turn off
              </button>
            </div>
          </div>
        ) : canEnroll ? (
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-start gap-2 text-[11px] leading-relaxed text-muted">
              <Smartphone className="mt-0.5 h-4 w-4 shrink-0 text-muted" />
              <span>
                Use any TOTP authenticator (1Password, Bitwarden, Aegis, Google Authenticator). You get ten
                one-time recovery codes when setup finishes.
              </span>
            </div>
            <button className="btn-primary" onClick={begin} disabled={busy}>
              {busy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Lock className="h-3.5 w-3.5" />}
              Set up authenticator
            </button>
          </div>
        ) : (
          <div className="flex items-start gap-2 text-[11px] leading-relaxed text-muted">
            <Lock className="mt-0.5 h-4 w-4 shrink-0 text-muted" />
            <span>
              {status?.reason ||
                "Sign in with a user account to enroll an authenticator. The shared admin token remains a break-glass credential and cannot hold a second factor."}
            </span>
          </div>
        )}
      </Card>

      <Modal
        open={Boolean(enrollment)}
        onClose={() => setEnrollment(null)}
        title="Set up two-step sign-in"
        subtitle="Add this account to your authenticator, then type the current code."
        footer={
          <>
            <button className="btn" onClick={() => setEnrollment(null)} disabled={busy}>
              Cancel
            </button>
            <button className="btn-primary" onClick={confirm} disabled={busy || code.trim().length < 6}>
              {busy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <CheckCircle2 className="h-3.5 w-3.5" />}
              Confirm code
            </button>
          </>
        }
      >
        {enrollment && (
          <div className="space-y-3">
            <ol className="list-decimal space-y-1 pl-4 text-[11px] leading-relaxed text-muted">
              <li>Open your authenticator app and choose “Add account”.</li>
              <li>Paste the setup key below, or open the link on the device.</li>
              <li>Type the six-digit code the app shows to finish.</li>
            </ol>
            <div>
              <div className="label">Setup key</div>
              <div className="mt-1 flex gap-2">
                <input className="input font-mono text-[11.5px] tracking-wider" readOnly value={groupSecret(enrollment.secret)} />
                <button className="btn shrink-0" onClick={() => copyText(enrollment.secret)}>
                  <Copy className="h-3.5 w-3.5" /> Copy
                </button>
              </div>
            </div>
            <div>
              <div className="label">otpauth link</div>
              <div className="mt-1 flex gap-2">
                <input className="input font-mono text-[9.5px]" readOnly value={enrollment.otpauth_url} />
                <button className="btn shrink-0" onClick={() => copyText(enrollment.otpauth_url)}>
                  <Copy className="h-3.5 w-3.5" />
                </button>
              </div>
              <p className="mt-1 text-[10.5px] leading-relaxed text-muted">
                {enrollment.issuer} · {enrollment.digits} digits · {enrollment.period}-second period · SHA-1
              </p>
            </div>
            <div>
              <label className="label" htmlFor="mfa-confirm-code">
                Code from the app
              </label>
              <input
                id="mfa-confirm-code"
                className="input mt-1 font-mono tracking-[0.3em]"
                value={code}
                onChange={(event) => setCode(event.target.value)}
                placeholder="123456"
                inputMode="numeric"
                autoComplete="one-time-code"
                autoFocus
              />
            </div>
            <div className="rounded-lg border border-line bg-raised/40 px-3 py-2 text-[10px] leading-relaxed text-muted">
              The server seals this secret with its master key. It is never shown again after setup.
            </div>
          </div>
        )}
      </Modal>

      <Modal
        open={Boolean(recoveryCodes)}
        onClose={() => setRecoveryCodes(null)}
        title="Save your recovery codes"
        subtitle="Each code signs in once if you lose the authenticator. They are shown only now."
        footer={
          <>
            <button
              className="btn"
              onClick={() => copyText((recoveryCodes ?? []).join("\n"))}
            >
              <Copy className="h-3.5 w-3.5" /> Copy all
            </button>
            <button className="btn-primary" onClick={() => setRecoveryCodes(null)}>
              I saved them
            </button>
          </>
        }
      >
        <div className="grid grid-cols-2 gap-2 rounded-xl border border-line bg-raised/40 p-3 font-mono text-[11.5px] text-soft">
          {(recoveryCodes ?? []).map((item) => (
            <span key={item}>{item}</span>
          ))}
        </div>
      </Modal>

      <Modal
        open={disableOpen}
        onClose={() => setDisableOpen(false)}
        title="Turn off two-step sign-in?"
        subtitle="Enter a current authenticator code or an unused recovery code to confirm."
        footer={
          <>
            <button className="btn" onClick={() => setDisableOpen(false)} disabled={busy}>
              Keep it on
            </button>
            <button
              className="btn-primary border-danger/40 bg-danger text-white"
              onClick={turnOff}
              disabled={busy || disableCode.trim().length < 6}
            >
              {busy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <ShieldOff className="h-3.5 w-3.5" />}
              Turn off
            </button>
          </>
        }
      >
        <div className="space-y-2">
          <label className="label" htmlFor="mfa-disable-code">
            Code
          </label>
          <input
            id="mfa-disable-code"
            className="input font-mono tracking-[0.3em]"
            value={disableCode}
            onChange={(event) => setDisableCode(event.target.value)}
            placeholder="123456 or recovery code"
            autoComplete="one-time-code"
          />
          <p className="text-[10.5px] leading-relaxed text-muted">
            After this, the account signs in with its password alone.
          </p>
        </div>
      </Modal>
    </>
  );
}
