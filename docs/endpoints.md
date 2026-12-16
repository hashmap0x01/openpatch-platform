# Endpoint agents

The OpenPatch agent is a single Go binary for Windows, Linux and macOS. It
enrolls once, stores a client certificate and a secret, then polls the control
plane for inventory and patch tasks. Every connection is outbound, so a managed
machine needs no inbound port and works behind NAT.

Agents report their platform (`arch`, `os_type`) and `agent_version` on every
heartbeat/sync. The signed self-update manifest is published at
`GET /api/v1/agents/releases/manifest`; an operator queues an update with
`POST /api/v1/nodes/{id}/agent-update` (optional body `{"version":"...","force":false}`),
which returns 202 with the task id and queues an `UPDATE_AGENT` task containing
the signed manifest entry. Result rows appear in `agent_tasks` and the node's
`agent_version` updates after the agent restarts.

Current agents use protocol v2: one `POST /api/v1/agents/sync` per cycle carries
presence, metadata and finished task results, returns newly claimed tasks in
the same response, compresses request bodies with gzip and can long-poll for up
to 25 s so a queued task is delivered immediately (woken over Redis pub/sub).
Each node applies a deterministic jitter from its node id. The older
`/api/v1/agents/heartbeat`, `/tasks` and `/tasks/{id}/result` endpoints remain
for already-installed agents and Android builds; v2 falls back to them when the
server answers 404/405.

## Build the agent binaries

The Compose image cross-builds all six binaries into `/data/agent`, so the
installer works on a fresh deployment with no extra step. For a source build,
run:

```bash
make agents
```

That writes `dist/agent/openpatch-agent-<os>-<arch>`; the server searches the
configured `OPENPATCH_AGENT_DIR`, `dist/agent`, `data/agent` and its own
directory, so a local run finds them without a copy.

## Issue an enrollment token

Tokens are one-use by default and expire. Issue one per machine, or raise
`max_uses` for a small batch.

```bash
# Create a patch-operator API token under Security & access → API tokens,
# or with POST /api/v1/api-tokens. See docs/api.md. Keep the shared admin
# token for break-glass use only.
OP_TOKEN='op_api_<patch-operator-token>'
BASE=http://localhost:3000

ENROLL=$(curl -s -X POST "$BASE/api/v1/tokens" \
  -H "Authorization: Bearer $OP_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"note":"linux canary","expires_in_hours":24,"max_uses":1}' | jq -r .token)
```

The console's **Deploy & directory** view does the same with a button and shows
the token once.

## Install on Linux and macOS

The agent is a **root system service** because applying OS packages needs
administrator rights. Always run the installer with `sudo`:

```bash
curl -fsSL "$BASE/api/v1/agents/install.sh" | \
  sudo OPENPATCH_TOKEN="$ENROLL" OPENPATCH_RING=canary bash
```

The script installs the binary, writes `/etc/openpatch/agent.env`, creates a
systemd unit with `User=root` (Linux) or a root LaunchDaemon (macOS), and
starts it at boot. If you start it without sudo it asks sudo once and repeats
the same script; a non-root test install is only possible with
`OPENPATCH_INSTALL_ROOT` and does not start a service.

The unit deliberately does **not** use `ProtectSystem=strict`: a patch agent
must be able to write `/usr`, `/etc`, `/var` and `/boot`, otherwise apt, dnf,
pacman, rpm and dpkg fail. The agent still has no inbound listener.

Check the host before changing it:

```bash
curl -fsSL "$BASE/api/v1/agents/install.sh" | bash -s -- --check
```

If an older user-mode agent was installed for the sudo caller, the installer
disables that user service after the root service is running, so two agents do
not heartbeat the same hostname.

The console shows **privileged** for a root/admin agent and **no root** for a
user-mode agent. A user-mode agent can inventory the host and run the safe
pipeline self-test, but real package installs will fail. The fleet overview and
the endpoint drawer both carry a warning until the root service is installed.

## Install on Windows

Download `install.ps1` and run it from an elevated shell:

```powershell
Invoke-WebRequest "$Base/api/v1/agents/install.ps1" -OutFile install.ps1
.\install.ps1 -Token $Enroll -ServerUrl $Base
```

It installs `OpenPatchAgent` as an automatic **LocalSystem** service. The
script refuses to run outside an elevated PowerShell, downloads the
architecture-matched binary, registers the machine, writes machine-scoped
environment variables and starts the service. GPO startup scripts and WinRM
sessions already run with administrator rights.

### GPO deployment

Generate one enrollment token per batch, then place the installer on a share
readable by `Domain Computers`:

```powershell
Invoke-WebRequest "http://openpatch.example.internal:3000/api/v1/agents/install.ps1" `
  -OutFile "\\fileserver\openpatch\install.ps1"

powershell.exe -NoProfile -ExecutionPolicy Bypass `
  -File "\\fileserver\openpatch\install.ps1" `
  -Token "<enrollment-token>" `
  -ServerUrl "https://openpatch.example.internal:3000"
```

Use it as a GPO startup script, or wrap it in an MSI for Intune or SCCM. Keep
the token out of world-readable shares and rotate it after the deployment
window. The **Export GPO package** action builds a zip with the ADMX files, a
startup script, the internal root CA and a one-use token. Treat that zip as a
secret until the token has been used.

## Remote deployment with WinRM, SSH or Ansible

`POST /api/v1/deployments` issues a short-lived, use-limited token, generates a
ready-to-run archive and records an auditable job. The server never stores WinRM
or SSH credentials; the operator runs the generated script with their own
rights.

```bash
curl -s -X POST "$BASE/api/v1/deployments" \
  -H "Authorization: Bearer $OP_TOKEN" -H 'Content-Type: application/json' \
  -d '{
    "method": "ssh",
    "ring": "Pilot",
    "targets": [
      {"hostname":"web-01","ou":"OU=Linux,DC=example,DC=com","os":"Ubuntu 24.04"},
      {"hostname":"web-02","ou":"OU=Linux,DC=example,DC=com","os":"Ubuntu 24.04"}
    ]
  }'

curl -s -H "Authorization: Bearer $OP_TOKEN" \
  "$BASE/api/v1/deployments?limit=50"
curl -s -H "Authorization: Bearer $OP_TOKEN" \
  -o deployment.zip "$BASE/api/v1/deployments/<job-id>/artifact"
```

Methods are `gpo`, `winrm`, `ssh` and `ansible`. Archives contain the method
script, `targets.csv`, a short README, the existing installers and, for GPO, a
Central Store package plus a startup script. Artifacts are written to
`OPENPATCH_DEPLOYMENT_DIR` with mode 0600, and hostnames are validated before
they enter a script. Deployment creation, status changes, downloads and token
prefixes are audited; plaintext tokens are never stored.

In the console, open **Deploy & directory**, tick discovered hosts (or use
**Select pending** / **Select OU**), choose a method and ring, then **Generate
deployment plan**. The jobs table shows enrollment progress per host.

## Discovery is not enrollment

Directory discovery creates a node row for every computer object so rings and
OU mappings have something to attach to. That row starts without an agent
secret, agent version or heartbeat, and is labelled **Pending enrollment**, not
**Offline**. It becomes **Online** only after the agent registers. A registered
agent that stops heartbeating becomes **Offline** after
`OPENPATCH_NODE_STALE_AFTER`.

`GET /api/v1/nodes` includes `enrolled` on every node. Discovery returns
`enrolled_count`, `online_count` and `pending_count`, and the deployments API
returns the same progress fields per job.

## Patch rings and maintenance windows

Rings are seeded as `canary`, `pilot` and `production`. Each ring carries:

- `maintenance_window_cron`: a five-field cron read on the ring's own clock.
  A window is two hours long and starts at the scheduled minute.
- `timezone`: an IANA zone such as `Asia/Kolkata` (or `local` for the server
  zone). The console fills this from the browser so "15:00 Friday" means the
  operator's 15:00. Editing the cron or timezone re-times every queued install
  in the ring to the new opening.
- `max_failure_percent_threshold`: the rollout pauses when the failure rate
  exceeds this value, after at least five task results.
- `auto_approve_severity`: as fresh inventory arrives, updates at or above this
  severity are marked approved in the ring. Approval does not install anything;
  cache and push still follow, and the window still gates the task.
- `reboot_policy`: operator policy shown in the console.

New agents enroll in the first ring (`canary`) unless the installer or remote
push names another one. Re-enrolling an existing node without naming a ring
keeps its current ring. Promotion is deliberate: approving and pushing in
Canary does not queue anything in Pilot or Production. Move endpoints between
rings with the selection bar on **Endpoints** (or
`POST /api/v1/nodes/ring`), then repeat approve, cache and push there.

Live rollout state lives in `ring_rollouts`, not on the ring definition, so a
ring can be paused, resumed, retried or rolled back without losing its schedule.
The task ledger is available at `GET /api/v1/rings/activity`, including each
task's status, exit code and truncated agent output, plus fleet-wide counts.

```bash
# Pause, resume, retry or roll back a ring. Add "run_now": true to a resume,
# retry or start to release queued tasks immediately instead of waiting for
# the ring's next maintenance window.
curl -s -X POST "$BASE/api/v1/rings/canary/actions" \
  -H "Authorization: Bearer $OP_TOKEN" -H 'Content-Type: application/json' \
  -d '{"action":"resume","run_now":true}'
```

The ring list exposes `total_patches`, `completed_patches`, `failures`,
`pending_tasks`, `running_tasks`, `succeeded_tasks`, `failed_tasks`,
`last_error`, `progress`, `within_window`, `next_window` and `timezone`.
`total_patches`, `completed_patches`, `failures` and `progress` cover the
current rollout attempt only: unapproved/pending updates and older
installed/failed history are excluded. The failure budget only counts failed
install/rollback/download tasks since the operator last resumed (a reboot or
agent-update failure never pauses a ring), and a resume starts a fresh failure
baseline while keeping the attempt's install progress. The console shows
**Resume** (next window) and **Run now** (release queued tasks immediately)
when a ring is paused.
`GET /api/v1/rings/activity` returns the newest tasks across all rings with
hostname, package, exit code and output. Every action is audited with the
authenticated actor.

## Discover and push real system updates

The agent asks the host's own update source what it would upgrade and sends that
list with every inventory: `pacman`/`checkupdates`, `apt`, `dnf`, `zypper`,
`apk`, Apple `softwareupdate`, or Windows Update through the WUA COM API. The
server stores each result as a real `available_patches` row, so **Missing
patches** shows actual upgrades instead of only uploaded installers.

These rows are different from installer-backed patches: the endpoint's package
manager downloads the package itself, so no binary has to be uploaded first.
In the endpoint drawer, tick one or more updates and choose **Push selected**
(or use the row's **Push** button). The task runs `apt-get`, `dnf`, `zypper`,
`apk`, `pacman`, `softwareupdate` or the Windows Update installer with the
agent's root/SYSTEM rights. The real exit code and output are reported back.

That list is reconciled against every inventory so only genuinely missing
updates are tracked: an update whose target version is already installed is
never stored as pending (even if an older agent still reports it), the agent
sends a fresh SBOM/update list immediately after a successful install instead
of the pre-install snapshot, and queued OS-update patches whose package is no
longer offered by the endpoint's own package manager (already upgraded as a
dependency, or superseded by a newer target) have their pending task cancelled
and row removed. A failed package-manager scan (`updates_complete: false`) does
not delete anything. Older agents keep the legacy pending-row cleanup. After the
package manager exits, the agent reads the installed version back and compares
it with the target using the host's own comparator (`dpkg --compare-versions`,
`vercmp`, or `apk version -t`); installed older than target fails with the
mirror-sync message, installed equal or newer succeeds (with a note when the
package source moved ahead of the server's recorded target). Thus "already the
newest version" output marks the patch installed rather than failed.

An older agent that only reports the `pending_updates` hardening check is still
supported: at server start, the server parses the package-manager evidence it
already has and backfills those updates, so the console is useful before the
agent binary is refreshed.

## Approve, cache, push and roll back

Approve, cache and push are separate deliberate steps:

1. **Approve** moves pending patches to `approved`.
2. **Upload a cached binary** with `POST /api/v1/patch-cache` (multipart field
   `file`). The upload is checksum-verified and attaches to a matching patch by
   advisory id or exact package/version.
3. **Cache** attaches an uploaded artifact and moves the patch to
   `cached_ready`. If nothing matches, the API says so instead of leaving the
   patch stuck.
4. **Push** schedules an installer-backed patch only when it has a verified
   cached artifact. A discovered system update is exempt because the host's
   package manager fetches it. Outside the maintenance window the task is queued
   with `next_window`; a paused or rolled-back ring returns HTTP 409.
5. **Rollback** creates real `ROLLBACK_PATCH` tasks. Windows uses
   `wusa /uninstall /kb:...`; Linux uses `apt`/`dnf`/`apk` with the recorded
   previous version. A patch is marked `rolled_back` only after the agent
   reports exit 0.

```bash
curl -s -X POST "$BASE/api/v1/patches/approve/actions" \
  -H "Authorization: Bearer $OP_TOKEN" -H 'Content-Type: application/json' \
  -d '{"action":"approve","node_id":"<node-id>"}'
```

macOS rollback needs a retained `.pkg` or an MDM policy; the agent does not
blindly remove applications. A package with no retained previous version fails
with a clear message rather than pretending it was reversed.

Uploaded artifacts keep their original installer extension (`.msu`, `.msi`,
`.ps1`, `.deb`, `.rpm`, `.apk`, `.pkg`, `.sh` and so on). The agent chooses
`wusa`, `msiexec`, `dpkg`, `rpm`, `apk`, `installer` or `/bin/sh` from that
extension, so the downloaded file is never left with an unusable name.

### Optional: verify the pipeline without changing a system package

Each endpoint drawer has a collapsed **Pipeline diagnostics** row at the bottom of
**Missing patches** (hidden for Android). It is a smoke test for onboarding or
troubleshooting, not a required step for normal patching; it expands by default
only for a brand-new enrolled endpoint with no patches and no test history. It
creates a small server-generated artifact, stores it in the local cache with a
SHA-256 hash, and dispatches it through the same task, download, execute, report
and audit path as a real patch. The script only writes one marker file in the
agent's data directory; **Run rollback test** downloads the same artifact again
and removes the marker. Both stages report the real exit code, and `Push now`
overrides the maintenance window. Use it to prove a new endpoint can receive and
run work before approving a production update. Self-test rows and cached scripts
older than `OPENPATCH_PIPELINE_TEST_RETENTION` (default 7 days) are pruned hourly
and at server start; the newest test per endpoint is always kept.

### Operator-requested reboot

When an endpoint reports a pending reboot and its OS is Linux, macOS or Windows,
the endpoint drawer (**Overview**) shows a **Reboot endpoint** button next to the
amber marker. The button is hidden when no reboot is required, for Android
endpoints, and for Linux containers. Requesting a reboot queues a `REBOOT` task
(`POST /api/v1/nodes/{id}/reboot`; `patches:write`):

- The ring's `reboot_policy` is enforced: `never` rejects the request (the
  console disables the action with an explanation). `prompt_user_deferrable`
  and `auto_if_required` still require this explicit operator confirmation in
  this release.
- Container endpoints reported by the agent as `lxc`, `lxc-libvirt`,
  `systemd-nspawn`, `docker`, `podman` or `openvz` (node `virtualization`)
  cannot restart themselves. The console replaces the button with a note to
  restart from the host (Proxmox: `pct reboot <vmid>`), the API returns 409
  `reboot_container_managed`, and the agent refuses the REBOOT task inside a
  container without scheduling a restart. VMs (`kvm`, `qemu`) and bare metal
  continue to reboot themselves normally.
- By default the reboot follows the ring maintenance window: inside the window
  it dispatches immediately, outside it is queued for the next opening (with
  deterministic per-node jitter). Tick **Reboot now** in the confirmation dialog
  to override the window.
- An optional reason (up to 200 characters) is stored with the audit entry
  (`node.reboot_requested`) and the task output. Only one active reboot task per
  endpoint is allowed; a second request returns the queued task. After a
  successful task, another request is rejected for 10 minutes or until the
  endpoint reconnects and clears `pending_reboot`, so a click before the host
  goes down cannot queue a second reboot after it returns.
- The agent validates the task, returns a succeeded result with the planned
  delay (10 seconds by default; `delay_seconds` 5-120 via the API), and the
  agent loop schedules the restart only **after** the result is accepted by the
  server. On Linux it spawns a detached `sleep N; systemctl reboot || shutdown
  -r now`; on macOS `sleep N; shutdown -r now`; on Windows
  `shutdown.exe /r /t N /c "<reason>"`. On the next check-in the endpoint
  reports whether another reboot is still required.

##### Reboot completion evidence (P1.2)

Linux agents report the current kernel boot identity (`boot_id`, read from
`/proc/sys/kernel/random/boot_id`, with a `/proc/stat` btime fallback) in every
inventory. When it changes, the server records `nodes.kernel_before`,
`nodes.kernel_version`, `rebooted_at` and an audit row `node.reboot_completed`
containing the previous/current boot id, previous/current kernel, whether the
kernel changed, and any pending-reboot transition. The endpoint drawer shows
**Last reboot completed** with the kernel before → after; the node and report
CSV exports include `kernel_before`, `rebooted_at` and `boot_id`. This closes
the audit loop for operator reboots and Proxmox host restarts without trusting
an agent self-report: the boot identity must actually change.

### Signed evidence packs (P1.3)

The endpoint drawer **Evidence** tab generates immutable, signed evidence packs
for an endpoint (`POST /api/v1/nodes/{id}/evidence-packs`; permission
`reports:write`). Each pack contains:

- endpoint identity and current kernel/boot evidence;
- the patch ledger with explicit **before version → after/target version**,
  status, `installed_at`, exit code, output/error excerpt and the agent
  version-check verification note for installed rows;
- **pending-reboot proof** (current `pending_reboot` state with the exact
  interpretation) plus **completed reboot proof** (`rebooted_at`, kernel
  before → current, boot id, and all reboot audit events);
- open CVE posture with CVSS, EPSS and CISA KEV flags; hardening checks with
  pass/fail evidence and score;
- audit excerpt, change-management section (captures `approved_by` /
  `change_ticket` metadata from enforced four-eyes approvals and
  Jira/ServiceNow change-ticket links; ring-level policy flags are in Patch
  rings), and mappings for **RBI Cyber
  Security Framework**, **ISO/IEC 27001:2022 Annex A** (A.8.8, A.8.9, A.8.32,
  A.8.15) and **PCI DSS v4.0** (6.3.3, 2.2, 6.5, 10.2). The pack carries an
  explicit disclaimer: mappings organise evidence by control theme and are not
  a certification or audit opinion.

Packs are signed with the server's **Ed25519** evidence key (stored at
`$OPENPATCH_CA_DIR/evidence-signing.key` when the CA directory is configured,
otherwise `./data/evidence/evidence-signing.key`; mode 0600). Download the
signed JSON with `GET /api/v1/evidence-packs/{id}/download` and the printable
HTML/PDF report with `GET /api/v1/evidence-packs/{id}/report`. Verify a pack
offline using only the downloaded file (or a trusted public key from
`GET /api/v1/evidence-packs/signing-key`):

```bash
cd server
go build -o verify-evidence ./cmd/verify-evidence
./verify-evidence -pack evidence.json                       # uses embedded public key
./verify-evidence -pack evidence.json -public-key <base64>  # pinned trusted key
# -> VERIFY OK: format=openpatch-evidence-pack/v1 key_id=... payload_sha256=...
```

Retention defaults to `OPENPATCH_EVIDENCE_RETENTION_DAYS` (365 days; a request
may choose 1-3650 days). `expires_at` is stored on each pack and the hourly
maintenance worker deletes expired packs; listing excludes expired rows.
Generation and download are audited (`evidence_pack.generated`,
`evidence_pack.downloaded`). The pack JSON includes the canonical payload,
payload SHA-256, signature and public key; tampering with either the payload or
signature fails verification.

### Host-driven container restarts (Proxmox adapter)

Containers cannot restart themselves safely, so P1.1 adds a server-side host
power adapter for Proxmox VE. Configure it in **Deploy & directory → Proxmox
host power adapter** (permissions `integrations:read`/`integrations:write`,
granted to patch operators and super admins; read-only for auditors):

- Enter the Proxmox API URL (for example `https://192.168.1.10:8006`), a
  privilege-separated API token id (`user@realm!tokenname`) and its secret.
  The secret is sealed with `OPENPATCH_MASTER_KEY` and never returned; leave
  the field blank on later saves to keep the stored secret. Optionally paste
  the cluster CA PEM, or enable the explicit TLS override for a lab.
- Grant `PVEAuditor` on `/` for cluster discovery and a custom role with
  `VM.Audit` + `VM.PowerMgmt` only on the guest paths (`/vms/<id>`) OpenPatch
  may map and restart (least privilege; do not use a full root token).
- **Test connection** calls Proxmox `/version` and `/cluster/resources` and
  records the result. **Discover & map** lists LXC and QEMU guests, reads their
  NIC MAC addresses from the guest config, and matches them to enrolled
  endpoints by `nodes.mac_address` (stored in `node_hypervisor_links`).
- A mapped container endpoint with `pending_reboot`, ring `reboot_policy !=
  never`, and the integration enabled shows **Restart via Proxmox** in the
  endpoint drawer. Confirming calls `POST /api/v1/nodes/{id}/host-reboot`
  (`patches:write`); the server calls Proxmox
  `/nodes/{host_node}/{lxc|qemu}/{vmid}/status/reboot` and records audit
  `node.host_reboot_requested` with the host node, guest type, VMID, matched
  MAC and Proxmox task UPID. Unmapped endpoints return 409
  `hypervisor_not_mapped` and keep the host-restart hint.
- Host restarts are immediate operator actions (no maintenance-window
  scheduling in v1) and do not queue an agent task. The agent still owns
  inventory and patching; hypervisor credentials never enter agent config.
  VMs and bare metal keep the existing agent self-reboot path.

Not in this slice: automatic rebooting without an operator, desktop deferral
dialogs/notifications, and bulk reboot across a selection of endpoints. Host
orchestration of LXC restarts (for example an optional Proxmox API connector
with a scoped `VM.PowerMgmt` token) is a future addition; containers are
identified safely and never self-reboot.

## Air-gapped transfers

The control plane never needs the internet at runtime. Endpoints download from
the local cache, and vulnerability data comes from the local database.

1. **Connected staging server.** Keep feed sync enabled and import vendor
   binaries through the Cache view or `POST /api/v1/patch-cache`.
2. **Export a signed bundle.**

   ```bash
   curl -s -X POST "$BASE/api/v1/airgap/bundles" \
     -H "Authorization: Bearer $OP_TOKEN" \
     -H 'Content-Type: application/json' \
     -d '{"include_artifacts": true, "note": "monthly transfer"}'
   ```

   The server writes `airgap-<timestamp>.tar.zst` under `OPENPATCH_BUNDLE_DIR`,
   signs the manifest with the internal CA and returns a download URL. The
   archive holds the node, patch, vulnerability, ring and audit catalogs, the
   cached binaries, a SHA-256 manifest and a detached signature.

3. **Carry it across.** Copy the single `.tar.zst` file on removable media. No
   database dump or object-store client is needed for a normal transfer.
4. **Import on the isolated server.** Use **Import bundle** in the console, or
   `POST /api/v1/airgap/bundles/import` as `application/octet-stream`. The
   server checks the signature, every checksum and the archive layout before
   copying anything into the cache. A tampered archive is rejected with HTTP
   422 and is never partially imported.

An isolated server trusts its own CA. To trust the staging server, install its
root certificate and set `OPENPATCH_BUNDLE_TRUST_PEM`, or tick **Accept a
signer that is not in this server's trust store**. Such an import is marked
`verified` rather than `imported` and the report carries a warning.

A very large cache can also be copied with `rsync` between hosts or moved with
`pg_dump`/`pg_restore` plus the `data/patch-cache` folder. Use the signed bundle
when the isolated side needs an auditable transfer with per-file checksums; use
a plain copy when moving a multi-terabyte cache is more practical. There is no
object-store client to install.

## Agent troubleshooting

- **Agent never appears.** Check that the enrollment token is unused and
  unexpired, and that the server has a binary for that OS/architecture. A fresh
  Compose image includes all six; a source build needs `make agents`.
- **Certificate errors.** The agent renews automatically within 14 days of
  expiry. Check the server's CA volume and `OPENPATCH_CLIENT_CA_FILE`.
- **Agent offline after a reboot.** Check the service:
  `systemctl status openpatch-agent` (Linux),
  `launchctl print system/com.openpatch.agent` (macOS), or
  `Get-Service OpenPatchAgent` (Windows).
- **Logs.** `journalctl -u openpatch-agent -f` on Linux,
  `log show --predicate 'process == "openpatch-agent"' --last 10m` on macOS.
- **Generated WinRM/SSH/Ansible scripts.** These are implemented and tested at
  the archive level but should be run against one lab host before scaling a
  deployment.

## Known limits

- Most Active Directory domains refuse anonymous computer discovery. Use a
  read-only service account.
- Directory sign-in and OU/group mappings are implemented and unit-tested;
  validate them against your own directory before a production sync.
- Imported computers stay **Unassigned** until a mapping rule matches.
- Upstream OSV/KEV/EPSS sync needs internet access on the staging server; an
  air-gapped server uses signed bundle import instead.
- macOS rollback needs a retained package or MDM policy.
