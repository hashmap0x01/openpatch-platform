# Endpoint agents

The OpenPatch agent is a single Go binary for Windows, Linux and macOS. It
enrolls once, stores a client certificate and a secret, then polls the control
plane for inventory and patch tasks. Every connection is outbound, so a managed
machine needs no inbound port and works behind NAT.

## Build the agent binaries

```bash
cd agent
GOOS=linux   GOARCH=amd64 go build -o /srv/openpatch/agent/openpatch-agent-linux-amd64 .
GOOS=linux   GOARCH=arm64 go build -o /srv/openpatch/agent/openpatch-agent-linux-arm64 .
GOOS=darwin  GOARCH=arm64 go build -o /srv/openpatch/agent/openpatch-agent-darwin-arm64 .
GOOS=windows GOARCH=amd64 go build -o /srv/openpatch/agent/openpatch-agent-windows-amd64.exe .
```

Point the server at the directory with `OPENPATCH_AGENT_DIR`. In Compose, mount
it under `/data/agent`; the service already sets
`OPENPATCH_AGENT_DIR=/data/agent`.

## Issue an enrollment token

Tokens are one-use by default and expire. Issue one per machine, or raise
`max_uses` for a small batch.

```bash
ADMIN_TOKEN='<OPENPATCH_ADMIN_TOKEN>'
BASE=http://localhost:3000

ENROLL=$(curl -s -X POST "$BASE/api/v1/tokens" \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"note":"linux canary","expires_in_hours":24,"max_uses":1}' | jq -r .token)
```

The console's **Deploy & directory** view does the same with a button and shows
the token once.

## Install on Linux and macOS

```bash
curl -fsSL "$BASE/api/v1/agents/install.sh" | \
  OPENPATCH_TOKEN="$ENROLL" bash
```

The script installs the binary, writes `/etc/openpatch/agent.env`, and registers
a systemd unit (Linux) or a LaunchDaemon (macOS). Pass the target ring during
enrollment:

```bash
OPENPATCH_TOKEN="$ENROLL" OPENPATCH_RING=pilot bash install.sh
```

## Install on Windows

Download `install.ps1` and run it from an elevated shell:

```powershell
Invoke-WebRequest "$Base/api/v1/agents/install.ps1" -OutFile install.ps1
.\install.ps1 -Token $Enroll -ServerUrl $Base
```

It installs `OpenPatchAgent` as an automatic service. The script downloads the
architecture-matched binary, registers the machine, writes machine-scoped
environment variables and starts the service.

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
  -H "Authorization: Bearer $ADMIN_TOKEN" -H 'Content-Type: application/json' \
  -d '{
    "method": "ssh",
    "ring": "Pilot",
    "targets": [
      {"hostname":"web-01","ou":"OU=Linux,DC=example,DC=com","os":"Ubuntu 24.04"},
      {"hostname":"web-02","ou":"OU=Linux,DC=example,DC=com","os":"Ubuntu 24.04"}
    ]
  }'

curl -s -H "Authorization: Bearer $ADMIN_TOKEN" \
  "$BASE/api/v1/deployments?limit=50"
curl -s -H "Authorization: Bearer $ADMIN_TOKEN" \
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

- `maintenance_window_cron`: a five-field UTC cron. A window is two hours long
  and starts at the scheduled minute.
- `max_failure_percent_threshold`: the rollout pauses when the failure rate
  exceeds this value, after at least five task results.
- `auto_approve_severity` and `reboot_policy`: operator policy shown in the
  console.

Live rollout state lives in `ring_rollouts`, not on the ring definition, so a
ring can be paused, resumed, retried or rolled back without losing its schedule.

```bash
# Pause, resume, retry or roll back a ring.
curl -s -X POST "$BASE/api/v1/rings/canary/actions" \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H 'Content-Type: application/json' \
  -d '{"action":"pause"}'
```

The ring list exposes `total_patches`, `completed_patches`, `failures`,
`progress`, `within_window` and `next_window`. Every action is audited with the
authenticated actor.

## Approve, cache, push and roll back

Approve, cache and push are separate deliberate steps:

1. **Approve** moves pending patches to `approved`.
2. **Upload a cached binary** with `POST /api/v1/patch-cache` (multipart field
   `file`). The upload is checksum-verified and attaches to a matching patch by
   advisory id or exact package/version.
3. **Cache** attaches an uploaded artifact and moves the patch to
   `cached_ready`. If nothing matches, the API says so instead of leaving the
   patch stuck.
4. **Push** schedules only patches with a verified cached artifact. Outside the
   maintenance window the task is queued with `next_window`; a paused or
   rolled-back ring returns HTTP 409.
5. **Rollback** creates real `ROLLBACK_PATCH` tasks. Windows uses
   `wusa /uninstall /kb:...`; Linux uses `apt`/`dnf`/`apk` with the recorded
   previous version. A patch is marked `rolled_back` only after the agent
   reports exit 0.

```bash
curl -s -X POST "$BASE/api/v1/patches/approve/actions" \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H 'Content-Type: application/json' \
  -d '{"action":"approve","node_id":"<node-id>"}'
```

macOS rollback needs a retained `.pkg` or an MDM policy; the agent does not
blindly remove applications. A package with no retained previous version fails
with a clear message rather than pretending it was reversed.

## Air-gapped transfers

The control plane never needs the internet at runtime. Endpoints download from
the local cache, and vulnerability data comes from the local database.

1. **Connected staging server.** Keep feed sync enabled and import vendor
   binaries through the Cache view or `POST /api/v1/patch-cache`.
2. **Export a signed bundle.**

   ```bash
   curl -s -X POST "$BASE/api/v1/airgap/bundles" \
     -H "Authorization: Bearer $ADMIN_TOKEN" \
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

A very large cache can also be moved with `mc mirror` or `pg_dump`/`pg_restore`.
Use the signed bundle when the isolated side needs an auditable transfer; use a
mirror when moving a multi-terabyte cache is more practical.

## Agent troubleshooting

- **Agent never appears.** Check that the enrollment token is unused and
  unexpired, and that `OPENPATCH_AGENT_DIR` contains the binary for that
  OS/architecture.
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
