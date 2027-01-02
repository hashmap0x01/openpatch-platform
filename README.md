# OpenPatch

[![build](https://github.com/hashmap0x01/openpatch-platform/actions/workflows/build.yml/badge.svg)](https://github.com/hashmap0x01/openpatch-platform/actions/workflows/build.yml)
[![license: MIT](https://img.shields.io/badge/license-MIT-2ea44f.svg)](LICENSE)
[![server & agent: Go](https://img.shields.io/badge/server%20%26%20agent-Go-00add8.svg)](https://go.dev/)
[![dashboard: React 18](https://img.shields.io/badge/dashboard-React%2018-61dafb.svg)](https://react.dev/)

OpenPatch is a **self-hosted patch management, local patch cache and live
vulnerability assessment** platform for Windows, Linux and macOS fleets. It
keeps approved updates on your own server, serves them over the LAN to
outbound-only agents, and keeps working on networks that never reach the
internet.

One Go server process serves both the browser dashboard and the API on port
**3000**. There is no desktop app to install, no second web tier and no vendor
account. The project is MIT licensed and free to self-host. Releases are built
by CI with a CycloneDX SBOM and a Sigstore-signed `SHA256SUMS`
([docs/releases.md](docs/releases.md)); third-party vulnerability feeds and
their licenses are listed in [docs/feeds.md](docs/feeds.md).

> **New here?** Follow [Five-minute start](#five-minute-start-docker). If
> something does not match, read [Troubleshooting](#troubleshooting), the
> [audit of what works and what is still missing](docs/audit.md), or the
> [phased roadmap and execution plan](docs/roadmap.md).

## What you get

- **Real OS updates.** Agents ask the host package manager (`apt`, `dnf`,
  `pacman`, `zypper`, `apk`, Apple `softwareupdate` or Windows Update) what is
  upgradable. Approve and push from the endpoint drawer; a safe self-test proves
  the pipeline before a production rollout.
- **Patch rings and maintenance windows.** Canary, pilot and production stages
  gate installs to a schedule in the ring's own timezone. A failure budget
  pauses a rollout automatically, ring progress counts only the current
  rollout attempt, and the rings screen shows each agent's own output and exit
  code. **Run now** releases queued tasks immediately when resuming a paused
  ring outside its window.
- **Reboot lifecycle with evidence.** Operators can request a reboot only for
  endpoints that report `pending_reboot` and a ring whose policy allows it.
  The agent reports the task result before restarting; the server records the
  boot-id change, previous/current kernel and `rebooted_at` as reboot
  completion evidence (shown in the endpoint drawer and CSV/report exports,
  audit action `node.reboot_completed`). Linux containers never self-reboot:
  the console hides the button, the API/agent refuse it, and a server-side
  **Proxmox host power adapter** maps endpoints to LXC/QEMU guests by MAC and
  restarts mapped containers via a sealed, least-privilege API token
  (`Restart via Proxmox`, audit `node.host_reboot_requested` with the Proxmox
  task UPID). No hypervisor credentials enter agents. Host power adapters for
  VMware and Hyper-V remain on the roadmap.
- **Signed audit evidence packs.** The endpoint drawer **Evidence** tab
  generates an immutable Ed25519-signed JSON pack and printable HTML/PDF report:
  patch ledger with before/target-version verification, pending-reboot vs
  completed-reboot proof (boot id, kernel before → after), open CVE/KEV/EPSS
  posture, hardening results, audit excerpt, retention/expiry, and mapping
  tables for **RBI Cyber Security Framework**, **ISO/IEC 27001:2022** and
  **PCI DSS v4.0** (mappings organise evidence; they are not a certification).
  Verify offline with `server/cmd/verify-evidence` and the embedded public key.
  The pack's `change_management` section links four-eyes approval identities and
  Jira/ServiceNow change-ticket references captured from the audit trail.
- **Four-eyes approvals and change tickets.** Each ring can require a second
  operator approval for patch pushes, endpoint reboots and Proxmox host guest
  restarts, and/or require a Jira/ServiceNow ticket key or URL. Gated requests
  wait in **Approvals** without executing; the requester cannot approve their
  own request (enforced server-side, including for super_admin), rejecting
  cancels, and approving executes the stored action under the approver's
  identity. Every request, decision and execution is audited with both
  identities and the ticket reference (`approval.requested`, `approval.approved`,
  `approval.rejected`, `approval.executed`, `approval.failed`,
  `approval.self_approval_blocked`, `change_ticket.linked`).
- **Third-party application catalogue v1.** A signed Ed25519 manifest and
  starter catalogue of 29 high-value app definitions (browsers, Java/.NET
  runtimes, archive/PDF tools, office, media, remote access, collaboration and
  developer utilities). Definitions ship metadata/detection names only — no
  versions, URLs or checksums are invented. Operators upload the real vendor
  installer to **Patch cache** (SHA-256 computed on upload), then publish a
  release in **App catalogue** for app/platform/version with silent install
  args, optional uninstall args and a rollback mode (`script`, `msi` or
  `none`). Publishing evaluates endpoints: installed apps whose detected name
  matches the catalogue and version differs get a pending third-party patch
  that flows through the normal approval, cache, maintenance-window and ring
  controls. Agents run recipes only from the checksum-verified local cache
  using argv arrays (never a shell-interpolated string): Linux `.sh/.deb/.rpm/
  .apk`, Windows `.msi/.ps1/.exe`, macOS `.pkg/.sh`; rollback is supported for
  Linux/macOS script recipes and Windows MSI (unsupported installers report a
  clear failure instead of guessing). The signed manifest is at
  `GET /api/v1/app-catalogue/manifest`, the public key at
  `/api/v1/app-catalogue/signing-key`; API allows operator-defined apps and
  releases. Inventory sync also refreshes catalogue patches automatically.
- **Reboot deferral, windows and SLA evidence.** Each ring can set an optional
  separate **Reboot window** cron (empty uses the maintenance window) and a
  **Reboot-required SLA** in hours (default 24). Agents report
  `pending_reboot`; the server records `pending_reboot_since` and operators
  can **Defer** a pending reboot for 1–168 hours with an audited reason
  (`POST /api/v1/nodes/{id}/reboot/defer`, `node.reboot_deferred`), which
  increments the deferral count and suppresses overdue alerts until the
  deferral ends. Pending reboots older than the ring SLA (and not deferred)
  emit `reboot.overdue` notifications once per 24 hours through alert channels
  and audit `node.reboot_overdue_notified`. Signed evidence packs include
  pending-since time, pending duration, SLA hours, overdue flag, deferral
  count and deferred-until in `reboot_proof`; automatic reboots remain opt-in
  through the existing policy and are never silently scheduled by this
  feature.
- **Session-aware console.** The dashboard shows the signed-in role and
  permission-derived controls: read-only auditors see fleet, patch, ring,
  vulnerability, approval, evidence and audit data without operator write
  actions (deploy, push, pause/resume/rollback, approve/reject, publish
  release), and the alert-channel page is hidden because channels are
  super-admin only. **Sign out** in the sidebar footer revokes the server
  session (`POST /api/v1/auth/logout`), clears the local/session token and
  returns to the connection dialog. Server RBAC still enforces every route, so
  hiding a control is convenience, never the security boundary.
- **Alert channels for chat and automation.** Custom webhooks receive signed
  `application/json` events (`patch.failed`, `rollout.paused`) with
  `X-OpenPatch-Signature`; Slack, Discord and Telegram are supported natively
  (incoming webhook URL for Slack/Discord, Telegram Bot API
  `sendMessage` URL + chat id) with Test delivery and a delivery log. Secrets
  for custom webhooks are sealed with the server master key.
- **Local patch cache.** Installers are checksum-verified, stored on local
  disk, served with resumable downloads and evicted by LRU when the cache
  fills.
- **Live vulnerability assessment.** Installed packages are matched against
  OSV (Debian, Ubuntu, Alpine, RHEL-family, Homebrew) and the Arch Linux
  security advisories at exact installed versions, with CVSS, CISA KEV and EPSS
  context; CIS-aligned hardening checks cover the rest.
- **Outbound-only endpoints.** One-use enrollment tokens, an internal CA and
  mTLS mean no inbound port is opened on a managed machine.
- **Air-gapped transfers.** Signed `tar.zst` bundles carry catalogs and cached
  binaries between a connected staging server and an isolated site.
- **Deployment helpers.** Windows GPO/MSI export, WinRM/SSH/Ansible job
  archives and AD/LDAP computer discovery.
- **Android inventory and hardening.** A native Android agent reports installed
  apps, the OS security patch level and eleven device hardening checks, and can
  receive APK builds uploaded to the cache; Android's installer asks the device
  user to confirm each install. OS updates open the system updater because
  Android reserves silent updates for device-owner apps.
- **One-command Proxmox install.** A community script creates a dedicated LXC
  and installs either a prebuilt Debian package (no Docker) or the Docker
  Compose stack, unattended, on a fixed or DHCP LAN address.
- **A live dashboard.** Fleet overview, a start-to-end runbook, endpoints,
  vulnerabilities, rings, cache, deploy, security, alerts, audit and AI views.
  Live updates arrive over server-sent events; the theme follows your choice,
  and fleet tables export to CSV or print from the browser.
- **Operator safety.** RBAC (`super_admin`, `patch_operator`,
  `security_auditor`), scoped API tokens for automation, a generated OpenAPI
  description at `/api/v1/openapi.json`, an append-only audit log, sealed
  directory passwords, a rate-limited sign-in, authenticator-based two-step
  sign-in with one-time recovery codes, and signed webhooks for failed patches
  and paused rollouts.
- **Optional AI copilot.** Point it at Ollama, vLLM or any OpenAI-compatible
  gateway. The key is sealed with AES-256-GCM on the server and never returned
  to the browser; with no model configured the same buttons return a
  deterministic local analysis.

## Screenshots

All images show the real first-run dashboard on a local stack. No customer or
fleet data is included.

| Fleet overview | Endpoints |
| --- | --- |
| ![Fleet overview](docs/screenshots/web-overview.png) | ![Endpoints](docs/screenshots/web-endpoints.png) |

| Vulnerabilities | Patch rings |
| --- | --- |
| ![Vulnerabilities](docs/screenshots/web-vulnerabilities.png) | ![Patch rings](docs/screenshots/web-rings.png) |

| Local patch cache | Deploy and directory |
| --- | --- |
| ![Patch cache](docs/screenshots/web-cache.png) | ![Deploy and directory](docs/screenshots/web-deploy.png) |

| Security and access | Audit and reports |
| --- | --- |
| ![Security and access](docs/screenshots/web-security.png) | ![Audit and reports](docs/screenshots/web-audit.png) |

| Start-to-end runbook | Alerts |
| --- | --- |
| ![Runbook](docs/screenshots/web-runbook.png) | ![Alerts](docs/screenshots/web-alerts.png) |

## Five-minute start (Docker)

**You need:** Docker with Compose v2, a Linux/macOS host (WSL2 works), about
2 GB of RAM, and port 3000 free. Nothing else has to be installed.

```bash
git clone https://github.com/hashmap0x01/openpatch-platform.git
cd openpatch-platform

# 1. Create .env with random local secrets and the data folders.
./scripts/bootstrap.sh

# 2. Review .env for real deployments (PUBLIC_URL / ALLOWED_ORIGIN / TIMEZONE / autologin)

# 3. Build and start PostgreSQL, Redis and the server.
docker compose up -d --build

# 4. Wait until the health check says "ok" (usually 20-60 seconds).
curl -fsS http://localhost:3000/api/v1/health
```

Full guide: [docs/quickstart.md](docs/quickstart.md) · Production overlay: `docker-compose.prod.yml` · Backup/restore: [docs/backup-restore.md](docs/backup-restore.md)

A healthy answer looks like this:

```json
{"status":"ok","version":"0.4.0","database":"ok","redis":"ok","cache":"ok"}
```

Open **http://localhost:3000**. Because the browser is on the same machine as
the server, the dashboard signs in automatically.

`./scripts/bootstrap.sh` never prints a secret and never overwrites a value you
already changed; running it again is safe. It creates:

| Path | Holds |
| --- | --- |
| `.env` | Local passwords, admin token, master key and settings |
| `data/patch-cache` | Approved installers and update packages |
| `data/bundles` | Signed air-gap transfer archives |
| `data/deployments` | Generated GPO/WinRM/SSH/Ansible job archives |
| `data/ca` | The internal root CA and agent certificates |

Only port 3000 is published. PostgreSQL and Redis stay on the private Compose
network.

### Sign in from another computer

Open `http://<server-address>:3000` and choose **Connection**. Sign in with:

- an operator email and password, created on first start with
  `OPENPATCH_BOOTSTRAP_EMAIL` and `OPENPATCH_BOOTSTRAP_PASSWORD`, or
- a local or directory account after one has been created.

The value of `OPENPATCH_ADMIN_TOKEN` from `.env` is a break-glass super-admin
credential: use it to create the first users or recover access, not for daily
work. Automatic sign-in is deliberately refused for LAN and public host names,
so the token is never handed to a remote browser.

For CI, scripts and monitoring, create a scoped **API token** (`read-only` or
`patch-operator`) under **Security & access → API tokens**. Scopes, optional
expiry, revocation, audit-on-use and the generated OpenAPI document are
documented in **[docs/api.md](docs/api.md)**.

### Two-step sign-in and webhook alerts

Both are optional and set up from the dashboard.

- **Two-step sign-in.** Sign in with your own account, open **Security &
  access**, and add the setup key to any TOTP authenticator app. Confirm one
  code and store the ten one-time recovery codes. Later sign-ins ask for the
  password and the current code. Turning it off also needs a current code. The
  shared admin token cannot hold a second factor and stays a break-glass
  credential. `OPENPATCH_MASTER_KEY` must be set before enrollment; it seals the
  authenticator secret and the recovery-code hashes.
- **Alerts.** Open **Alerts**, pick Custom webhook, Slack, Discord or Telegram,
  paste the URL (for Telegram also the chat ID) and optionally a signing secret
  for custom webhooks. Custom webhooks receive signed `patch.failed` and
  `rollout.paused` JSON with HMAC-SHA256; chat providers receive native message
  payloads. Failed deliveries retry twice, the view shows the last 50 attempts
  and Test delivery works per channel. The server generates and shows a signing
  secret once when a custom webhook is created without one.
- **Approval queue.** Open **Patch rings**, edit a ring and tick **Require a
  second approver (four-eyes)** and/or **Require a Jira/ServiceNow change
  ticket**. Then pushing patches, rebooting an endpoint or restarting a Proxmox
  guest from that ring creates a pending request in **Approvals**; add a ticket
  key or URL in the endpoint drawer footer (push/reboot/host-restart modals also
  have the field). A second operator opens the request and chooses **Approve &
  execute** or **Reject**; self-approval is refused with 409
  `self_approval_forbidden`, missing tickets with 400 `change_ticket_required`.
  Ring policy flags and approval APIs are documented in OpenAPI at
  `/api/v1/openapi.json`.

The web-console guide walks through both screens and the exact signature
headers: **[docs/web-console.md](docs/web-console.md#two-step-sign-in-and-alerts)**.

## One-command Proxmox install

On a Proxmox VE 8/9 host, as root:

```bash
bash -c "$(curl -fsSL https://raw.githubusercontent.com/hashmap0x01/openpatch-platform/main/proxmox/openpatch.sh)"
```

It creates a dedicated unprivileged Debian LXC and installs one of two ways:

- **Package mode (fast, no Docker).** Build the package with `make deb`, copy
  the `.deb` to the Proxmox host and pass it with `--package-file`. The package
  installs the Go server with the embedded dashboard, PostgreSQL and Redis from
  Debian, all endpoint agents, and a systemd service.
- **Docker mode (public default).** The script clones the repository and builds
  the Compose stack inside the container.

Both are unattended with `--unattended`, print the dashboard URL, and keep all
data in the container. The generated dashboard password is stored in a
root-only file and is printed once. See **[proxmox/README.md](proxmox/README.md)**
for sizing, static addressing, package hosting, updates, backups and air-gapped
notes. The same `proxmox/openpatch-inside.sh` installs the Docker path into any
Debian 12/13 VM or LXC.

```bash
# Build and copy the package, then run a hands-off test install.
make deb
scp dist/openpatch-server_*_amd64.deb root@<pve-host>:/root/
ssh root@<pve-host> -- bash openpatch.sh --unattended --ctid 130 \
  --package-file /root/openpatch-server_0.4.0-3_amd64.deb
```

> **Test status:** the package path and the unattended script were exercised on
> a real PVE 9.3 host with a Debian 13 container: install, dashboard health,
> database, Redis, agent files, administrator sign-in and systemd services all
> answered. The Docker path inside a Proxmox container has not been run on a
> live host yet. Try either on a spare node first.

For the community-scripts catalogue, a DevScripts-ready `ct/`, `install/` and
`json/` trio plus the submission steps live in
**[proxmox/community-scripts/README.md](proxmox/community-scripts/README.md)**.
New applications are submitted to DevScripts, not directly to ProxmoxVE, and
must meet that project's age and star requirements first.

## Install your first agent

1. Open **Deploy & directory** and press **New token**. Copy the one-use token.
2. Run the installer on the endpoint. Linux and macOS:

   ```bash
   curl -fsSL http://<server-address>:3000/api/v1/agents/install.sh | \
     sudo OPENPATCH_TOKEN=op_enroll_your_token OPENPATCH_RING=canary bash
   ```

   Windows (elevated PowerShell):

   ```powershell
   irm http://<server-address>:3000/api/v1/agents/install.ps1 -OutFile install.ps1
   .\install.ps1 -Token op_enroll_your_token -Ring canary
   ```

3. Wait for the endpoint to appear under **Endpoints** with a live heartbeat.
   It starts in **Canary**. When the stage passes, select endpoints and move
   them to **Pilot**, then **Production**.

The installer asks for sudo once and runs the agent as **root** (Linux/macOS) or
**LocalSystem** (Windows). That is required to install system packages. An agent
without those rights can inventory a host but is labelled **no root** and cannot
patch.

Optionally, to verify the pipeline without changing a package, open an endpoint's
**Missing patches** tab and expand **Pipeline diagnostics**. It writes one
harmless marker file through the real cache, task, download, execute and report
path, then removes it on rollback. Normal patching does not require it.

### Android endpoints

The Android agent is a separate native app in `android/`, not a Go binary. It
enrolls with the same one-use token and server URL and appears under
**Endpoints** as an Android host.

```bash
cd android
./gradlew :app:assembleDebug
adb install -r app/build/outputs/apk/debug/app-debug.apk
```

Open the app, enter the server address and a one-use token, confirm the device
name and tap **Enroll this device**. The Android tab on **Deploy & directory**
shows the same steps next to your token. It reports installed apps, the OS
security patch level and eleven device hardening checks, and polls for tasks in
a foreground service.

What Android can and cannot do without device-owner provisioning:

- **Inventory and hardening:** reported fully with no root (apps, versions, OS
  build, patch level, encryption, lock screen, ADB, developer options, unknown
  sources, device admin and more). Android app packages are not indexed by OSV,
  so Android endpoints show no CVE findings — the hardening checks are their
  security signal.
- **APK delivery:** upload an `.apk` to **Local patch cache** with
  `os_type=android`, the package id and version. The server creates a pending
  patch for every enrolled Android endpoint; approve and push it and the agent
  downloads the file with its own secret and hands it to Android's
  PackageInstaller. The device user confirms the install dialog (and, once,
  allows installs from OpenPatch Agent). A release build needs your own signing
  key.
- **OS updates:** Android does not let an ordinary app install system updates.
  OS patch tasks open **Settings → System update** and are reported as failed
  with an explanation; there is no silent update path without Android
  Enterprise device-owner provisioning.

See **[android/README.md](android/README.md)** for permissions, the device
administrator and the current limits.

> **Test status:** the Android agent has been exercised on a OnePlus phone
> (Android 16) and a Xiaomi Mi TV (Android 9): enrollment, inventory (577 and
> 116 packages), hardening checks (9/11 and 4/11 passing) and the APK install
> dialog. Silent OS updates remain out of scope for a normal app.

## Run without Docker

Useful for development or a single small server. PostgreSQL 18 and Redis 7 must
be reachable. For a production single host, the Debian package (`make deb`)
installs PostgreSQL, Redis, the server and the agents as one systemd service.

```bash
# Terminal 1: data services (skip if you already run them)
docker compose up -d postgres redis

# Terminal 2: build the dashboard, agents and server, then start on :3000
make
DATABASE_URL='postgres://openpatch:openpatch_dev_change_me@localhost:5432/openpatch?sslmode=disable' \
REDIS_ADDR='localhost:6379' ./openpatch-server
```

`make` needs Go 1.26+, Node 22+ and Cargo (for the screenshot helper). The
resulting `./openpatch-server` contains the dashboard and needs no `web/`
folder at runtime.

Common development commands:

```bash
make server      # dashboard + server on :3000
make web-dev     # Vite on :5173, proxies /api to :3000
make agents      # cross-build all six agent binaries into dist/agent
make deb         # build an installable Debian package in dist/
make check       # full release guard: secrets, builds, tests, Compose
```

## Everyday operations

| I want to… | Where |
| --- | --- |
| See fleet health and exposure | **Fleet overview** |
| Follow the rollout model end to end | **Runbook** |
| Inspect one machine, its software and CVEs | **Endpoints** → click a host |
| Approve, cache, push or roll back a patch | Endpoint drawer → **Missing patches** |
| Change a maintenance window or pause a ring | **Patch rings** |
| Upload an installer or move an air-gap bundle | **Patch cache** |
| Issue an enrollment token, GPO package or Android install steps | **Deploy & directory** |
| Add authenticator two-step sign-in | **Security & access** → two-step sign-in card |
| Create a scoped token for CI or monitoring | **Security & access** → API tokens |
| Require four-eyes approval / change tickets on a ring | **Patch rings** → edit ring → **Change control** checkboxes |
| Defer a pending reboot / set ring reboot SLA | **Endpoints** → endpoint → **Defer** · **Patch rings** → edit ring → **Reboot window / SLA** |
| Approve or reject a gated push, reboot or host restart | **Approvals** → open request → **Approve & execute** / **Reject** (requester cannot self-approve) |
| Configure Proxmox host restarts and map LXC endpoints | **Deploy & directory** → **Proxmox host power adapter** → Save, Test connection, Discover & map |
| Reboot an endpoint that reports a pending reboot | **Endpoints** → endpoint → **Overview** → **Reboot endpoint** (VMs/bare metal) or **Restart via Proxmox** (mapped containers) |
| Check reboot completion evidence | Endpoint **Overview** → *Last reboot completed*; **Audit & reports** → `node.reboot_completed` / node CSV (`kernel_before`, `rebooted_at`, `boot_id`) |
| Generate or verify an auditor evidence pack | Endpoint drawer → **Evidence** → Generate & sign; download JSON / printable Report; verify offline with `server/cmd/verify-evidence` |
| Publish a third-party app release | **Patch cache** → upload vendor installer → **App catalogue** → **Publish release** |
| Download/verify the signed third-party catalogue | **App catalogue** → **Signed manifest** (public key on the same page) |
| Send failed-patch or paused-rollout webhooks | **Alerts** |
| Manage users, certificates and sessions | **Security & access** |
| Search the audit trail or export CSV/PDF | **Audit & reports** |
| Ask the optional model for a risk brief | **AI copilot** |

Maintenance windows use the ring's timezone. A push outside the window is
queued and shows its next opening instead of failing silently. Every operator
action is written to the append-only audit log.

## Configuration you may change

Settings live in `.env`; `./scripts/bootstrap.sh` fills the secrets. The values
most deployments touch:

| Setting | Purpose |
| --- | --- |
| `OPENPATCH_ADMIN_TOKEN` | Break-glass super-admin token for bootstrap and recovery; use scoped API tokens for automation |
| `OPENPATCH_MASTER_KEY` | Seals saved AD/LDAP bind passwords (AES-256-GCM) |
| `POSTGRES_PASSWORD` | Password for the private PostgreSQL service |
| `OPENPATCH_PUBLIC_URL` | Stable URL used in agent download commands |
| `SERVER_PORT` | Published dashboard/API port (default `3000`) |
| `OPENPATCH_TIMEZONE` | Default zone for maintenance windows (`UTC`, `Asia/Kolkata`, …) |
| `OPENPATCH_FEED_SYNC` | Turn off for a fully air-gapped server |
| `OPENPATCH_OLLAMA_URL`, `_MODEL`, `_API_KEY` | Defaults for the AI copilot |
| `OPENPATCH_TLS_CERT_FILE`, `OPENPATCH_TLS_KEY_FILE` | Optional HTTPS in the server process |

Authenticator secrets, recovery-code hashes and webhook signing secrets are all
sealed with `OPENPATCH_MASTER_KEY`. Set it before enrolling an authenticator or
saving a channel; changing it later makes those stored secrets unreadable, so
re-enroll and re-enter the channel secret.

The full reference, including TLS, reverse proxy, backups and upgrades, is in
**[docs/deployment.md](docs/deployment.md)**.

### Monitoring

The server exposes Prometheus text metrics at `/metrics`. Create a `read-only`
API token under **Security & access → API tokens** and point the scraper at it;
the token has the `metrics:read` permission and the shared admin token is not
needed:

```yaml
# prometheus.yml
scrape_configs:
  - job_name: openpatch
    authorization:
      credentials_file: /etc/prometheus/openpatch-token
    static_configs:
      - targets: ["openpatch.example.internal:3000"]
```

The credentials file holds `op_api_<token>` (or a super-admin session token).
Scoped tokens, expiry, revocation and the OpenAPI document are in
**[docs/api.md](docs/api.md)**.

Useful series: `openpatch_http_requests_total`,
`openpatch_http_request_duration_seconds`, `openpatch_nodes_online_total`,
`openpatch_vulnerabilities_kev_total`, `openpatch_patch_cache_bytes` and
`openpatch_database_up`.

The dashboard also subscribes to `GET /api/v1/events` (server-sent events), so a
finished task or a paused ring appears without waiting for the next poll. If the
stream drops, the dashboard falls back to polling automatically.

## Troubleshooting

| Symptom | Check and fix |
| --- | --- |
| `docker compose` says the daemon is not running | Start Docker Desktop or `sudo systemctl start docker`; add your user to the `docker` group |
| Port 3000 is already in use | Set `SERVER_PORT=3001` in `.env`, then `docker compose up -d` |
| Health says `database: unavailable` | `docker compose ps` and `docker compose logs postgres`; wait for the first migration on a slow disk |
| An older PostgreSQL volume fails to start | `docker compose down -v` once (deletes the old database), then start again |
| Dashboard shows **API not connected** | Use the server's real address, allow port 3000 through the firewall, and sign in with a valid token or account |
| `OPENPATCH_ADMIN_TOKEN` was rejected | Copy the current value from `.env`; restart the server after changing it |
| Agent installer returns 404 | The server has no binary for that OS/architecture: rebuild the image or run `make agents` |
| Agent appears but cannot patch | The service is not privileged: reinstall with sudo/Administrator and look for **no root** |
| A push is queued and nothing happens | The ring is outside its maintenance window, paused, or has exhausted its failure budget; check **Patch rings** |
| Directory test fails | Use a read-only bind account; anonymous discovery is refused by most AD domains; check port 389/636 and TLS mode |
| An authenticator code is rejected | Check the phone's automatic time sync, then use an unused recovery code; five wrong codes end that sign-in attempt |
| Recovery codes are lost | Sign in with the break-glass admin token and create a replacement operator account; there is no self-service MFA reset |
| An alert test fails | The receiver must accept a POST and answer 2xx; read the response code and error in the delivery log, and check the URL is reachable from the server |
| Android will not enroll | Use the server's LAN address, not `localhost`; issue a fresh one-use token; a private CA needs a trusted certificate or HTTP on a trusted LAN |
| Android cannot install an OS update | Expected: Android reserves silent OS updates for device-owner apps; the agent opens **Settings → System update** |
| Certificate or CA errors | Keep `data/ca` mounted and back it up; check the certificate expiry and CRL |

Logs: `docker compose logs -f server`, or
`journalctl -u openpatch-agent -f` on a Linux endpoint.

## What works and what does not

The core patch, cache, VAPT, PKI, air-gap and dashboard paths work and are
tested. The following are **not** in this version:

- Windows air-gapped OS scanning with `wsusscn2.cab` (Windows Update over the
  network only);
- an embedded APT/RPM mirror proxy (Linux agents use host repositories);
- macOS `.pkg`/Installomator/MDM PPPC packaging;
- winget manifest sync with silent install (third-party catalogue uses
  operator-uploaded cached installers; winget inventory/CLI fallback remains);
- automatic reboots without an operator or a user deferral dialog (operator
  confirmation is always required; reboot completion evidence is recorded);
- VMware vSphere and Hyper-V host power adapters (Proxmox VE is supported now;
  LXC containers are never allowed to self-reboot);
- reboot boot-id evidence on Windows/macOS agents (Linux reports it today);
- Jira/ServiceNow API write-back (change tickets are stored as keys/URLs,
  linked to approval requests and audited; OpenPatch does not create or update
  tickets through an ITSM API);
- silent Android system updates (Android requires device-owner provisioning; the
  agent reports the patch level and opens the updater instead), and Android app
  CVE scanning (OSV has no Android package feed);
- OIDC/SAML SSO (TOTP two-step sign-in, scoped API tokens, the generated
  OpenAPI document and signed webhooks are included);
- a signed Android release APK (the source builds a debug APK; add your own
  signing key for distribution).

See **[docs/audit.md](docs/audit.md)** for the full table, why each gap exists
and the suggested order to close it. Windows and macOS agents compile, but only
Linux and Android agents have been exercised on real hardware here. The Proxmox
package path has been exercised on a live PVE 9.3 host and a Debian 13
container; the Docker path inside a container still has not. Those limits are
named here rather than claimed as tested.

## Project layout

```text
openpatch-platform/
├── server/          Go control plane, API, PKI, cache, orchestrator, VAPT
│   ├── cmd/server/  Server entrypoint and screenshot helper
│   └── internal/    HTTP API, store, events, metrics, CA, feeds, AI
├── agent/           Cross-platform Go endpoint daemon
├── android/         Native Android endpoint agent (Kotlin)
├── proxmox/         Unattended Proxmox VE / Debian installer
├── packaging/       Debian package build and systemd unit
├── web/             React 18 + TypeScript + Vite dashboard source
├── migrations/      Versioned PostgreSQL schema
├── scripts/         Bootstrap, agent install and release guard
├── docs/            Deployment, endpoints, directory, console, audit
└── docker-compose.yml
```

## Build and test

```bash
./scripts/verify-release.sh     # secrets, dashboard, server, agent, Compose
```

or step by step:

```bash
(cd web && npm ci && npm run build)
(cd server && go vet ./... && go test ./... && go build ./...)
(cd agent && go vet ./... && go build ./...)
docker compose config --quiet
```

For a Docker-free host install, `make deb` builds
`dist/openpatch-server_<version>_<arch>.deb` with the dashboard, migrations,
agents and a systemd unit. See [packaging/README.md](packaging/README.md).

`make` produces the self-contained server, six cross-built agents and the
`openpatch-check` helper used by automated screenshot checks. The server can
save its own dashboard picture without a database:

```bash
./openpatch-server --screenshot docs/dashboard.png
```

It launches the installed Chrome/Chromium headlessly; set `OPENPATCH_CHROME` if
the browser is not on `PATH`.

Every push and pull request runs the same build, test and secret checks in
GitHub Actions.

## Documentation

| Guide | Contents |
| --- | --- |
| [Deployment](docs/deployment.md) | Full stack, environment settings, TLS, backups, upgrades, troubleshooting |
| [API and tokens](docs/api.md) | Authentication, scoped API tokens, OpenAPI document, operator and agent examples |
| [Endpoints](docs/endpoints.md) | Agent enrollment, GPO/WinRM/SSH/Ansible, rings, rollback, reboot lifecycle, Proxmox host restarts, signed evidence packs, air-gap bundles |
| [Directory](docs/directory.md) | AD/LDAP connection, discovery, group-to-role mapping |
| [Dashboard](docs/web-console.md) | Views, two-step sign-in, alerts, first-run and live mode, connecting, hosting |
| [Runbook](docs/runbook.md) | Canary → Pilot → Production and an end-to-end test plan |
| [Proxmox](proxmox/README.md) | One-command LXC/VM install, updates, backup, air-gapped notes |
| [Android agent](android/README.md) | Build, enroll, what it reports and Android patch limits |
| [Audit & roadmap](docs/audit.md) | What works, known gaps and the next priorities |
| [Security](SECURITY.md) | Internal CA, agent certificates, RBAC and audit |

## Security

- No private keys, real passwords or generated secrets are committed. `.env`,
  `data/`, `certs/` and build output are ignored by git.
- Example domains, IP addresses and account names are placeholders. Replace
  `example.com`, `192.0.2.10` and `svc-openpatch` with your own values.
- Set `OPENPATCH_MASTER_KEY` before saving a directory bind password, a Proxmox
  API token secret, an authenticator or a webhook secret. Changing the key
  invalidates previously sealed values. Recovery codes are stored as hashes,
  not plain text.
- Keep the stack on localhost or put TLS in front of it before exposing it to a
  network. Serving the dashboard and API on one origin means one TLS endpoint.
- The public health endpoint returns only service state, never raw errors.

Report security problems privately using the process in [SECURITY.md](SECURITY.md).

## Contributing

Issues and pull requests are welcome. Run `./scripts/verify-release.sh` before
opening a pull request, add a new numbered migration instead of editing an
applied one, and never commit `.env`, certificates, databases or cached
binaries. See [CONTRIBUTING.md](CONTRIBUTING.md) for the short version.

## License

OpenPatch is released under the [MIT License](LICENSE). Upstream packages,
vendor installers and distribution repositories that you choose to mirror
remain under their own licences; OpenPatch does not redistribute them publicly.
