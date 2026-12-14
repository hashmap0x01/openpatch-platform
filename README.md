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
account. The project is MIT licensed and free to self-host.

> **New here?** Follow [Five-minute start](#five-minute-start-docker). If
> something does not match, read [Troubleshooting](#troubleshooting) or the
> [audit of what works and what is still missing](docs/audit.md).

## What you get

- **Real OS updates.** Agents ask the host package manager (`apt`, `dnf`,
  `pacman`, `zypper`, `apk`, Apple `softwareupdate` or Windows Update) what is
  upgradable. Approve and push from the endpoint drawer; a safe self-test proves
  the pipeline before a production rollout.
- **Patch rings and maintenance windows.** Canary, pilot and production stages
  gate installs to a schedule in the ring's own timezone. A failure budget
  pauses a rollout automatically, and the rings screen shows each agent's own
  output and exit code.
- **Local patch cache.** Installers are checksum-verified, stored on local
  disk, served with resumable downloads and evicted by LRU when the cache
  fills.
- **Live vulnerability assessment.** Installed software and OS builds are
  matched against OSV, CISA KEV and EPSS data, alongside CIS-aligned hardening
  checks.
- **Outbound-only endpoints.** One-use enrollment tokens, an internal CA and
  mTLS mean no inbound port is opened on a managed machine.
- **Air-gapped transfers.** Signed `tar.zst` bundles carry catalogs and cached
  binaries between a connected staging server and an isolated site.
- **Deployment helpers.** Windows GPO/MSI export, WinRM/SSH/Ansible job
  archives and AD/LDAP computer discovery.
- **A live dashboard.** Fleet overview, endpoints, vulnerabilities, rings,
  cache, deploy, security, audit and AI views. Live updates arrive over
  server-sent events; the theme follows your choice and every page prints or
  exports to CSV.
- **Operator safety.** RBAC (`super_admin`, `patch_operator`,
  `security_auditor`), an append-only audit log, sealed directory passwords
  and a rate-limited sign-in.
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

## Five-minute start (Docker)

**You need:** Docker with Compose v2, a Linux/macOS host (WSL2 works), about
2 GB of RAM, and port 3000 free. Nothing else has to be installed.

```bash
git clone https://github.com/hashmap0x01/openpatch-platform.git
cd openpatch-platform

# 1. Create .env with random local secrets and the data folders.
./scripts/bootstrap.sh

# 2. Build and start PostgreSQL, Redis and the server.
docker compose up -d --build

# 3. Wait until the health check says "ok" (usually 20-60 seconds).
curl -s http://localhost:3000/api/v1/health
```

A healthy answer looks like this:

```json
{"status":"ok","version":"0.3.0","database":"ok","redis":"ok","cache":"ok"}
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

Open `http://<server-address>:3000` and choose **Connection**. Use either:

- the value of `OPENPATCH_ADMIN_TOKEN` from `.env` (break-glass automation
  credential), or
- an operator email and password, created on first start with
  `OPENPATCH_BOOTSTRAP_EMAIL` and `OPENPATCH_BOOTSTRAP_PASSWORD`.

Automatic sign-in is deliberately refused for LAN and public host names, so the
token is never handed to a remote browser.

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

To test the whole pipeline without changing a package, open an endpoint's
**Missing patches** tab and run **Patch pipeline self-test**. It writes one
harmless marker file through the real cache, task, download, execute and report
path, then removes it on rollback.

## Run without Docker

Useful for development or a single small server. PostgreSQL 18 and Redis 7 must
be reachable.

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
make check       # full release guard: secrets, builds, tests, Compose
```

## Everyday operations

| I want to… | Where |
| --- | --- |
| See fleet health and exposure | **Fleet overview** |
| Inspect one machine, its software and CVEs | **Endpoints** → click a host |
| Approve, cache, push or roll back a patch | Endpoint drawer → **Missing patches** |
| Change a maintenance window or pause a ring | **Patch rings** |
| Upload an installer or move an air-gap bundle | **Patch cache** |
| Issue an enrollment token or GPO package | **Deploy & directory** |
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
| `OPENPATCH_ADMIN_TOKEN` | Bearer token for automation and the dashboard |
| `OPENPATCH_MASTER_KEY` | Seals saved AD/LDAP bind passwords (AES-256-GCM) |
| `POSTGRES_PASSWORD` | Password for the private PostgreSQL service |
| `OPENPATCH_PUBLIC_URL` | Stable URL used in agent download commands |
| `SERVER_PORT` | Published dashboard/API port (default `3000`) |
| `OPENPATCH_TIMEZONE` | Default zone for maintenance windows (`UTC`, `Asia/Kolkata`, …) |
| `OPENPATCH_FEED_SYNC` | Turn off for a fully air-gapped server |
| `OPENPATCH_OLLAMA_URL`, `_MODEL`, `_API_KEY` | Defaults for the AI copilot |
| `OPENPATCH_TLS_CERT_FILE`, `OPENPATCH_TLS_KEY_FILE` | Optional HTTPS in the server process |

The full reference, including TLS, reverse proxy, backups and upgrades, is in
**[docs/deployment.md](docs/deployment.md)**.

### Monitoring

The server exposes Prometheus text metrics at `/metrics`. It is protected by
the same admin authentication as the API, so a scraper sends the admin token (or
a super-admin session):

```yaml
# prometheus.yml
scrape_configs:
  - job_name: openpatch
    authorization:
      credentials_file: /etc/prometheus/openpatch-token
    static_configs:
      - targets: ["openpatch.example.internal:3000"]
```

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
- winget manifest sync with silent install;
- automatic reboots or a user deferral dialog;
- MFA/TOTP, OIDC/SAML, scoped API tokens and outbound notifications.

See **[docs/audit.md](docs/audit.md)** for the full table, why each gap exists
and the suggested order to close it. Windows and macOS agents compile and have
unit coverage, but only Linux agents have been exercised on real hardware here.

## Project layout

```text
openpatch-platform/
├── server/          Go control plane, API, PKI, cache, orchestrator, VAPT
│   ├── cmd/server/  Server entrypoint and screenshot helper
│   └── internal/    HTTP API, store, events, metrics, CA, feeds, AI
├── agent/           Cross-platform Go endpoint daemon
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
| [Endpoints](docs/endpoints.md) | Agent enrollment, GPO/WinRM/SSH/Ansible, rings, rollback, air-gap bundles |
| [Directory](docs/directory.md) | AD/LDAP connection, discovery, group-to-role mapping |
| [Dashboard](docs/web-console.md) | Views, first-run and live mode, connecting, hosting |
| [Runbook](docs/runbook.md) | Canary → Pilot → Production and an end-to-end test plan |
| [Audit & roadmap](docs/audit.md) | What works, known gaps and the next priorities |
| [Security](SECURITY.md) | Internal CA, agent certificates, RBAC and audit |

## Security

- No private keys, real passwords or generated secrets are committed. `.env`,
  `data/`, `certs/` and build output are ignored by git.
- Example domains, IP addresses and account names are placeholders. Replace
  `example.com`, `192.0.2.10` and `svc-openpatch` with your own values.
- Set `OPENPATCH_MASTER_KEY` before saving a directory bind password. Changing
  the key invalidates previously sealed secrets.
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
