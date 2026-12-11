# OpenPatch

[![license: MIT](https://img.shields.io/badge/license-MIT-2ea44f.svg)](LICENSE)
[![dashboard: React + Vite](https://img.shields.io/badge/dashboard-React%20%2B%20Vite-61dafb.svg)](https://react.dev/)
[![server and agent: Go](https://img.shields.io/badge/server%20%26%20agent-Go-00add8.svg)](https://go.dev/)

OpenPatch is a self-hosted patch management, local patch cache and live
vulnerability assessment platform for Windows, Linux and macOS fleets. It keeps
approved update binaries on your own server, serves them over the LAN to
outbound-only agents, and keeps working on networks that never reach the
internet.

There is no desktop install and no separate web server to run. One Go server
process serves both the browser dashboard and the API on port **3000**. The
project is MIT licensed, free to self-host, and has no vendor licence, hosted
service or external object store.

## What you get

- **Real system updates you can push.** Agents ask their own package manager
  (`pacman`, `apt`, `dnf`, `zypper`, `apk`, Apple `softwareupdate` or Windows
  Update) what is upgradable. The endpoint drawer lists each update with a
  checkbox and a **Push** action; no installer has to be uploaded for an OS
  package. A safe self-test proves the pipeline before a production rollout.
- **Patch rings and maintenance windows.** Canary, pilot and production rings
  gate installs to a schedule on the ring's own timezone. A failure budget
  pauses a rollout automatically; the rings screen shows queued, running and
  failed tasks with the agent's own output, and every action is audited.
- **Local patch cache.** Approved installers are checksum-verified, stored on
  local disk, served to endpoints and evicted by LRU when the cache fills.
- **Live vulnerability assessment.** Installed software and OS builds are
  matched against CVE, CISA KEV and EPSS data, alongside lightweight CIS
  hardening checks.
- **Outbound-only endpoints.** One-time enrollment tokens, an internal CA and
  mTLS mean no inbound port is opened on a managed machine.
- **Deployment helpers.** Windows GPO/MSI export, WinRM/SSH/Ansible job
  archives, and AD/LDAP computer discovery.
- **Air-gapped transfers.** Signed `tar.zst` bundles move update catalogs and
  cached binaries between a connected staging server and an isolated site.
- **Browser dashboard.** Fleet overview, endpoints, vulnerabilities, rings,
  cache, deploy, security, audit and AI views in any modern browser, on any
  operating system. No native client to install or update. Operators sign in
  with the admin token or with a local/AD account, and a super admin manages
  users and roles from the security view.
- **AI copilot that actually runs.** Save a base URL, model and optional API
  key in the browser; the key is sealed with AES-256-GCM on the server and is
  never returned. Without a model, the same buttons return a deterministic
  server-side analysis instead of a dead preview.
- **Server and agent only.** The dashboard is compiled into the server binary.
  There is no nginx tier, no Electron shell and no separate front-end service.

## At a glance

| Part | What it is | How it runs |
| --- | --- | --- |
| Dashboard and API | Go server with the React 18 + TypeScript dashboard embedded | One process, port **3000** |
| Endpoint agent | Go daemon that inventories a host and runs patch tasks (`agent/`) | Binary on each managed device |
| PostgreSQL 18 | Fleet, patch, certificate and audit records | Docker service `postgres`, private to the stack |
| Redis 7 | Task queues and rate limiting | Docker service `redis`, private to the stack |
| AI copilot | Optional Ollama/vLLM/OpenAI-compatible model, configured in the browser | Local analysis when unset; live model when saved |

Compose builds one `openpatch-server` image. It compiles the dashboard, packages
it into the server binary, and publishes the dashboard and API together on
`http://localhost:3000`. The browser is always same-origin, so there is no CORS
setup and no reverse proxy to configure. Agents are binaries on the endpoints.

## Screenshots

All images show the real first-run dashboard on a local stack. No fleet or
customer data is included.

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

## Requirements

- **Browser:** any current Chrome, Edge, Firefox or Safari. Nothing is
  installed on the operator's computer.
- **Server:** Go 1.26+ when running without Docker.
- **Dashboard source:** Node 22+ to build the React bundle. Docker does this
  automatically; a release binary already contains it.
- **Agent:** Go 1.23+.
- **Full stack:** Docker with Compose. PostgreSQL 18 and Redis 7 come from the
  Compose file and need no separate install.

## Quick start with Docker

On a fresh clone, prepare `.env` and the data folders:

```bash
./scripts/bootstrap.sh
```

The script copies `.env.example` to `.env`, fills the documented placeholders
with random values, matches the container user to your own UID/GID, and creates
the data folders with the right permissions. It never prints a secret and never
overwrites a value you have already changed, so it is safe to run again.

Start the stack and open the dashboard:

```bash
docker compose up -d --build
curl -s http://localhost:3000/api/v1/health
open http://localhost:3000
```

The `server` container serves `index.html`, the hashed assets and every API
route from the same port. PostgreSQL and Redis stay on the private Compose
network. Only port 3000 is published.

## Run the server without Docker

Keep PostgreSQL 18 and Redis 7 reachable (for example with
`docker compose up -d postgres redis`), set `DATABASE_URL`, then:

```bash
make server
```

`make server` builds the dashboard into `web/dist` and starts the Go server on
port 3000. The server finds the bundle automatically.

To build a single self-contained binary and the agent:

```bash
make
./openpatch-server          # dashboard and API on :3000
```

`make` compiles the dashboard into `./openpatch-server` with the `webui` build
tag; the binary needs no `web/` folder at runtime. It can also save the
dashboard to a PNG for documentation without a database:

```bash
./openpatch-server --screenshot docs/dashboard.png
```

If the dashboard has not been built yet, the API still starts and `/` explains
the one command needed to build it.

## Open the dashboard and connect

Open **http://localhost:3000**. The page and API share an origin, so the
dashboard signs in automatically when the browser is on the same machine as the
server. There is no sample fleet and no invented row: an empty install shows an
empty dashboard with a **Deploy an agent** prompt until a workgroup client, a
directory computer or a manually added client appears.

To open the dashboard from another computer, use **Connection** and enter the
server address plus the admin token from the server `.env` (or an operator email
and password). Automatic local sign-in is refused for a LAN or public host name,
so the token is never handed to a remote browser.

The admin token is not issued by OpenPatch. Whoever runs the server sets
`OPENPATCH_ADMIN_TOKEN` in `.env`. Keep it in a secret manager, not in the
repository. An operator email and password (created with
`OPENPATCH_BOOTSTRAP_EMAIL` / `OPENPATCH_BOOTSTRAP_PASSWORD`) is the
no-token alternative: choose **Email and password** in the connect dialog. A
super admin can then invite users and change roles on the **Security & access**
page.

To change the dashboard during development:

```bash
cd web
npm ci
npm run dev      # http://localhost:5173, proxies /api to :3000
npm run build    # static bundle in web/dist
```

On every server start the Go process serves that bundle at `/`. For a
self-contained binary, `make` and the Docker image embed the bundle with the
`webui` build tag.

The settings below are the ones most deployments change:

| Setting | Purpose |
| --- | --- |
| `OPENPATCH_ADMIN_TOKEN` | Bearer token for automation and the dashboard |
| `OPENPATCH_OLLAMA_URL`, `_MODEL`, `_API_KEY` | Defaults for the AI copilot; settings saved in the dashboard take precedence |
| `OPENPATCH_MASTER_KEY` | Seals saved AD/LDAP bind passwords with AES-256-GCM |
| `POSTGRES_PASSWORD` | Password for the private PostgreSQL service |
| `OPENPATCH_PUBLIC_URL` | Stable public URL used in agent download links |
| `SERVER_PORT` | Published dashboard and API port (default `3000`) |
| `OPENPATCH_ADDR` | Listen address inside the process (default `:3000`) |
| `OPENPATCH_WEB_DIR` | Optional path to an external dashboard build |
| `OPENPATCH_TLS_CERT_FILE`, `OPENPATCH_TLS_KEY_FILE` | Optional server TLS |
| `OPENPATCH_ALLOWED_ORIGIN` | Extra browser origin allowed when embedding the dashboard elsewhere |

Migrations run automatically on server start. To apply them manually:

```bash
make migrate
```

For the full environment reference, TLS and reverse-proxy setup, backups and
production checklist, see **[docs/deployment.md](docs/deployment.md)**.

## Connect endpoints

1. Open **Deploy & directory** in the dashboard and issue a one-use enrollment
   token.
2. Download the installer for the platform, or export the Windows GPO package.
3. Run the installer with the token. The agent enrolls outbound, stores its
   client certificate and starts reporting inventory. New agents start in the
   first ring (Canary) unless the command names another ring; move them forward
   from **Endpoints** when Canary has passed.

Linux and macOS use the generated `install.sh`; Windows uses `install.ps1` or
the GPO package. A workgroup Linux client needs no directory at all:

```bash
curl -fsSL http://localhost:3000/api/v1/agents/install.sh | \
  sudo OPENPATCH_TOKEN=op_enroll_your_token OPENPATCH_RING=canary bash
```

On the server host itself, `make agent-root` issues a one-use token and runs
the same privileged installer, then waits for the dashboard to confirm the
root privilege report. It asks for the sudo password in the terminal.

The server image ships every agent binary and installs a **root** systemd
service on Linux (or a root LaunchDaemon on macOS). Windows installs the
`OpenPatchAgent` service as LocalSystem and refuses to run outside an elevated
PowerShell. The installer asks sudo once, stops an older user-mode agent for the
same account, and shows **privileged** in the console after the first heartbeat.
An agent without those rights is labelled **no root** and can inventory a host
but not install system packages.

If the download says 404, the server has no binary for that platform: rebuild
the Compose image, or run `make agents` for a source build. Agents can also be
pushed with WinRM, SSH or Ansible, or discovered from Active Directory first.

Step-by-step instructions for every platform, plus rollout and rollback
behaviour, are in **[docs/endpoints.md](docs/endpoints.md)**.

## Verify the patch pipeline on one machine

Open **Endpoints**, choose an online endpoint, and open **Missing patches**. The
**Patch pipeline self-test** runs a harmless, checksum-verified artifact through
the same cache, task, download, execute and report path as a real patch. Run
**install test** and wait for the agent to report its real exit code, then run
**rollback test** to remove the marker. The overview shows the latest result and
the audit log records both steps. No system package is changed.

A real OS package update uses the same pipeline, but the agent service must run
with root/SYSTEM rights and the approved package must be present in the local
cache. The test is deliberately safe so an operator can confirm download,
execution, reporting and rollback before scheduling production maintenance.

## Offline and air-gapped sites

Only the central server needs internet access. It caches update metadata and
binaries locally, and endpoints download everything from it over the LAN. For a
fully isolated site, export a signed bundle from a connected staging server,
carry it across on removable media, and import it on the internal server.

The transfer workflow is described in
**[docs/endpoints.md](docs/endpoints.md#air-gapped-transfers)**.

## Documentation

| Guide | Contents |
| --- | --- |
| [Deployment](docs/deployment.md) | Full stack, environment settings, TLS, backups, upgrades, troubleshooting |
| [Runbook](docs/runbook.md) | Canary → Pilot → Production, and an end-to-end test plan |
| [Endpoints](docs/endpoints.md) | Agent enrollment, GPO/WinRM/SSH/Ansible, patch rings, rollback, air-gap bundles |
| [Directory](docs/directory.md) | AD/LDAP connection, discovery, group-to-role mapping |
| [Dashboard](docs/web-console.md) | Views, first-run and live mode, connecting, building and hosting |
| [Security](SECURITY.md) | Internal CA, agent certificates, RBAC and audit |

## Build and test

```bash
(cd web && npm ci && npm run build)
(cd server && go vet ./... && go test ./... && go build ./...)
(cd agent && go vet ./... && go build ./...)
docker compose config
```

`make` builds a single `./openpatch-server` with the dashboard inside and the
agent binary beside it. The server can also save its own dashboard picture with
`./openpatch-server --screenshot docs/dashboard.png` (it launches the installed
Chrome/Chromium headlessly; set `OPENPATCH_CHROME` if it is not on `PATH`). The
build also produces a tiny `openpatch-check` helper used by automated screenshot
checks; it is not a desktop client and is not part of the operator install.

To prove the dashboard can be packaged into a single server binary:

```bash
cp -R web/dist server/internal/webui/dist
(cd server && go build -tags webui ./cmd/server)
```

Or run the complete release guard, which checks tracked secrets, builds the
dashboard, embeds it into the server, runs the tests, builds the agent and
validates Compose:

```bash
./scripts/verify-release.sh
```

Every push and pull request runs the same build and test steps on GitHub
Actions.

## Security

- No private keys, real passwords or generated secrets are committed. `.env`,
  `data/`, `certs/` and build output are ignored by git.
- Example domains, IP addresses and account names are placeholders. Replace
  `example.com`, `192.0.2.10` and `svc-openpatch` with your own values.
- Set `OPENPATCH_MASTER_KEY` before saving a directory bind password. Changing
  the key invalidates previously sealed secrets.
- Keep the stack on localhost or put TLS in front of it before exposing it to a
  network. Serving the dashboard and API on one origin means one TLS endpoint.

Report security problems privately using the process in [SECURITY.md](SECURITY.md).

## Contributing

Issues and pull requests are welcome. Run `./scripts/verify-release.sh` before
opening a pull request, add a new numbered migration instead of editing an
applied one, and never commit `.env`, certificates, databases or cached
binaries.

## License

OpenPatch is released under the [MIT License](LICENSE). Upstream packages,
vendor installers and distribution repositories that you choose to mirror
remain under their own licences; OpenPatch does not redistribute them publicly.
