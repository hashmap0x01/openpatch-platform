# OpenPatch

[![license: MIT](https://img.shields.io/badge/license-MIT-2ea44f.svg)](LICENSE)
[![console: Rust + egui](https://img.shields.io/badge/console-Rust%20%2B%20egui-b7410e.svg)](https://www.rust-lang.org/)
[![server and agent: Go](https://img.shields.io/badge/server%20%26%20agent-Go-00add8.svg)](https://go.dev/)

OpenPatch is a self-hosted patch management, local patch cache and live
vulnerability assessment console for Windows, Linux and macOS fleets. It keeps
approved update binaries on your own server, serves them over the LAN to
outbound-only agents, and keeps working on networks that never reach the
internet.

It is MIT licensed and free to self-host. There is no vendor licence, no hosted
service and no external object store.

## What you get

- **Patch rings and maintenance windows.** Canary, pilot and production rings
  gate installs to a schedule. A failure budget pauses a rollout automatically,
  and every action is written to the audit log.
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
- **Desktop console.** Fleet overview, endpoints, vulnerabilities, rings, cache,
  deploy, security, audit and AI views. It opens with clearly labelled sample
  data when no server is connected.

## At a glance

| Part | What it is | How it runs |
| --- | --- | --- |
| Control plane | Go API for enrollment, mTLS PKI, RBAC, audit, feeds and rollouts | Docker service `server`, port **8080** |
| Desktop console | Rust + egui operator window (`src/`) | Native app on the operator's computer |
| Endpoint agent | Go daemon that inventories a host and runs patch tasks (`agent/`) | Binary on each managed device |
| PostgreSQL 18 | Fleet, patch, certificate and audit records | Docker service `postgres`, private to the stack |
| Redis 7 | Task queues and rate limiting | Docker service `redis`, private to the stack |
| AI copilot | Optional Ollama/OpenAI-compatible model | Disabled unless configured |

Compose builds one OpenPatch image, `openpatch-server`. The console is a native
window and the agents are binaries on the endpoints, so neither runs as a
container.

## Screenshots

All images use the built-in sample fleet and generic example values.

| Fleet overview | Endpoints |
| --- | --- |
| ![Fleet overview](docs/screenshots/overview.png) | ![Endpoints](docs/screenshots/endpoints.png) |

| Vulnerabilities | Patch rings |
| --- | --- |
| ![Vulnerabilities](docs/screenshots/vulnerabilities.png) | ![Patch rings](docs/screenshots/rings.png) |

| Local patch cache | Deploy and directory |
| --- | --- |
| ![Patch cache](docs/screenshots/cache.png) | ![Deploy and directory](docs/screenshots/deploy.png) |

| Security and access | Audit and reports |
| --- | --- |
| ![Security and access](docs/screenshots/security.png) | ![Audit and reports](docs/screenshots/audit.png) |

## Requirements

- **Console:** Rust stable and the native libraries for egui (`cc`, OpenGL/GLX,
  X11 or Wayland). On Arch: `base-devel clang libx11 libxkbcommon mesa`.
- **Server:** Go 1.26+.
- **Agent:** Go 1.23+.
- **Full stack:** Docker with Compose. PostgreSQL 18 and Redis 7 come from the
  Compose file and need no separate install.

## Run the desktop console

From the repository root:

```bash
cargo build
cargo run
```

The console starts in sample mode with invented but clearly labelled data, so
it is usable before any server exists. Use the connection panel in the top
right to enter a server URL and admin token, then choose **Connect**.

To launch straight into live mode:

```bash
cargo run -- --api http://localhost:8080 --api-token "$OPENPATCH_ADMIN_TOKEN"
```

The admin token is not issued by OpenPatch. Whoever runs the server sets
`OPENPATCH_ADMIN_TOKEN` in `.env`; the connect panel can also generate one and
write it to the local `.env` for you.

## Deploy the control plane

On a fresh clone, prepare `.env` and the data folders:

```bash
./scripts/bootstrap.sh
```

The script copies `.env.example` to `.env`, fills the documented placeholders
with random values, matches the container user to your own UID/GID, and creates
the data folders with the right permissions. It never prints a secret and never
overwrites a value you have already changed, so it is safe to run again.

Start the stack:

```bash
docker compose up -d --build
curl -s http://localhost:8080/api/v1/health
docker compose logs -f server
```

Then connect the console with the admin token from `.env`. The API is the
separate `server` service: PostgreSQL and Redis being up does not make port
8080 answer.

The settings below are the ones most deployments change:

| Setting | Purpose |
| --- | --- |
| `OPENPATCH_ADMIN_TOKEN` | Bearer token for the console and admin API |
| `OPENPATCH_MASTER_KEY` | Seals saved AD/LDAP bind passwords with AES-256-GCM |
| `POSTGRES_PASSWORD` | Password for the private PostgreSQL service |
| `OPENPATCH_PUBLIC_URL` | Stable public URL used in agent download links |
| `OPENPATCH_TLS_CERT_FILE`, `OPENPATCH_TLS_KEY_FILE` | Optional server TLS |
| `OPENPATCH_ALLOWED_ORIGIN` | Browser origin allowed by the API |

Migrations run automatically on server start. To apply them manually:

```bash
make migrate
```

For the full environment reference, TLS and reverse-proxy setup, backups and
production checklist, see **[docs/deployment.md](docs/deployment.md)**.

## Connect endpoints

1. Open **Deploy & directory** in the console and issue a one-use enrollment
   token.
2. Download the installer for the platform, or export the Windows GPO package.
3. Run the installer with the token. The agent enrolls outbound, stores its
   client certificate and starts reporting inventory.

Linux and macOS use the generated `install.sh`; Windows uses `install.ps1` or
the GPO package. Agents can also be pushed with WinRM, SSH or Ansible, or
discovered from Active Directory first.

Step-by-step instructions for every platform, plus rollout and rollback
behaviour, are in **[docs/endpoints.md](docs/endpoints.md)**.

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
| [Endpoints](docs/endpoints.md) | Agent enrollment, GPO/WinRM/SSH/Ansible, patch rings, rollback, air-gap bundles |
| [Directory](docs/directory.md) | AD/LDAP connection, discovery, group-to-role mapping |
| [Console](docs/console.md) | Views, sample/live mode, screenshot and layout flags, AI copilot |
| [Security](SECURITY.md) | Internal CA, agent certificates, RBAC and audit |

## Build and test

```bash
cargo build
cargo test
(cd server && go vet ./... && go test ./...)
(cd agent && go vet ./... && go build ./...)
docker compose config
```

Or run the complete release guard, which also checks for tracked secrets and
takes one non-focusing screenshot:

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
  network.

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
