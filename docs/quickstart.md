# Quickstart (self-hosted)

Goal: run OpenPatch on one Linux host, sign in, enroll one agent, and see inventory.

## Prerequisites

- Linux host (Ubuntu/Debian recommended) with Docker Engine + Compose v2
- Ports: `3000` (dashboard/API). Keep it private or put TLS reverse proxy in front.
- Disk: enough for PostgreSQL + patch cache (`./data/patch-cache` is the main growth area)

## 10-minute local/LAN install

```bash
git clone https://github.com/hashmap0x01/openpatch-platform.git
cd openpatch-platform
./scripts/bootstrap.sh          # creates .env, generates local secrets, creates ./data dirs
# Edit .env: set OPENPATCH_PUBLIC_URL / OPENPATCH_ALLOWED_ORIGIN / OPENPATCH_TIMEZONE as needed
docker compose up -d --build
curl -fsS http://localhost:3000/api/v1/health
```

Open `http://localhost:3000`.

### First sign-in

- **Recommended:** set `OPENPATCH_BOOTSTRAP_EMAIL` and `OPENPATCH_BOOTSTRAP_PASSWORD` in `.env` before first start (creates first local `super_admin` once). Remove them after first login.
- **Break-glass:** use `OPENPATCH_ADMIN_TOKEN` from `.env` only for initial recovery/setup; create named users/API tokens after.
- **Automation:** create scoped API tokens (read-only / patch-operator) in Security & access.

## Enroll an agent

1. In UI: Deploy & directory → issue enrollment token (or use install command).
2. Install agent on endpoint (runs as root/admin service; outbound-only to server).

Linux:
```bash
curl -fsSL http://YOUR-SERVER:3000/api/v1/agents/install.sh | \
  sudo OPENPATCH_TOKEN=op_enroll_xxx OPENPATCH_RING=canary bash
```

Windows (elevated PowerShell):
```powershell
$env:OPENPATCH_TOKEN="op_enroll_xxx"; $env:OPENPATCH_RING="canary"
iwr http://YOUR-SERVER:3000/api/v1/agents/install.ps1 -UseBasicParsing | iex
```

Verify in Endpoints: host appears, reports OS/apps/updates.

## First patch workflow (safe)

1. Run **Patch pipeline self-test** on an endpoint (harmless marker).
2. Approve a low-risk update.
3. For installer-backed patch: upload/attach cached artifact. OS updates use host package manager.
4. Push (respects maintenance window/timezone) or use Run now when appropriate.
5. Watch Rings/Live rollout activity; inspect failures via Inspect/Ignore.

## Production checklist

- Put behind HTTPS reverse proxy (Caddy/Nginx/Traefik); set `OPENPATCH_PUBLIC_URL=https://...`
- Set strong `OPENPATCH_MASTER_KEY`, DB password, admin token; keep `.env` private.
- Back up Postgres volume + `./data/ca` + `.env` (see [backup-restore.md](backup-restore.md)).
- Restrict port 3000 to proxy/management network.
- Configure RBAC users, scoped API tokens, audit exports.
- For air-gapped: disable feed sync / use signed bundles per docs.

## Troubleshooting

- `docker compose ps` and `docker compose logs -f server`
- Health: `curl -fsS http://localhost:3000/api/v1/health`
- DB permission/CA key errors: ensure `OPENPATCH_UID/GID` match owner of `./data` (`id -u`, `id -g`)
- Agent not appearing: check token, server URL reachability from endpoint, agent service logs (`journalctl -u openpatch-agent`).
