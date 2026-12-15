# Deployment guide

This guide covers the OpenPatch stack: PostgreSQL, Redis, and the Go server that
serves the browser dashboard and API together in Docker Compose, plus the
settings and checks needed for a production install. For the dashboard itself
and endpoint agents, see [web-console.md](web-console.md) and
[endpoints.md](endpoints.md).

## Requirements

- Docker Engine with Compose v2.
- A Linux host is recommended for the server container because it runs as the
  host UID/GID that owns `./data`.
- Enough disk for the patch cache. The cache is the main capacity driver; plan
  for the update sets you intend to mirror.
- Port 3000 published on the LAN, or a reverse proxy in front of it. The same
  port serves the dashboard, the API and the health endpoint.

## Prepare the environment

```bash
./scripts/bootstrap.sh
```

The script:

- copies `.env.example` to `.env` if no file exists;
- fills `OPENPATCH_ADMIN_TOKEN`, `OPENPATCH_MASTER_KEY` and `POSTGRES_PASSWORD`
  with random values;
- sets `OPENPATCH_UID` and `OPENPATCH_GID` to the current user;
- creates `data/ca`, `data/patch-cache`, `data/bundles` and `data/deployments`.

It never prints a secret and never overwrites values in an existing `.env`, so
it is safe to run again. `make up` runs it automatically.

To prepare the file by hand instead:

```bash
cp .env.example .env
```

Generate the values with `openssl rand -hex 32` (admin token, PostgreSQL
password) and `openssl rand -base64 32` (master key). Create the five data
folders yourself; otherwise Docker creates them as root and the non-root server
cannot write its cache.

## Start the stack

```bash
docker compose up -d --build
curl -s http://localhost:3000/api/v1/health
open http://localhost:3000
docker compose logs -f server
```

The Compose file uses `postgres:18-alpine`, `redis:7-alpine` and local disk
storage under `./data/patch-cache`. There is no MinIO/S3 container, no external
registry credential, no nginx tier and no separate web container. The Go server
image compiles the React dashboard into the binary and serves it together with
the API on port 3000, so the browser stays same-origin. Only port 3000 is
published; PostgreSQL and Redis stay on the private Compose network.

If an older PostgreSQL 16 volume is present, run `docker compose down -v` once
before starting PostgreSQL 18, or point `DATABASE_URL` at the existing 18
instance.

Migrations run on server start (`MIGRATE_ON_START=true`) from `migrations/`.
Apply them manually with:

```bash
make migrate
# or: cd server && go run ./cmd/server migrate
```

## First sign-in

The console accepts an operator account, a break-glass admin token, or a scoped
API token (for the API).

- **Operator account.** Set `OPENPATCH_BOOTSTRAP_EMAIL` and
  `OPENPATCH_BOOTSTRAP_PASSWORD` before the first start to create one local
  `super_admin`. The account is created only if it does not already exist;
  remove both variables afterwards. Sign in with the email and password.
- **Directory account.** Configure LDAP/AD in the Deploy view and map groups to
  roles. See [directory.md](directory.md).
- **Admin token (break-glass).** The value of `OPENPATCH_ADMIN_TOKEN` in
  `.env`. Paste it into the console connection panel only to create the first
  users or recover access. It is a `super_admin` credential, not a user
  account; keep it out of daily automation.
- **Scoped API token (automation).** Sign in as a super admin and create a
  `read-only` or `patch-operator` token under **Security & access → API
  tokens**. Use it in `Authorization: Bearer op_api_...`; see
  [api.md](api.md).

Without an admin token and without a bootstrap account, the API accepts local
development calls.

## Environment reference

| Variable | Default | Meaning |
| --- | --- | --- |
| `POSTGRES_DB` | `openpatch` | Database name |
| `POSTGRES_USER` | `openpatch` | Database user |
| `POSTGRES_PASSWORD` | generated | Database password |
| `SERVER_PORT` | `3000` | Published dashboard and API port |
| `OPENPATCH_ADDR` | `:3000` | Listen address inside the server process |
| `OPENPATCH_WEB_DIR` | empty | Optional external dashboard build to serve |
| `OPENPATCH_ADMIN_TOKEN` | generated | Break-glass super-admin bearer token; use scoped API tokens for automation |
| `OPENPATCH_MASTER_KEY` | generated | AES-256-GCM key for sealed secrets |
| `OPENPATCH_ALLOWED_ORIGIN` | `http://localhost:3000` | Allowed origin when the console is hosted separately |
| `OPENPATCH_PUBLIC_URL` | empty | Stable URL used in agent links |
| `OPENPATCH_FEED_SYNC` | `true` | Upstream CVE/KEV/EPSS sync |
| `OPENPATCH_OLLAMA_URL` | empty | Optional OpenAI-compatible endpoint |
| `OPENPATCH_OLLAMA_MODEL` | `llama3.2` | Model name |
| `OPENPATCH_OLLAMA_API_KEY` | empty | Optional model endpoint key |
| `OPENPATCH_UID` / `OPENPATCH_GID` | `1000` | Owner of `./data` |
| `OPENPATCH_CA_DIR` | `/data/ca` | Internal CA and agent certificates |
| `OPENPATCH_CACHE_DIR` | `/data/patch-cache` | Patch binaries |
| `OPENPATCH_BUNDLE_DIR` | `/data/bundles` | Air-gap archives |
| `OPENPATCH_DEPLOYMENT_DIR` | `/data/deployments` | Generated deployment jobs |
| `OPENPATCH_PIPELINE_TEST_RETENTION` | `168h` | Age after which older pipeline self-test rows/artifacts are pruned (the newest per endpoint is kept) |
| `OPENPATCH_EVIDENCE_RETENTION_DAYS` | `365` | Default days a signed evidence pack is retained before hourly pruning (request can override 1-3650). |
| `OPENPATCH_AGENT_DIR` | `/data/agent` | Agent installers baked into the server image |
| `OPENPATCH_DIRECTORY_HOST` | `192.0.2.10` | Default directory host |
| `OPENPATCH_DIRECTORY_PORT` | `389` | Default directory port |
| `OPENPATCH_DIRECTORY_BASE_DN` | empty | Default naming context |
| `OPENPATCH_BOOTSTRAP_EMAIL` | empty | First local super_admin |
| `OPENPATCH_BOOTSTRAP_PASSWORD` | empty | First local password |
| `OPENPATCH_SESSION_TTL` | `12h` | Browser session lifetime |
| `OPENPATCH_TLS_CERT_FILE` | empty | Server certificate |
| `OPENPATCH_TLS_KEY_FILE` | empty | Server private key |
| `OPENPATCH_CLIENT_CA_FILE` | empty | CA that verifies agent certificates |
| `OPENPATCH_BUNDLE_TRUST_PEM` | empty | Extra signer root for air-gap imports |
| `OPENPATCH_NODE_STALE_AFTER` | `5m` | Offline threshold for heartbeats |
| `OPENPATCH_SYNC_LONGPOLL` | `25s` | Max hold time for agent sync v2 long-poll (0 disables) |
| `OPENPATCH_SYNC_JITTER` | `15s` | Deterministic per-node sync phase offset (`hash(node_id)`) |
| `OPENPATCH_WINDOW_JITTER` | `10m` | Deterministic per-node offset for maintenance-window starts |
| `OPENPATCH_PRESENCE_FLUSH` | `5s` | Redis presence flush interval into PostgreSQL |
| `OPENPATCH_AGENT_RATE_LIMIT` | `120` | Per-agent requests per minute (Redis token bucket; 0 disables) |
| `OPENPATCH_AGENT_RATE_BURST` | `20` | Per-agent token bucket capacity |
| `OPENPATCH_DB_MAX_CONNS` | `40` | PostgreSQL pool size |

`OPENPATCH_NETWORK_MODE=offline_lan` (default) or `online` controls the mode an
agent reports when it enrolls.

The `OPENPATCH_OLLAMA_*` values seed the AI copilot on a fresh install. Once an
operator saves an endpoint or key on the **AI copilot** page, that saved row
takes precedence. A saved key is sealed under `OPENPATCH_MASTER_KEY`, so keep
the master key backed up; losing it means re-entering the model key. Removing a
saved row from `ai_settings` returns the copilot to the environment defaults.

## TLS and reverse proxy

TLS is optional but recommended for anything beyond localhost. Mount
certificates under `certs/` and set `OPENPATCH_TLS_CERT_FILE` and
`OPENPATCH_TLS_KEY_FILE`. Set `OPENPATCH_CLIENT_CA_FILE` to verify agent client
certificates.

When the API sits behind a reverse proxy, set `OPENPATCH_PUBLIC_URL` to the
stable public URL. Without it, agent download links are derived from the request
host and honour `X-Forwarded-Host` and `X-Forwarded-Proto`.

The internal CA issues per-agent certificates. Its private key is created under
`OPENPATCH_CA_DIR` and never leaves that volume. See [SECURITY.md](../SECURITY.md)
for the certificate and CRL workflow.

## Data, backup and restore

Everything persistent lives in:

- the `postgres-data` Docker volume;
- `./data/ca` (CA material);
- `./data/patch-cache` (binaries, re-downloadable);
- `./data/bundles` and `./data/deployments`;
- `.env` (secrets).

Back up the PostgreSQL volume and `.env` together. Saved directory bind
passwords are sealed with the master key, so they cannot be read after a restore
with a different key. The patch cache can be rebuilt
from upstream, so it is optional in a backup but expensive to recreate. Run a
restore drill and record the recovery time, not just the backup success message.

## Monitoring and live events

- `GET /healthz` is a dependency-free liveness probe for the container health
  check (it never talks to PostgreSQL or Redis, so it stays fast under load).
- `GET /api/v1/health` returns the version and the state of PostgreSQL, Redis
  and the cache. It never returns raw driver errors.
- `GET /metrics` exposes Prometheus text metrics. It requires the same admin
  token (or a super-admin session) as the API:

  ```yaml
  scrape_configs:
    - job_name: openpatch
      authorization:
        credentials_file: /etc/prometheus/openpatch-token
      static_configs:
        - targets: ["openpatch.example.internal:3000"]
  ```

- The dashboard holds a server-sent event stream open at
  `GET /api/v1/events`. If a proxy buffers responses, set
  `proxy_buffering off` for that path, or the dashboard falls back to polling
  after the stream times out.

## Production checklist

1. Run `./scripts/bootstrap.sh`, or prepare `.env` by hand, and confirm `.env`,
   `data/`, `certs/` and private keys are not tracked by git.
2. Replace every development placeholder, including `*_dev_change_me`.
3. Set `OPENPATCH_PUBLIC_URL` if a reverse proxy is in use.
4. Mount TLS certificates and enable HTTPS.
5. Remove the bootstrap account variables after the first sign-in.
6. Put SSO/OIDC in front of human accounts where possible, give automation a
   scoped `read-only` or `patch-operator` API token with an expiry, and keep
   the local admin token for break-glass use only.
7. Review super-admin membership quarterly and require two-person approval for
   production pushes and ring rollback.
8. Export audit records to an off-box write-once location.
9. Before enabling a model provider, redact prompt context, keep the key on the
   server where possible, and test the endpoint with a prompt-injection corpus.
10. Keep `migrations/` append-only: never edit an applied migration, add a new
    numbered file instead.

## Upgrades

```bash
git pull
docker compose up -d --build
docker compose logs -f server
```

Migrations run on start. Read the release notes before a major PostgreSQL or
schema change, and take a backup first. To roll back code, check out the
previous tag and rebuild; database migrations may need a matching restore.

## Troubleshooting

- **Dashboard says API DOWN while PostgreSQL and Redis are running.** Those are
  databases, not the API. Start the `server` service and check
  `curl http://localhost:3000/api/v1/health`. The dashboard and API must come
  from the same server process.
- **Port conflict on 5432 or 6379.** This stack does not publish PostgreSQL or
  Redis to the host. Update an older checkout, or stop the process that owns
  the port.
- **`internal CA: open /data/ca/ca.key: permission denied`.** The container
  user cannot read the bind-mounted CA key. Set `OPENPATCH_UID` and
  `OPENPATCH_GID` in `.env` to `id -u` and `id -g`.
- **`/api/v1/health` fails.** Check `docker compose logs server` and confirm
  `DATABASE_URL` points at the Compose service name `postgres`. `/healthz` only
  proves the process is alive; `/api/v1/health` is the readiness probe.
- **`checksum mismatch` on start.** An applied migration was edited. Restore
  the original file and add a new migration for the schema change.
- **Push is queued.** The ring's maintenance window is closed; the response
  includes the next opening and the console shows it in the ring log.
- **Push is rejected with 409.** The rollout is paused, complete or rolled back.
  Resume or retry it from the Rings view.
- **Rollout paused by itself.** The failure budget was exceeded. Read the
  `rings.auto_paused` audit row, fix the failing package, then resume. The
  budget only counts patch failures since the last resume; reboots and agent
  updates never affect it. When the window is closed use **Run now** to release
  queued tasks immediately.
