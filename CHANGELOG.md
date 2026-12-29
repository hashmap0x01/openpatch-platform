# Changelog

All notable changes to OpenPatch are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
semantic versioning.

## [Unreleased]

### Added

- Health probes run after patch installs (T1.3): each `INSTALL_PATCH` task
  carries the ring's enabled probes (kinds `systemd-active`, `process-alive`,
  `tcp-port`, `http-get`), and the agent runs them after a successful install
  with per-probe retries and linear backoff. Every probe's outcome (pass/fail,
  attempts, latency, output) is written to the task ledger. A failing probe
  marks the task `failed`, which counts toward the ring's failure budget. The
  install itself is not reverted; automatic rollback is T1.4.
- Agent rollback-point providers (T1.2): a new `agent/internal/snapshot`
  package with a `Snapshotter` contract and four Linux providers: BTRFS
  read-only subvolume snapshots, ZFS dataset snapshots, LVM thin snapshots, and
  an APT package checkpoint that records installed versions and restores from
  the local `.deb` cache. Every command runs as an argv array, never a shell
  string, and snapshot names are validated. Endpoints report available
  providers in inventory (`snapshot_providers`, stored per node by migration
  0032 and shown on the endpoint overview). Taking or restoring a snapshot is
  not triggered by any task yet; transactional execution follows in T1.3–T1.4.
- Transactional patching foundation (T1.1): rings gain `transactional` and
  `auto_rollback` policy flags (`auto_rollback` requires `transactional`), and
  operators can define typed health probes per ring
  (`systemd-active`, `process-alive`, `tcp-port`, `http-get`) through
  `GET/POST /api/v1/rings/{id}/probes` and
  `DELETE /api/v1/rings/{id}/probes/{probeId}`. Probe input is validated
  server-side and never executed as shell text. Probe execution and automatic
  rollback follow in T1.2–T1.4.
- Console session lifecycle and role-aware visibility: the sidebar now has a
  **Sign out** action that revokes the current server session
  (`POST /api/v1/auth/logout`), clears the local/session token and reopens the
  connection dialog, and the footer shows the signed-in role. The dashboard
  reads `GET /api/v1/auth/me` into the fleet snapshot and hides operator write
  controls for read-only roles (deploy/sync actions, ring create and
  pause/resume/retry/rollback, approval decisions, catalogue release/sync) plus
  super-admin-only alert channels. Server RBAC remains the enforcement
  boundary; this is progressive disclosure only.

### Fixed

- Reboot deferral/maintenance policies and SLA evidence (P2.7, migration 0030):
  per-ring `reboot_window_cron` (optional; empty falls back to maintenance
  window) and `reboot_sla_hours` (default 24, 1–168); node
  `pending_reboot_since`, `reboot_deferrals`, `reboot_deferred_until`,
  `reboot_overdue_notified_at`. `POST /api/v1/nodes/{id}/reboot/defer` records
  1–168 hour deferral with reason and audits `node.reboot_deferred`. Maintenance
  worker notifies channels subscribed to new `reboot.overdue` event once per
  24h and audits `node.reboot_overdue_notified`. Rings UI adds reboot window/SLA
  fields; endpoint pending-reboot banner shows required-since, SLA, deferral
  count and a Defer modal; evidence pack `reboot_proof` adds pending_since,
  pending_for_hours, sla_hours, overdue, deferral_count, deferred_until.
  Automatic reboot remains opt-in (no silent automatic action added).

- Third-party application patching catalogue v1 (P2.6, migration 0029):
  `app_catalogue` with 29 seeded high-value app definitions (metadata and
  detection names only — no invented versions/URLs/checksums), `app_releases`
  binding a cached installer artifact (`cache_id`, SHA-256, filename) to an
  app/platform/version with `silent_args`, `uninstall_args` and
  `rollback_mode` (`script`, `msi`, `none`), and
  `available_patches.app_key`/`recipe`. Ed25519-signed manifest under a
  persistent `catalogue-signing.key` with public key/verify-envelope helpers.
  Routes `GET /api/v1/app-catalogue`, `/manifest`, `/signing-key`;
  `POST /api/v1/app-catalogue/apps`, `/releases`, `/sync` (`apps:read`,
  `apps:write`); publishing or inventory sync creates pending third-party
  patches for installed apps whose detected version differs, flowing through
  normal approve/cache/push, ring maintenance-window and four-eyes controls.
  Agent install/rollback accepts recipe payload argv arrays for Linux
  `.sh/.deb/.rpm/.apk`, Windows `.msi/.ps1/.exe`, macOS `.pkg/.sh`; rollback
  supports script recipes and Windows MSI. New **App catalogue** console view
  with app/release listing, publish-release modal, signed manifest download
  and endpoint sync; README/docs/OpenAPI updated. Proof: manifest/recipe unit
  tests, live signed test-script release install and rollback task flow.

- Four-eyes approval workflow and external change tickets (P1.4, migration
  0028): per-ring `require_second_approval` and `require_change_ticket` flags
  gate patch pushes, endpoint reboots and Proxmox host restarts. Gated actions
  create pending approval requests instead of executing; a different operator
  approves or rejects via `GET /api/v1/approvals` and
  `POST /api/v1/approvals/{id}/approve|reject` (self-approval refused with 409
  `self_approval_forbidden`, missing required ticket with 400
  `change_ticket_required`). Approving executes the stored action under the
  approver's identity; rejecting cancels it. Approval queue UI (provider badges,
  ticket links, decision note, approve & execute / reject), ring change-control
  settings, change-ticket fields in the endpoint drawer footer and reboot/host
  restart modals. Audit actions `approval.requested`, `approval.approved`,
  `approval.rejected`, `approval.executed`, `approval.failed`,
  `approval.self_approval_blocked`, `change_ticket.linked`; signed evidence
  packs now extract real four-eyes identities and Jira/ServiceNow ticket
  references into `change_management`.

### Fixed

- Alert delivery now formats payloads per provider: Discord receives
  `{"content": ...}` (was posting the generic JSON body and failing with
  `400 Cannot send an empty message`), Slack receives `{"text": ...}` and
  Telegram receives `{"chat_id": ..., "text": ...}` to its Bot API URL. Custom
  webhooks keep the signed Event JSON and HMAC headers. Migration 0027 adds
  `chat_id`, allows Kind `custom/slack/discord/telegram` and auto-identifies
  existing Discord/Slack URLs; channel UI has a provider picker, Telegram chat
  id field and hides signing-secret controls for native providers. Tested with
  unit tests and the live saved Discord channel.
- OS update reconciliation: the agent now sends a fresh inventory immediately
  after an install succeeds (not the pre-install snapshot) and reports whether
  its package-manager scan completed; the server never tracks an update whose
  target version is already installed, ignores incomplete scans, and cancels /
  removes queued OS-update patches no longer offered (already upgraded as a
  dependency or superseded).
- Agent install verification compares versions with the host package manager
  (`dpkg --compare-versions`, `vercmp`, `apk version -t`): an installed version
  newer than the recorded target is a success with a note instead of a false
  "mirror served old version" failure ("already the newest version").
- Ring rollout accounting: progress and totals now cover the current rollout
  attempt only (unapproved/pending updates and older installed/failed rows are
  excluded), the failure budget counts only install/rollback/download failures
  since the operator last resumed (a failed reboot or agent update never pauses
  a ring), the baseline resets on resume, `maybeCompleteRing` ignores unapproved
  updates and non-patch tasks, and `POST /api/v1/rings/{id}/actions` accepts
  `run_now` on resume/retry/start to release queued tasks immediately. The ring
  card shows **Resume** and **Run now** while paused.

### Changed

- Documentation: added the approved product expansion backlog to
  `docs/roadmap.md` (host power adapters/Proxmox v1, reboot completion
  evidence, auditor evidence packs, four-eyes approvals, Windows/third-party
  parity, enterprise integrations, air-gap polish) and recorded the honest
  status of each area in `docs/audit.md`.

### Added

- Signed evidence packs (P1.3): migration 0026 adds `evidence_packs` with
  retention/expiry and signed immutable JSON; new Ed25519 evidence signer
  (`OPENPATCH_CA_DIR/evidence-signing.key` or `./data/evidence`), signed
  envelope with embedded public key/signature/SHA-256, offline verifier
  `server/cmd/verify-evidence`, printable HTML/PDF report. `POST
  /api/v1/nodes/{id}/evidence-packs`, `GET /api/v1/evidence-packs`, metadata,
  download, report and signing-key routes (`reports:write` generate,
  `reports:read` view/download); hourly prune of expired packs (default
  `OPENPATCH_EVIDENCE_RETENTION_DAYS=365`, request 1-3650 days); audit
  `evidence_pack.generated`/`evidence_pack.downloaded`. Contents: patch ledger
  with before/target version verification, pending-reboot and completed-reboot
  proof (boot id/kernel before→after/audit events), CVE/KEV/EPSS posture,
  hardening, audit excerpt, change-management sections (captures audit metadata
  `approved_by`/`change_ticket`; enforcement remains P1.4) and RBI Cyber
  Security Framework / ISO 27001:2022 Annex A / PCI DSS v4.0 mappings with a
  non-certification disclaimer. Dashboard **Evidence** tab in the endpoint
  drawer; README/docs/OpenAPI updated.
- Reboot completion evidence (P1.2): migration 0025 adds `nodes.boot_id`,
  `kernel_before` and `rebooted_at`; Linux agents report the OS boot identity
  (`/proc/sys/kernel/random/boot_id`, btime fallback) and the server detects
  boot changes, records the previous/current kernel and timestamp, writes audit
  `node.reboot_completed`, shows **Last reboot completed** in the endpoint
  drawer, and includes `kernel_before`/`rebooted_at`/`boot_id` in node CSV
  reports. Verified live by rebooting a disposable LXC and checking the audit
  row + node fields.
- Host power adapter P1.1 (Proxmox v1): migration 0024 adds
  `hypervisor_connections` (sealed API token secret, CA PEM/TLS override,
  enabled flag, test status) and `node_hypervisor_links` (endpoint → LXC/QEMU
  guest mapping by MAC), plus `integrations:read/write` role permissions.
  New `GET/PUT /api/v1/integrations/proxmox`,
  `POST /api/v1/integrations/proxmox/test` and `/discover`, and
  `POST /api/v1/nodes/{id}/host-reboot` call a server-side Proxmox API adapter
  (no hypervisor credentials in agents), map endpoints by NIC MAC, restart a
  confirmed pending-reboot container via the host, and audit
  `node.host_reboot_requested` with the Proxmox task UPID. Dashboard adds the
  Proxmox settings/mapping card in **Deploy & directory** and **Restart via
  Proxmox** only for mapped container endpoints; OpenAPI and docs updated.
  Verified live on Proxmox VE 9.3.1 (8/8 Linux endpoints mapped by MAC;
  disposable CT139 restarted via Proxmox task UPID, agent reconnected and
  cleared `pending_reboot`; API token uses the documented `PVEAPIToken=`
  header and a dedicated least-privilege user).
- Auditor evidence packs / four-eyes workflows stay planned in the roadmap
  expansion backlog (P1.3/P1.4).
- Container-aware reboot guard: Linux agents report `virtualization` from
  `systemd-detect-virt` (with a `/proc/1/environ` container marker fallback),
  stored in `nodes.virtualization` (migration 0023) and exposed on the node
  model/OpenAPI. The console hides **Reboot endpoint** for LXC/docker/podman/
  systemd-nspawn/openvz endpoints with a host-restart hint, `POST
  /api/v1/nodes/{id}/reboot` returns 409 `reboot_container_managed`, and the
  agent refuses a REBOOT task inside a container without scheduling a restart.
- Operator-requested endpoint reboot (first slice of roadmap T3.5):
  `POST /api/v1/nodes/{id}/reboot` (`patches:write`) queues a `REBOOT` task
  (`migrations/0021_reboot_task.sql` adds the kind and a unique active-reboot
  index). The request is accepted only while the endpoint
  reports `pending_reboot`, rejects Android/unknown and rings whose
  `reboot_policy` is `never`, and defaults to the ring maintenance window
  unless `run_now` overrides it; `reason` is audited (`node.reboot_requested`).
  One active task per endpoint plus a 10-minute post-success guard prevent
  duplicate restarts. The agent reports the task result first and only then
  schedules the restart (`systemctl reboot`/`shutdown -r` detached with a delay
  on Linux/macOS, `shutdown /r /t` on Windows). Dashboard shows **Reboot
  endpoint** only on endpoints with a pending reboot, with a confirmation
  dialog, optional reason and **Reboot now** override; OpenAPI documents the
  route with examples.
- Scoped API tokens and OpenAPI document (roadmap T0.4): migration 0020 adds
  `api_tokens`; `POST/GET /api/v1/api-tokens` and
  `DELETE /api/v1/api-tokens/{id}` create, list and revoke `read-only` or
  `patch-operator` tokens with optional expiry (1-730 days or never), a
  SHA-256-only hash at rest, last-used timestamp/IP and audit rows on create,
  revoke and every use (`api_token.used`). The dashboard **Security & access**
  view has an API tokens card (create, copy once, revoke). Only super admins
  hold `api_tokens:*`.
- Generated OpenAPI 3.0.3 document served at `GET /api/v1/openapi.json` (public
  so client generators can fetch it). Routes mount from one spec table in
  `server/internal/httpapi/routes.go`; the document includes every route,
  permission, security scheme and request/response examples for the operator
  and agent flows. `docs/api.md` documents authentication, scopes, token
  management and curl examples.
- `/metrics` now requires `metrics:read` (held by `security_auditor` through
  migration 0020 and by `super_admin`), so a `read-only` API token can scrape
  Prometheus without the break-glass admin token.
- Agent self-update (roadmap T0.2): signed Ed25519 agent release manifest
  (`agent/cmd/sign-manifest`, served at
  `GET /api/v1/agents/releases/manifest`, shipped in releases and the Debian
  package), `POST /api/v1/nodes/{id}/agent-update` queueing an `UPDATE_AGENT`
  task with the matching signed entry (migration 0019), and an agent updater
  that verifies the signature, SHA-256 and staged `version` output, keeps
  `<executable>.bak`, swaps atomically and restarts systemd/launchd/Windows
  service, reporting the task before restart and confirming the new version on
  startup. Release workflow signs the manifest with the
  `OPENPATCH_RELEASE_SIGNING_KEY` secret; the embedded public key can be
  overridden with ldflags. Verified on a Debian 13 systemd container: push
  0.4.2-lab -> 0.4.3-lab, failed signature leaves the old binary running and
  reports failure; Android endpoints stay on the APK path.
- Agent sync protocol v2 (`POST /api/v1/agents/sync`, roadmap T0.5): one
  request per cycle carries presence, metadata and finished task results and
  returns newly claimed tasks; optional 25 s long-poll woken over Redis pub/sub
  (dispatch measured at 44 ms), gzip/deflate request bodies, 15 s deterministic
  `hash(node_id)` sync jitter, deterministic 10 min maintenance-window start
  offset, per-agent Redis token bucket with `Retry-After`, and automatic
  fallback to the legacy loop on 404/405 (long-poll disabled after 429/5xx).
  Legacy v1 endpoints remain for installed agents and Android builds.
- Presence fast path and batched writes (roadmap T0.6): Redis holds ephemeral
  presence with a TTL and flushes dirty nodes to PostgreSQL in bulk every 5 s;
  secret-to-node cache; async 8-worker result pool for sync v2; `ensureTasks`
  is throttled per node and short-circuits on an indexed EXISTS for idle
  endpoints; `OPENPATCH_SYNC_LONGPOLL`, `OPENPATCH_SYNC_JITTER`,
  `OPENPATCH_WINDOW_JITTER`, `OPENPATCH_PRESENCE_FLUSH`,
  `OPENPATCH_AGENT_RATE_LIMIT`, `OPENPATCH_AGENT_RATE_BURST` and
  `OPENPATCH_DB_MAX_CONNS` (default 40) settings.
- Load harness v2 coverage: `-protocol v2`, `-long-poll`, `-gzip`,
  `-dispatch-probe`, deterministic node-id jitter and protocol metadata in the
  JSON report; agent v2/gzip/fallback tests and a 0.4.1-vs-v2 comparison in
  `docs/benchmarks.md` (5,000 nodes: sync p50 3.3 ms / p95 22.4 ms / p99
  57.0 ms, 0 errors, server CPU max 59%, Postgres max 89%, 0 blocked locks,
  43.6 MB RSS).

### Changed

- Pipeline self-test UI demoted from a prominent card on every Missing patches
  tab to a collapsed **Pipeline diagnostics** row (expanded by default only for
  a newly enrolled endpoint with no patches or test history, hidden for
  Android). The fleet overview only shows the pipeline check card after a test
  has run, and the runbook/README/agent guide describe it as optional.
  Old self-test rows and cached scripts are now pruned (hourly and at startup)
  after `OPENPATCH_PIPELINE_TEST_RETENTION` (default `168h`), keeping the newest
  test per endpoint and the newest installed test for rollback.
- Documentation retires the shared `OPENPATCH_ADMIN_TOKEN` from daily operator
  use: sign in with an account or use a scoped API token; the admin token is
  documented as the break-glass credential. Dashboard connection errors refer
  to the credential rather than only the admin token.
- Agents now build with the real release version (`config.Version` injected
  from the Makefile/package/Docker version instead of the stale `0.2.0`), and
  heartbeat/sync report `arch` and `os_type` alongside `agent_version`.
- `/healthz` is now a dependency-free liveness probe (container health check);
  `/api/v1/health` remains the readiness check for PostgreSQL, Redis and cache.
- Legacy `/heartbeat` uses the Redis presence path when available and shares
  the per-agent rate limiter; all legacy agent endpoints are rate-limited.

### Fixed

- Client disconnects mid-request (long-poll cutoff, cancelled polls) return a
  quiet 499 instead of HTTP 500 plus an ERROR log line.
- `/healthz` no longer times out or returns 503 while the database is busy.

## [0.4.1] — 2026-12-15

### Added

- Synthetic fleet load generator (`loadtest/`) and the v0.4.1 capacity
  baseline in `docs/benchmarks.md` (roadmap T0.7): 200 / 1,000 / 5,000
  nodes on a 4 vCPU host, with latency percentiles, throughput, errors,
  Postgres CPU/locks and container memory; `make loadtest` and
  `scripts/benchmark-sampler.sh`; CI vets and tests the harness.
- Release trust rails (roadmap T0.1): a `release` workflow on `v*` tags builds
  the agents and both Debian packages, emits a CycloneDX SBOM, writes
  `SHA256SUMS`, signs it with Sigstore keyless (cosign OIDC), verifies the
  signature and publishes the GitHub release; CI now runs `govulncheck` over
  the server and agent (`build.yml`); `make sbom` and `make vulncheck` targets;
  `docs/releases.md` documents assets, verification and reproducibility,
  `docs/feeds.md` documents OSV/KEV/EPSS/Arch feed licenses.
- Upgraded `github.com/klauspost/compress` to v1.21.0 to fix reachable
  GO-2026-6865 (zstd panic on two-block frames) found by govulncheck.
- Phased roadmap and execution plan (`docs/roadmap.md`): market position and
  differentiated bets, trust rails (SBOM, govulncheck, signed releases, agent
  self-update), agent sync protocol v2 and presence fast path with load
  harness targets for 100-5,000+ nodes, transactional health-gated patching
  with automatic rollback, proof-carrying evidence bundles, Windows offline
  catalog, Linux mirror, macOS packaging, third-party app recipes, Android
  Device Owner mode, VA workflow (SLAs, accept-risk, auto-remediate),
  multi-tenant/SSO/scale work, and community/benchmark proof.
- Debian package build (`make deb`) containing the Go server with the embedded
  dashboard, SQL migrations, all six endpoint agents and a systemd unit. It
  creates a UTF-8 PostgreSQL database, Redis dependency and first
  administrator, so a test install needs no Docker.
- Unattended package mode for the Proxmox installer (`--package-file`,
  `--package-url`, `--sha256`, `--unattended`), with host-architecture template
  selection and a health wait.
- Proxmox package install verified on a live PVE 9.3.1 host and Debian 13
  container, including dashboard, database, Redis, administrator sign-in and
  service state.
- A community-scripts submission kit in `proxmox/community-scripts/`: a
  DevScripts `ct/openpatch.sh`, `install/openpatch-install.sh` and
  `json/openpatch.json`, plus the review and testing steps.
- arm64 Debian package build alongside amd64.
- Android APK delivery: uploading an `.apk` to Local patch cache with
  `os_type=android` creates a pending patch on every enrolled Android endpoint;
  approve/push and the agent hands it to PackageInstaller for on-device
  confirmation (`android_patches_created` in the upload response).
- Arch Linux vulnerability coverage from the Arch security advisories
  (`security.archlinux.org`), version-gated against installed pacman packages.
- CVSS v3 base scoring from OSV severity vectors, with Debian urgency fallback,
  so findings carry critical/high/medium/low instead of a flat "medium".

### Changed

- Android endpoints are labelled `hardening` instead of the amber `no root`
  warning, which is expected for an Android app; the console states that APK
  installs need on-device approval and OS updates are manual. README and
  android/README describe Android as inventory + hardening, not VA/patching.

### Fixed

- Android APK installs now launch the PackageInstaller confirmation, post a
  high-importance notification when Android blocks a background activity start,
  accept the exported result broadcast and reconcile self-update tasks after
  the agent restarts, so a completed install is reported as exit 0 instead of
  `Install status -1`.
- Vulnerability matching now only creates findings from version-aware sources:
  exact CPE vendor+product for imported advisories, exact package@version for
  OSV, Arch advisories per version; KEV rows are context only. Substring
  matching had produced 569 cross-vendor findings on a live fleet.
- OSV sync queries every package (1000-key batches) instead of 250, parses
  fixed versions for the installed Debian release, canonicalises
  `DEBIAN-CVE-*` ids to `CVE-*` so KEV/EPSS join, and applies the full EPSS
  file. Manual feed sync now returns 202 and runs in the background because it
  exceeds the HTTP write timeout.
- OSV ecosystem allowlist: Windows and macOS are not valid OSV ecosystems and
  made the whole batch fail; they are skipped and reported on the feed row.
- The package post-install step now defers service startup when the
  community-scripts helper installs with `SYSTEMD_OFFLINE=1`, so an
  unprivileged LXC install no longer fails its health wait.

## [0.4.0] — 2026-12-14

### Added

- Two-step sign-in with RFC 6238 TOTP for local and directory accounts:
  enrollment with a setup key, ten single-use recovery codes, a five-minute
  login challenge, replay protection and code-or-recovery-code verification.
  Secrets are sealed with `OPENPATCH_MASTER_KEY`; the shared admin token stays a
  break-glass credential.
- Signed outbound webhooks for `patch.failed` and `rollout.paused`, with
  HMAC-SHA256 signatures over the timestamp and body, two retries, a delivery
  log, a test button and sealed signing secrets.
- Native Android endpoint agent (Kotlin): enrollment, app and OS inventory,
  ten device hardening checks, foreground sync, boot restart, managed APK
  installs through PackageInstaller, a guided system updater and an optional
  device administrator.
- One-command Proxmox VE community installer plus a Debian/VM installer, with
  static IP support, generated dashboard administrator, update path and docs.
- Android added to the server OS model, node filters, deploy instructions and
  schema constraints.

### Changed

- Version 0.4.0.
- The Security view gains a two-step sign-in card; the dashboard gains an Alerts
  view and an Android install tab.

### Notes

- Android cannot install OS updates silently for a normal app. The agent reports
  the patch level and opens the system update screen; silent OS updates need
  Android Enterprise device-owner provisioning.
- The Proxmox installer is written for PVE 8/9 and Debian 12/13 but is not run
  by the project's automated checks, which cover the application build.

## [0.3.0] — 2026-12-14

### Added

- Live dashboard updates over authenticated server-sent events
  (`GET /api/v1/events`). Mutations refresh the snapshot in about a second and
  the slower poll remains as a fallback.
- Prometheus metrics at `/metrics`: request counters, a latency histogram,
  in-flight requests, fleet gauges, cache size, build version and database
  health. Protected by the existing admin/session authentication.
- Feature audit and roadmap in `docs/audit.md`, including the honest list of
  gaps and the suggested next work.
- Dependabot coverage for Go, npm, Cargo, Docker and Actions.
- CodeQL scanning for Go and the dashboard.
- Issue templates and a contributor guide.
- CI and license badges on the README.

### Changed

- One version package now feeds the health endpoint, the dashboard footer, the
  Makefile, the container build and the package manifests.
- The public health endpoint reports `unavailable` instead of raw database or
  cache error strings; details stay in the server log.
- The runtime image uses a supported Alpine 3.23 base.
- The README is a linear setup guide with expected output, a troubleshooting
  table and an explicit "what is not there yet" section.

### Fixed

- CI expected `target/debug/openpatch-check` while Cargo produced
  `openpatch-console`. The helper is `openpatch-check` again.
- The dashboard footer and the API disagreed about the version.
- Empty or failed event streams no longer cause repeated full-page requests:
  reconnects use a capped backoff and the snapshot refresh is debounced.

## [0.2.0] — 2026-12-11

### Added

- Browser-only console: the React dashboard is embedded in the Go server on
  port 3000.
- Canary-first enrollment, bulk ring moves, live rollout activity and an
  in-app runbook.
- Real AI copilot settings with a sealed key and a working connection test.
- Root service installers, privileged-agent reporting and directory discovery.

### Fixed

- Queued rollout tasks are retimed when a ring window or timezone changes.
- Maintenance-window cron is evaluated in the ring's own timezone.
- Windows and macOS inventory, update and hardening paths compile; live testing
  on those platforms remains pending.

## [0.1.0] — 2026-12-09

First public release: Go server and agent, PostgreSQL schema, local patch
cache, patch rings, CVE/KEV/EPSS assessment, air-gap bundles, GPO/SSH/WinRM
helpers and the React dashboard. MIT licensed.
