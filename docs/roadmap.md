# OpenPatch roadmap and execution plan

Last reviewed: 2026-12-15 · Companion to [audit.md](audit.md), which records
what works today and what is missing.

This is the working plan for turning OpenPatch from a solid self-hosted
platform into the best open-source, end-to-end patching and vulnerability
assessment product in its niche. It captures the competitive analysis, the
differentiated bets, and every approved feature, split into phases that can be
executed one pull request at a time.

## Principles (not negotiable)

- **MIT, fully open source.** No open-core paywall, no paid-only features.
  Revenue, if any, comes from support, hosted/managed deployments, training
  and appliances around the same code.
- **Self-hosted, LAN/air-gap first.** Everything must work with no internet.
  Any feature that only works online is incomplete.
- **Outbound-only agents.** No inbound listener on managed hosts. mTLS + one-use
  tokens stay the default enrollment path.
- **One server binary + embedded dashboard.** Postgres and Redis are the only
  infrastructure services. Keep the five-minute install.
- **No telemetry, no phone-home, no silent data leaving the building.** AI and
  analysis must have a deterministic local path.
- **Evidence over claims.** A work item is done only when verified on a real
  host or VM, with the command/ledger output recorded in the PR; docs/audit.md
  and CHANGELOG.md are updated in the same change.
- **Every feature is testable offline** in a scripted lab (disposable VM/LXC on
  the Proxmox host or a local VM) and covered by unit/integration tests.

## Status legend

- `[ ]` not started · `[~]` in progress · `[x]` merged and verified
- Effort: S ≤ 2 days · M 3-5 days · L 1-2 weeks · XL > 2 weeks

## Execution protocol

- One work item = one branch (`<area>/<slug>`) = one PR; squash merge, delete
  branch, keep `main` linear.
- Every PR: CI green (build, CodeQL, Android job when touched), docs updated,
  CHANGELOG entry under `[Unreleased]`, migration versioned if the schema
  changes.
- Before calling an item done: run it on the live deployment (CT132
  `openpatch-final` at http://192.168.1.235:3000) or a disposable lab container,
  and paste the proof (curl output, ledger row, `dpkg -s`, probe result) into the
  PR description.
- Never queue bulk/rebase/kernel upgrades on the PVE host (`townhall`); use
  CT139 (`openpatch-lab`) or a new disposable Debian 13 guest for patch tests.

## Competitive position and differentiated bets

Commercial patch/VM field: Action1 (cloud, free ≤ 200 endpoints, quote above),
ManageEngine Patch Manager Plus (on-prem from $245/yr for 50 computers, free
edition ≤ 25 endpoints), Patch My PC ($3.50-5/device/year, catalog moat of
4,000+ third-party apps for ConfigMgr/Intune), NinjaOne, Automox, Kasey VSA,
Tanium, Ivanti (per-endpoint subscriptions, enterprise breadth), Microsoft
Intune + Autopatch (bundled with M365), PDQ. Vulnerability management: Tenable,
Qualys, Rapid7 (network + authenticated scans, benchmarks, exception workflows,
compliance reporting). Open source adjacent: Wazuh (GPLv2/AGPLv3, SIEM + agent
VA + SCA, no patching), osquery/Fleet (visibility, not patching), Uyuni/SUSE
Manager, Foreman+Katello, Rudder (Linux config/patch lifecycle), Ansible AWX,
GLPI/OCS, Greenbone/OpenVAS, Trivy/Grype.

Nobody in open source combines OS patch lifecycle (rings, windows, failure
budget, ledger, rollback) + local cache + air-gap bundles + KEV/EPSS-aware VA +
mTLS outbound agents + Android in one small self-hosted binary. That gap is the
position. Do not chase catalog breadth (Patch My PC), SIEM/EDR (Wazuh), or
Windows-only positioning against Intune; integrate instead.

Differentiated bets to build first (each is hard for cloud-first and
Windows-centric vendors to copy):

1. **Transactional, health-gated patching** — snapshot/checkpoint before
   change, post-install health probes, automatic rollback when a probe fails or
   the failure budget trips, one-click restore. "A bad patch cannot take down
   the fleet unattended."
2. **Proof-carrying patching** — a signed evidence bundle per task (versions,
   artifact hash, exit code, probe results, audit chain) that a third party can
   verify offline without trusting the server.
3. **Air-gap parity as a guarantee** — every feature passes a disconnected
   test: Windows offline catalog, Linux repo mirror, bundled OSV/KEV/EPSS
   snapshot, signed air-gap bundles.
4. **Android Device Owner mode** — silent APK updates, kiosk/policy
   enforcement, self-updating agent on phones and TVs; no OSS competitor covers
   Android at all.
5. **Radical simplicity** — one binary, one Proxmox command, five-minute start,
   agent footprint measured and published.
6. **Deterministic local AI** — recommendations cite package, CVE and exit
   code; works with Ollama with no data leaving the site.

Proof metrics to publish on a benchmark page with reproducible scripts:
time from feed update to patched KEV endpoint, patch pipeline success rate,
auto-rollback rate on a 200-node lab fleet, agent RAM/CPU footprint, percentage
of features passing the disconnected test, time to first managed patch from a
bare Proxmox host, restore time after a simulated bad patch.

## Phase 0 — Trust rails and real-host truth (first)

Goal: every later feature can be shipped safely to already-enrolled endpoints,
and the cross-platform claims are true.

- [x] **T0.1 Release trust** (S)
  - Add `govulncheck` job to CI for the Go server and agent.
  - Emit a CycloneDX SBOM per release (server, agents, web deps) and attach it
    to the GitHub release with `SHA256SUMS`.
  - Sign release artifacts and `SHA256SUMS` (cosign with GitHub OIDC or
    minisign key documented in SECURITY.md).
  - Document data-feed licenses (OSV, CISA KEV, EPSS, NVD) in `docs/` and
    keep the build reproducible (`-trimpath`, pinned toolchains).
  - Verify: release workflow produces artifacts + `SHA256SUMS.sigstore.json` +
    SBOM; `cosign verify-blob` succeeds; CI job green.
  - Done 2026-12-15 in v0.4.1: release workflow built 11 assets (6 agents, 2
    debs, SBOM, SHA256SUMS, sigstore bundle); `sha256sum -c SHA256SUMS` all OK;
    `cosign verify-blob` printed "Verified OK" for the pinned release workflow
    identity; govulncheck CI job green with Go 1.27.5; klauspost/compress
    upgraded to v1.21.0 for GO-2026-6865.

- [x] **T0.2 Agent self-update** (M)
  - Heartbeat already sends `agent_version`; add `arch` and `os` if missing.
  - Server publishes a signed agent release manifest (version, os, arch, url,
    sha256, signature). New task kind `UPDATE_AGENT` with the manifest entry.
  - Agent downloads to a temp file, verifies sha256 and signature against the
    embedded release public key, swaps atomically, restarts the service
    (systemd unit on Linux, launchd on macOS, Windows service via a helper),
    keeps the old binary as fallback, reports new version on next heartbeat.
  - Windows/macOS restart paths must be exercised in T0.3 before claiming
    support.
  - Verify: push `UPDATE_AGENT` to CT139 (Linux) and the enrolled phone APK
    path stays separate; heartbeat shows new version; failed signature leaves
    the old binary running and reports failure.
  - Done 2026-12-15: `agent/internal/selfupdate` verifies an Ed25519-signed
    manifest entry (embedded `PublicKeyBase64`, overridable with ldflags),
    downloads with the server client, checks SHA-256/size, runs the staged
    binary's `version` command, keeps `<exe>.bak`, swaps atomically and
    restarts systemd/launchd/Windows service; `UPDATE_AGENT` task payload
    carries the manifest entry; server endpoints
    `GET /api/v1/agents/releases/manifest` and
    `POST /api/v1/nodes/{id}/agent-update`; release workflow signs the
    manifest with `OPENPATCH_RELEASE_SIGNING_KEY`, Debian package ships it, and
    Makefile/package/Docker builds inject the real agent version. Verified in a
    Debian 13 systemd container on dev-vps: 0.4.2-lab -> 0.4.3-lab via API
    push, service active, `.bak` kept, next start logged
    `self-update to 0.4.3-lab confirmed`, server node reported `0.4.3-lab`;
    tampered manifest entry failed the task (`release signature does not match
    the embedded release public key`) with the binary hash unchanged and the
    agent still running; a supervised local agent repeated both paths. Android
    nodes are rejected with `409 unsupported_platform` (no manifest asset).
    CT139 itself was not touched to respect the PVE ask-first rule; repeat the
    same API push there when cluster access is approved. Windows/macOS restart
    helpers are implemented but remain unverified until T0.3.

- [ ] **T0.3 Real-host verification: Windows and macOS** (L)
  - Create a Windows 11 VM (PVE or workstation) and a macOS host/VM.
  - Enroll both, inventory, install a safe OS update through rings, verify
    ledger exit 0 and package/KB state from inside the guest; exercise rollback
    where the platform supports it.
  - Fix whatever breaks (agent paths, installer, service account, paths with
    spaces, TLS trust for the internal CA).
  - Update `docs/audit.md` and README claims only after this passes.

- [x] **T0.4 Scoped API tokens and OpenAPI** (M)
  - API tokens with role scope (`read-only`, `patch-operator`), optional expiry,
    revocation, last-used timestamp; audit log entry on use.
  - Generate an OpenAPI 3 document from the router and serve it at
    `/api/v1/openapi.json`; link from docs and add request/response examples for
    the agent and operator flows.
  - Retire the shared admin token from daily operator use in docs.
  - Done 2026-12-15: migration 0020 adds `api_tokens` (SHA-256 hash only,
    prefix, scope, created_by, expires_at, revoked_at/by, last_used_at/ip) and
    grants `metrics:read` to `security_auditor`; `POST/GET
    /api/v1/api-tokens` and `DELETE /api/v1/api-tokens/{id}` require
    `api_tokens:*` (super_admin only); the resolver authenticates `op_api_`
    tokens, records `last_used_at/ip` and writes an `api_token.used` audit row
    (actor `api_token:<prefix>`, method/path/scope metadata). The dashboard
    Security & access screen has an API tokens card (create, copy once,
    revoke); docs/api.md documents auth, scopes, the operator and agent flows,
    and the README/SECURITY/deployment/directory/web-console/endpoints guides
    now treat `OPENPATCH_ADMIN_TOKEN` as break-glass only. Routes mount from
    one spec table in `server/internal/httpapi/routes.go`; OpenAPI 3.0.3 at
    `GET /api/v1/openapi.json` (public) reports 86 paths / 97 operations with
    permission, security scheme and request/response examples, and a unit test
    asserts every route and path parameter is documented. Verified on the
    Docker stack (PostgreSQL 18 + Redis 7 + server 0.4.1): read-only token read
    `/nodes` and scraped `/metrics` (200) but got 403 on patch and token
    routes; patch-operator token was allowed to the patch action (404 unknown
    node, not 403) and got 403 on `/users` and API-token routes; revocation and
    forced expiry both returned 401; `last_used_at/ip` populated; audit rows
    `api_token.created` ×2, `api_token.used` with method/path metadata and
    `api_token.revoked` present; dashboard card rendered with the live stack.

- [x] **T0.5 Agent sync protocol v2** (M)
  - Replace separate heartbeat + task-poll + config requests with one
    `POST /api/v1/agents/sync` per interval: agent sends presence, version,
    arch and queued task results; server replies with tasks, config and agent
    release info. Backwards compatible with v1 endpoints during rollout.
  - Per-node deterministic jitter (hash(node_id)) on intervals and on
    maintenance-window starts so a fleet does not stampede at boot or 02:00.
  - Optional long-poll: server holds the sync connection up to 25 s and returns
    immediately when a task is enqueued (Redis pub/sub wakeup), so task
    dispatch is near-instant without shortening the poll interval. Fall back to
    plain polling after 429/5xx.
  - Request gzip/deflate support alongside the current JSON both ways; 429 with
    `Retry-After` on limit and explicit per-agent token bucket in Redis.
  - Verify: synthetic fleet of 200 agents shows one sync per 60 s ± jitter and
    task dispatch under 1 s via long-poll.
  - Done 2026-12-15: `POST /api/v1/agents/sync` merges presence, metadata,
    queued results and newly claimed tasks; Redis pub/sub wakeup drives the
    25 s long-poll; gzip/deflate request bodies; per-agent token bucket in
    Redis; 15 s deterministic jitter plus 10 min deterministic window-start
    offset; agent boot jitter and v1 fallback on 404/405 (long-poll off after
    429/5xx). Verified with 200 agents at 60 s interval (401 syncs in 140 s,
    ~2.0 per agent, 0 errors) and pipeline-test dispatch in 44 ms; 5,000-agent
    matrix in docs/benchmarks.md shows sync p50 3.3 ms / p95 22.4 ms / p99
    57.0 ms with 0 errors. Legacy v1 endpoints remain and passed a 20-agent
    smoke run.

- [x] **T0.6 Presence fast path and batched writes** (M)
  - Keep ephemeral presence (`online`, last_seen) in Redis with TTL; flush to
    Postgres `nodes.last_seen` in bulk once per 5-15 s with unnest-batched
    UPDATEs instead of one row write per heartbeat. Queries tolerate bounded
    lag (stale threshold is minutes, not seconds).
  - Buffer task-result handling: one transaction per result, but heavy derived
    work (patch status, ring counters, findings reconcile, SSE publish) runs in
    a worker pool, never inline in the HTTP handler; heartbeat handler does no
    joins and no writes to hot tables other than the bulk presence flush.
  - Per-route and per-token limits in Redis so one misbehaving endpoint cannot
    starve a fleet; audit-log and node-presence counters are metrics, not
    per-request `count(*)`.
  - Treat request-context cancellation as a quiet client cancel (499/aborted)
    instead of HTTP 500 + ERROR log: the 5,000-node baseline showed thousands
    of such 500s when clients disconnected mid-cycle.
  - Make `/healthz` independent of slow database paths and fast under load;
    two probes hit the 2 s timeout and returned 503 during a 5k synchronized
    cycle in the baseline.
  - Verify: Postgres TPS and p99 sync latency under a 5,000-agent synthetic
    run; heartbeat path writes zero new rows per request.
  - Done 2026-12-15: Redis presence (`openpatch:presence:<node>`, 15 m TTL +
    dirty set) flushed every 5 s in bulk `UPDATE ... FROM unnest(...)` batches
    of up to 1,000; secret→node cache; async 8-worker/4,096-queue result pool
    for sync v2; per-agent Redis token buckets on sync, heartbeat, inventory,
    task poll and result endpoints (existing login limiter unchanged);
    cancellation answers 499 with no ERROR log; `/healthz` is liveness-only.
    Verified in docs/benchmarks.md: 5,000-node steady window server CPU avg
    27.6% / max 59.1%, Postgres avg 20.0% / max 89.2%, 0 blocked locks, server
    RSS 31-44 MB, sync p99 57.0 ms, 0 errors, 0 ERROR log lines; 259 `/healthz`
    probes during a synchronized 1,000-node burst all 200 (p95 9.6 ms, max
    46.8 ms). Note: the legacy v1 heartbeat handler still returns the pending
    patch count for old agents; the v2 sync path has no pending-count query and
    no PostgreSQL write per request.

Exit criteria for Phase 0: signed releases + SBOM in CI, self-update proven on
Linux (and paths verified on Windows/macOS), Windows and macOS agents verified
on real hosts, scoped tokens and OpenAPI published, sync v2 and presence fast
path proven against a synthetic fleet.

## Scale and throughput architecture (100 -> 5,000 -> 50,000 nodes)

Math first. With sync every 60 s, 5,000 nodes is ~83 requests/s; 50,000 nodes
is ~833 req/s. Each sync is tiny JSON (a few KB). Inventory every 6 h is ~0.23
per second at 5,000 nodes, and gzip makes each payload tens of KB. A single Go
server + Postgres handles those rates comfortably if three rules hold: no
per-heartbeat row writes, no heavy joins per request, and all expensive work
(VA matching, rollouts, feeds, notifications, reports) is done by bounded
worker pools or Redis Streams consumers, not in request handlers.

How Wazuh does it, and what not to copy. Wazuh agents push events over a
persistent TCP connection to a manager; the manager runs analysis/decoders and
bulk-indexes alerts into OpenSearch. Scale comes from a manager cluster (agents
configure multiple managers) plus OpenSearch shards, at the cost of a heavy
JVM/Java-family indexer fleet and log-volume-driven storage. OpenPatch stores
relational state, not event streams, so copying OpenSearch would be slower and
heavier than what we have. We take the good ideas and skip the indexer:
- persistent/push-friendly agent connection (long-poll sync, near-instant
  task dispatch, no fixed 30-60 s latency), like Wazuh's push channel but
  stateless HTTP so it passes proxies and needs no inbound port;
- buffered, batched writes (bulk presence flush, multi-row inserts, COPY for
  findings) the way Wazuh bulk-indexes;
- horizontal managers behind a load balancer with leader election, rather than
  a bigger machine;
- dedicated worker processes/roles for heavy pipelines.

Our faster/different design:
- Redis owns hot ephemeral state (presence, token buckets, task wakeups, feed
  and VA dedupe cache). Postgres owns durable state and is written in batches.
- Inventory deltas: agent hashes its package/checks data; sends full inventory
  only on change (hourly max) and a compact diff otherwise. Server dedupes OSV
  lookups across the fleet by `package@version` so 5,000 identical Debian hosts
  cost one lookup, not 5,000.
- Partitioned tables: `node_vulnerabilities`, `agent_tasks`, `audit_logs`,
  evidence records partitioned by month; indexes on `(node_id,status)` and
  `(ring_id,status)`; no dashboard query scans whole partitions.
- Materialized dashboard views refreshed on a timer or SSE invalidation, cached
  in Redis for a few seconds; the dashboard never triggers fleet-wide `count(*)`.
- Keep one binary but allow roles via flags/env (`--worker=va,feeds,dispatch`)
  so CPU-heavy sync work and feed/VA workers scale independently; any number of
  API replicas can run behind a load balancer with Redis leader locks for
  singletons (feed sync, scheduler).
- Durable queue on Redis Streams with consumer groups and idempotent claiming,
  so a server restart mid-rollout loses nothing.
- Capacity targets to publish from the load harness: 5,000 nodes on 4 vCPU / 8
  GB; 20,000-50,000 nodes with separate worker replicas, Postgres read replica
  and tuning; p99 sync < 150 ms, DB writes < 50/s steady state at 5,000 nodes.

## Phase 0 follow-ups for scale

- [x] **T0.7 Synthetic fleet load harness** (M)
  - Go/vegeta-style generator that spawns N fake agents (real enroll, sync,
    inventory gz, result reporting) against a disposable server; reports p50/
    p99 latency, RPS, Postgres TPS/locks, memory and CPU.
  - Baseline today vs after T0.5/T0.6; publish in `docs/benchmarks.md`; run at
    200, 1,000 and 5,000 nodes in CI-nightly or on demand.
  - Done 2026-12-15: `loadtest/` Go harness (stdlib only), `make loadtest`,
    `scripts/benchmark-sampler.sh`, CI vet/test step, and the v0.4.1 baseline
    in `docs/benchmarks.md`. On a 4 vCPU dev host: 200/1,000/5,000 nodes
    enrolled in 8 / 34 / 161 s; steady RPS 11.7 / 58.3 / 291; heartbeat p50
    156 ms / 1.28 s / 6.64 s; Postgres peaked at ~510% CPU (3-5 cores) with
    max 7 blocked locks; 19 transport resets out of 40,050 requests at 5,000
    nodes; two `/healthz` 503s. Targets for T0.5/T0.6 are in the doc.



## Phase 1 — Transactional, health-gated patching (Linux first)

Goal: the signature capability. Ship it on Linux where the lab can prove it,
then extend to Windows VSS and macOS APFS in Phase 3.

- [ ] **T1.1 Data model and policy** (M)
  - Migration: `node_snapshots` (id, node_id, kind, reference, size_bytes,
    status, created_at, expires_at), `patch_transactions` (id, task_id,
    node_id, snapshot_id, phase, outcome, rollback_reason, started_at,
    finished_at), `health_probes` (id, scope node/ring/global, name, kind,
    target, expected, timeout_s, retries, enabled) or equivalent JSON policy on
    ring/node.
  - Ring policy fields: `transactional` (bool), `auto_rollback` (bool), probe
    policy reference. API + dashboard controls on the rings screen.
  - Existing pipeline self-test remains the safe probe path.

- [ ] **T1.2 Agent snapshot providers** (L)
  - Go interfaces: `Snapshotter { Create() (ref, error); Restore(ref) error; Delete(ref) error }`.
  - Linux providers: BTRFS subvolume snapshot, ZFS snapshot, LVM thin snapshot,
    and an APT/package-level checkpoint fallback (record installed versions and
    keep the .deb cache so `apt-get install pkg=version` can restore).
  - Report provider availability in inventory; fail closed (refuse
    transactional task) if no provider and policy requires one.
  - Retention/cleanup policy driven by server-side expiry.

- [ ] **T1.3 Health probes** (M)
  - Probe kinds: `systemd-active`, `tcp-port`, `http-get` (expect status/body
    substring), `command` (exit code, timeout), `process-alive`.
  - Run after install before marking the task succeeded; retries with delay to
    survive service restarts. Record each probe result in the task ledger
    (name, target, pass/fail, latency, output snippet).
  - Never accept arbitrary remote shell text from the network without the
    operator's role allowed `patches:write`; probes are configured by operators
    and stored in the DB with audit entries.

- [ ] **T1.4 Automatic rollback orchestration** (L)
  - Agent-side transaction flow for `INSTALL_PATCH` when ring policy is
    transactional: Create snapshot/checkpoint -> install -> probes -> on probe
    failure or nonzero exit, restore snapshot/checkpoint and report
    `rolled_back` with both outputs.
  - Server: current task becomes `rolled_back`; ring failure budget counts it;
    ledger/evidence shows install output, probe output and rollback output.
  - Manual `restore` action from the node drawer (creates a RESTORE task,
    records who/why in audit log). Limit to one active restore per node.

- [ ] **T1.5 Lab proof** (S)
  - Disposable Debian 13 guest on the PVE host (or a VM with block storage);
    install a real package with a deliberately failing probe (e.g. stop a test
    service), verify automatic rollback restores the package version and the
    service, and paste the ledger row into the PR.
  - Add `scripts/lab-transactional-patch.sh` that repeats the proof.

Exit criteria: a real Linux endpoint rolls back automatically after a failed
health probe, the ledger and dashboard show install/probe/rollback output, and
the lab script is reproducible.

## Phase 2 — Proof-carrying patching and operator workflows

Goal: evidence a third party can verify, and the day-to-day operator loop.

- [ ] **T2.1 Evidence record per task** (M)
  - Store a signed evidence document for every task: node identity, task and
    patch ids, actor, timestamps, pre/post package versions, artifact SHA-256,
    exit code, output digest, probe results, rollback outcome, previous
    audit-log hash entry.
  - Signature with a server Ed25519 key (separate from mTLS CA key), public key
    published at `/api/v1/pki/evidence.pem`.

- [ ] **T2.2 Offline verifier** (S)
  - `openpatch-verify` CLI (and repo script) that checks an evidence bundle's
    signature and internal hash chain without contacting the server.

- [ ] **T2.3 Export and scheduled report delivery** (M)
  - JSON and print-to-PDF evidence pack per node/task/date range from the UI
    and API; scheduled email/webhook delivery of patch and vulnerability
    summaries; retention policy for evidence and audit rows.

- [ ] **T2.4 Integration events** (M)
  - Notification channels beyond webhooks: SMTP email, Slack and Microsoft
    Teams templates, PagerDuty-compatible payload; event catalog including
    `patch.failed`, `rollout.paused`, `new_kev_finding`,
    `certificate.expiring`, `cache.pressure`, `backup.failed`, `probe.failed`.
    Signed HMAC headers on every event, retries and delivery log preserved.
  - Jira/GLPI/ServiceNow ticket creation as a channel or export action.

- [ ] **T2.5 Vulnerability workflow** (M)
  - SLA policy per severity, "accept risk" with expiry, justification and
    approval (audited), auto-remediate rules (auto-approve and push for KEV or
    EPSS above threshold, restricted to configured rings), and a one-click
    "remediate" action on a finding that maps to the fixing package version.

Exit criteria: export and verify an evidence bundle offline; failed probe
triggers a signed alert to Slack/email; a KEV finding auto-creates an approved
push under policy; accept-risk expires back into open state.

## Phase 3 — Air-gap parity and cross-platform breadth

- [ ] **T3.1 Windows offline updates** (L)
  - Server worker downloads/refreshes `wsusscn2.cab`; cache stores `.msu`/`.cab`
    with checksums; Windows agent scans offline via `AddScanPackageService`
    (ICertifiedUpdate / WUApi) and installs through `wusa.exe`/DISM.
  - Operator-visible warning when the catalog is older than the cache; proof on
    a disconnected Windows 11 VM.

- [ ] **T3.2 Linux repository mirroring** (XL)
  - Selective APT/RPM metadata mirror on the server with dependency closure
    (download-only chroot/container resolver), served through the local cache
    and mTLS; agent points package manager at server when configured.
  - Proof: isolated Debian 13 guest updates without internet.

- [ ] **T3.3 macOS packaging** (L)
  - `.pkg`/`.dmg` cache flow, Installomator recipes imported as package
    recipes, `softwareupdate` verified, exported PPPC profile, signed and
    notarized agent installer.

- [ ] **T3.4 Third-party application patching** (L)
  - Windows: `winget` manifest sync and silent install, MSI/MSIX custom
    packages with recipes, operator-uploaded installers with checksum and
    version detection.
  - macOS: Homebrew formula/cask version tracking and upgrades via recipes.
  - Linux: vendor repos + operator recipes; no giant curated catalog — build the
    recipe format, ship a small first-party set, let the community contribute.

- [ ] **T3.5 Reboot orchestration** (M)
  - Reboot request task with user deferral dialog/notification (Windows and
    Linux desktop, macOS), per-ring reboot policy (`prompt_user_deferrable`,
    `auto_if_required`, `never`), maintenance-window awareness, pending-reboot
    state already reported.
  - Progress (Unreleased): operator-requested `REBOOT` task implemented —
    button shown only when the endpoint reports `pending_reboot` (hidden on
    Android), ring `reboot_policy` and maintenance windows enforced, **Reboot
    now** override, optional reason, audit row, single active task with a
    10-minute post-success guard; agent reports the result before scheduling a
    delayed restart on Linux, macOS and Windows. Desktop deferral dialogs,
    automatic reboots and bulk reboot remain.

- [ ] **T3.6 Disconnected contract test** (M)
  - Scripted lab run with network namespace/firewall blocking internet: enroll,
    inventory, patch, scan VA, export evidence; assert all pass. Publish the
    percentage of features covered.

Exit criteria: Windows offline scan + cached .msu install works disconnected;
Linux isolated host updates from the mirror; reboot deferral shown on a real
desktop; third-party recipes install and detect versions; disconnected lab test
green.

## Phase 4 — Vulnerability assessment depth and coverage

- [ ] **T4.1 Feed coverage** (M)
  - Windows KB-to-CVE mapping (MSRC/CVRF/vendor data) to match installed KBs and
    remaining updates; Homebrew/winget package vulnerability lookups; NVD/CVE
    fallback for packages OSV does not cover; document feed licenses and refresh
    cadence.

- [ ] **T4.2 SBOM and containers** (L)
  - CycloneDX/SPDX SBOM per node, exportable and diffable; container endpoint
    type scanning image layers against OSV/Trivy DB (verify third-party
    licenses first); scan summary in dashboard and findings linked to upgrades.

- [ ] **T4.3 Risk context** (M)
  - Asset criticality, exposure tags (internet-facing), business groups, risk
    score combining CVSS, KEV, EPSS, exposure and asset criticality; sortable
    and exportable.

- [ ] **T4.4 Compliance packs** (L)
  - CIS profiles as data packs (Linux + Windows), STIG-style checks where
    feasible, compliance evidence reports (patch SLAs, hardening, exceptions)
    for PDF/JSON export.

- [ ] **T4.5 Network discovery and agentless scan** (L)
  - nmap-based sweep for unmanaged hosts, optional authenticated SSH/WinRM scan
    with sealed credentials and audit entries; discovered devices listed as
    unmanaged with an install-agent action.

- [ ] **T4.6 More OS coverage** (S)
  - Confirm OSV package mapping for remaining distros; handle unfixed CVEs with
    explicit state; improve EPSS joins for DEBIAN-CVE ids.

Exit criteria: a Windows endpoint shows KB-based findings and a container image
scan produces findings with a fixing upgrade; risk score reflects KEV/EPSS/
exposure; compliance pack exports for an audited node.

## Phase 5 — Android Device Owner and mobile management

- [ ] **T5.1 Device Owner provisioning** (M)
  - Document and script QR provisioning and `adb shell dpm set-device-owner`
    for test devices; detect device-owner state in the agent and inventory.

- [ ] **T5.2 Silent managed installs and self-update** (M)
  - As Device Owner, install/update APKs without the on-device confirmation
    (`USER_ACTION_NOT_REQUIRED` session intent or equivalent), keep the
    notification confirmation path for non-DO devices. Agent self-update via
    `UPDATE_AGENT` task on Android.
  - Verify on the phone and the MiTV.

- [ ] **T5.3 Policies and hardening actions** (L)
  - Password/lock policy, kiosk mode, disable camera/ADB (opt-in per device),
    policy compliance checks; surface in dashboard with explicit opt-in and
    reversibility. Remote lock/wipe wired behind the existing device-admin
    grant as an opt-in task kind.

- [ ] **T5.4 Android VA** (M)
  - Map installed package versions against OSV's Android/ecosystem data where
    available (or maintain a small advisory mapping); report unsupported
    coverage honestly.

Exit criteria: a Device Owner phone receives a silent APK update with ledger
exit 0; kiosk/policy toggles verified; TV/phone non-DO path unchanged.

## Phase 6 — Platform, ecosystem, scale

- [ ] **T6.1 Identity** (M)
  - OIDC/SAML SSO (authorization code + PKCE), service accounts, SCIM optional;
    keep local + LDAP + TOTP working.

- [ ] **T6.2 Durability and HA** (L)
  - Durable job queue on Redis Streams, worker pool, idempotent task claiming,
    multi-instance-safe sessions/rate limits, backup scheduler in UI, HA and
    restore docs.

- [ ] **T6.3 Scale** (L)
  - Streaming inventory diffs, dashboard pagination/virtualized tables beyond
    500, load-test harness at 5,000 endpoints / 50,000 findings (see "Scale and
    throughput architecture" above and T0.7), table partitioning and indexes,
    read replica support, worker roles (`--worker=`) and Redis Streams
    consumers, dashboard caching, results published in `docs/benchmarks.md`.

- [ ] **T6.4 Extensibility** (M)
  - Signed agent plugin/script framework with scoped execution and a community
    check library; event catalog docs; Terraform provider; Ansible collection;
    public OpenAPI SDK generation.

- [ ] **T6.5 Multi-tenant / MSP mode** (XL)
  - Tenant scoping across nodes, rings, users, reports and API keys; per-tenant
    branding/reports; documented isolation model.

- [ ] **T6.6 Notifications and integrations breadth** (M)
  - Full event catalog with email/Slack/Teams/PagerDuty/ITSM receivers, digest
    scheduling, per-tenant channels.

Exit criteria: SSO login with a real OIDC provider; server restart during a
rollout loses no tasks (Redis Streams); 5,000-node synthetic load reported;
plugin check installed and executed; two tenants isolated in one deployment.

## Phase 7 — Proof, community, distribution (continuous)

- [ ] **T7.1 Benchmark and proof page** (M)
  - Implement metrics above in a repeatable lab harness and publish results with
    methodology and scripts (`docs/benchmarks.md`), updated each minor release.

- [ ] **T7.2 Community and docs** (continuous)
  - Five-minute Proxmox/LXC demo script that creates server + disposable
    endpoints; demo GIFs/screenshots; monthly release cadence; "good first
    issue" labels for checks and recipes; submit to Proxmox community-scripts,
    awesome-selfhosted/awesome-sysadmin lists, self-hosted communities.

- [ ] **T7.3 Trust program** (continuous)
  - Threat model, SECURITY.md disclosure process, signed releases + SBOM
    badge, feed licensing notes, dependency/governance docs, external audit when
    the project can fund it.

- [ ] **T7.4 Sustainability** (late)
  - Paid support/hosting/training/appliance offerings around the MIT codebase
    without gating features; public roadmap and release notes.

## Product expansion backlog (approved 2026-12-15)

This backlog translates the platform/competitor review into shippable vertical
slices. Each slice is one branch + one PR, merged before the next starts; a
slice is done only when backend, UI, OpenAPI, tests, docs and (where relevant)
agent/package changes ship together and the live/disposable proof is recorded.

### P0 — Planning and acceptance criteria (this PR)

- Keep this backlog and `docs/audit.md` truthful; no code.
- Exit: priorities and first slice confirmed by the owner.

### P1 — BFSI audit-ready + host power adapters

1. **Host power adapter interface + Proxmox v1** (M) — **Done in 0.4.3**
   - Generic server-side adapter interface (`RebootGuest(ctx, target)`) with a
     provider registry; credentials never enter agents.
   - Proxmox settings: base URL, API token id + sealed secret, optional CA PEM /
     explicit TLS-insecure flag; test connection; discovery maps enrolled nodes
     to `(host_node, guest_type, vmid)` by MAC address (LXC `net0` / QEMU
     `net0` MAC), with operator-visible links; encrypted at rest.
   - Operator action `POST /api/v1/nodes/{id}/host-reboot` for container nodes:
     requires `pending_reboot`, ring `reboot_policy != never`, an explicit
     confirmation/reason, records audit `node.host_reboot_requested` with
     provider/vmid/host node and the Proxmox task UPID; rejects unmapped nodes
     with a clear code. UI replaces the LXC restart hint with **Restart via
     Proxmox** only when the integration is configured and the node is mapped.
   - Adapters/credentials stay server-side; no credentials in agent config.
   - Exit: disposable stack + live CT132 proof: mapped LXC reboots via Proxmox
     API (or a disposable test guest), audit row and UPID verified; unmapped
     node rejected 409; API/UI show mapping status.
   - Done: migration 0024 + `server/internal/hypervisor` Proxmox client
     (`PVEAPIToken=` auth, test, guest/MAC discovery, LXC/QEMU reboot),
     integration/host-reboot API/UI/OpenAPI, audit `node.host_reboot_requested`
     with UPID; disposable fake-Proxmox proof passed; live proof mapped 8/8
     endpoints on townhall, restarted disposable CT139 (`openpatch-lab`) with
     UPID `vzreboot:139`, uptime reset, node reconnected and cleared
     `pending_reboot`; least-privilege Proxmox user/token `openpatch@pve` with
     `PVEAuditor` on `/` and `VM.Audit`+`VM.PowerMgmt` on `/vms/139`.
2. **Reboot completion evidence** (S) — **Done in 0.4.4**
   - Persist previous/current kernel and boot id; record `rebooted_at` and
     close the pending-reboot loop; surface in node timeline/exports.
   - Done: migration 0025, Linux boot identity in inventory, boot-change
     detection + `node.reboot_completed` audit, endpoint drawer banner, CSV
     report columns; live proof on disposable LXC after deploy.
3. **Evidence pack v1** (M) — **Done in 0.4.5**
   - Signed exportable JSON + printable/PDF report: patch ledger, reboot proof,
     CVE/KEV/EPSS posture, hardening results, audit chain excerpt; deterministic
     offline verification command and retention controls; framework mapping
     starts with existing fields for RBI CSF / ISO 27001 / PCI DSS.
   - Done: migration 0026 (`evidence_packs`), Ed25519 signer, signed envelope +
     offline `cmd/verify-evidence`, printable HTML report, hourly retention
     prune (default 365 days), endpoint drawer **Evidence** tab, audit
     `evidence_pack.generated`/`downloaded`; mappings for RBI CSF, ISO/IEC
     27001:2022 Annex A and PCI DSS v4.0 with explicit non-certification
     disclaimer; before/after patch ledger and pending/completed reboot proof;
     change-management sections reserved and populated from audit metadata;
     four-eyes gating + Jira/ServiceNow ticket fields implemented in 0.4.7
     (P1.4). Live proof on CT139 after deploy.
4. **Four-eyes approval workflow** (M) — **Done in 0.4.7**
   - Per-ring `require_second_approval` and `require_change_ticket` flags
     (migration 0028) gate patch pushes, endpoint reboots and Proxmox host
     restarts. Gated actions create pending approval requests with stored
     arguments; a different operator approves/rejects (self-approval returns
     409, enforced server-side). Change tickets accept a Jira/ServiceNow key or
     URL and are required when policy asks. Approvals queue UI, approve/reject
     execute endpoints, audit `approval.requested/approved/rejected/executed/
     failed/self_approval_blocked` and `change_ticket.linked`, and evidence
     pack `change_management` links approval identities and tickets. Live proof
     via disposable/live API flow.

### P2 — Windows and third-party parity

5. **Windows agent + installer hardening** (L)
   - MSI/MSIX packaging, service recovery, Windows Update/WSUS depth, AD/OU
     targeting, reboot semantics; verified on a real Windows 11/Server VM
     (closes roadmap T0.3 Windows half).
6. **Third-party application patching catalogue v1** (L) — **Done in 0.4.8**
   - Migration 0029 adds `app_catalogue`, `app_releases` and
     `available_patches.app_key/recipe`; 29 seeded definitions (browsers, Java
     runtimes, archive/PDF, office, media, remote, collaboration, developer)
     ship metadata/detection names only. Operators upload vendor installers to
     `patch_cache` (computed SHA-256) and publish app/platform/version releases
     with silent args, uninstall args and rollback mode `script|msi|none`.
   - Ed25519-signed manifest (`server/internal/catalogue`, persistent
     `catalogue-signing.key`), `/api/v1/app-catalogue` list/apps/releases/sync/
     manifest/signing-key routes, `apps:read`/`apps:write` permissions.
     Release publishing and inventory sync create pending third-party patches
     for installed apps whose version differs; they follow normal approve,
     cache, push, ring-window and four-eyes/change-ticket controls.
   - Agent executes cached artifacts using recipe argv arrays: Linux
     `.sh/.deb/.rpm/.apk`, Windows `.msi/.ps1/.exe`, macOS `.pkg/.sh`;
     rollback supported for Linux/macOS script recipes (`artifact rollback`)
     and Windows MSI (`msiexec /x`), otherwise clear failure. UI **App
     catalogue** lists apps/releases/recipes, publishes releases and downloads
     the signed manifest. Proof: signed-manifest unit tests, recipe command
     tests, disposable/live API + agent task install/rollback of a signed test
     script artifact; no real vendor binary/checksum is fabricated.
7. **Reboot deferral/maintenance policies** (S) — **Done in 0.4.9**
   - Migration 0030 adds per-ring `reboot_window_cron` (optional separate cron,
     empty uses maintenance window) and `reboot_sla_hours` (default 24, 1–168),
     plus node `pending_reboot_since` (set on false→true transition, cleared
     when completion is reported), `reboot_deferrals`,
     `reboot_deferred_until` and `reboot_overdue_notified_at`.
   - `POST /api/v1/nodes/{id}/reboot/defer` records deferral hours (1–168) and
     reason, increments count, sets deferred-until and audits
     `node.reboot_deferred`. The maintenance worker claims overdue pending
     reboots past ring SLA (excluding active deferrals), notifies alert channel
     channels subscribed to `reboot.overdue` at most once per 24h per node and
     audits `node.reboot_overdue_notified`. UI shows pending since / SLA /
     deferral count and a Defer modal; rings edit modal exposes reboot window
     and SLA; signed evidence packs include pending since/for hours, SLA,
     overdue, deferral count and deferred-until. Automatic reboot remains
     opt-in via existing ring policy; no silent automatic reboot was added.
   - Proof: unit tests for ring validation and evidence fields; live defer,
     overdue notification/audit (worker restart) and signed evidence pack on
     CT132.

### P3 — Enterprise integrations

8. **VMware vSphere adapter** (M) then **Hyper-V adapter** (M) on the P1
   adapter interface; each with scoped credentials, discovery/mapping, test
   connection, audit and UI mapping status.
9. **CIS hardening remediation** (M)
   - Approved auto-fix scripts with rollback/evidence building on compliance
     checks; two-person approval integration.
10. **Risk workflow** (M)
    - Asset criticality/exposure groups, SLA aging, exception/risk-acceptance
      approvals with expiry, exportable risk register.
11. **Identity and integrations** (M)
    - OIDC/SAML SSO, SCIM, granular RBAC; scanner import (Qualys/Tenable/
      Rapid7), MDM posture ingest (Intune/Jamf), Jira/ServiceNow ticket links.

### P4 — Air-gap and orchestration polish

12. **Kubernetes/cloud restart adapters**, delta air-gap bundles/USB audit
    improvements, catalogue expansion.

Exit criteria for the expansion: Proxmox adapter proven on a real mapped LXC;
signed evidence pack verifies offline; Windows real-host patch lifecycle
passes; third-party catalogue installs/rolls back a signed test package;
VMware/Hyper-V adapters pass the same adapter contract tests; SSO login and
risk-exception workflow verified on the live stack.

## Recommended execution order (start here)

1. **T0.1 Release trust** — smallest item, protects everything after it.
2. **T0.2 Agent self-update** — needed to field-test every new agent feature on
   enrolled hosts (CT139, phones, TV) without manual reinstalls.
3. **T0.3 Windows/macOS real-host verification** — converts the biggest claim
   gap into fact; run in parallel with T0.2 where hardware is available.
4. **T0.5 / T0.6 / T0.7 Sync v2, presence fast path, load harness** — make the
   platform hold 5,000 nodes before adding more per-node features; run T0.7
   first to capture the baseline.
5. **T1.1 -> T1.5 Transactional patching (Linux)** — the differentiated bet,
   provable on the Proxmox lab within one phase.
6. **T2.x Proof-carrying patching** — makes the transactional results auditable.
7. Then Phase 3 air-gap parity and cross-platform breadth; Phase 5 Android
   Device Owner can be pulled forward earlier if the phone/TV demo matters most.
