# Feature audit and roadmap

Last reviewed: 2026-12-15 · against the project specification, the running
stack and the source in this repository.

This page is honest about what works today, what is deliberately different
from the original specification, and what is still missing. Nothing here is a
commitment to copy a vendor product feature for feature; it is a map for the
next changes. The phased execution plan (trust rails, transactional patching,
proof-carrying patching, air-gap parity, Android Device Owner, scale targets,
community proof) lives in [roadmap.md](roadmap.md).

## How this was checked

- Read the specification and every operator guide.
- Built the dashboard, server and agent from source and ran their tests.
- Exercised the live Docker stack (PostgreSQL 18, Redis 7, one Go server on
  port 3000) and the API.
- Re-read the repository, CI workflow and container build for release
  readiness.

## Status at a glance

| Area | Status | Notes |
| --- | --- | --- |
| Browser dashboard + API on one origin | **Done** | React 18 + TypeScript + Vite + Tailwind, embedded in the Go binary |
| PostgreSQL schema and migrations | **Done** | 14 versioned migrations, append-only audit triggers |
| Enrollment tokens, internal CA, mTLS | **Done** | One-use tokens, per-agent certificates, CRL, rotation |
| Local patch cache with checksums and LRU | **Done** | Local disk instead of MinIO (see deviations) |
| Patch rings, maintenance windows, failure budget | **Done** | Per-ring timezone, pause/resume/retry, live task ledger |
| Agent inventory: OS, packages, updates, CIS checks | **Done** | pacman, apt, dnf, zypper, apk, softwareupdate, winget, WUA |
| Real OS package install and rollback | **Done, with limits** | Verified on Linux; Windows/macOS paths not run on real hosts |
| CVE / CISA KEV / EPSS matching | **Done** | OSV, KEV and EPSS feeds; per-node findings |
| CIS-aligned hardening checks | **Done** | Firewall, SMBv1, guest account, disk encryption, SSH root |
| Air-gapped signed `.tar.zst` bundles | **Done** | Export, import, signature and per-file SHA-256 verification |
| GPO / MSI, WinRM, SSH and Ansible helpers | **Done at archive level** | Scripts generated and tested; a live remote push is still unverified |
| AD/LDAP bind, discovery, sync | **Done** | Verified against a real directory for bind and computer discovery |
| AI copilot (OpenAI-compatible) | **Done** | Ollama/vLLM/hosted gateway; sealed key; deterministic fallback |
| CSV reports and print-to-PDF | **Done** | Browser print produces the PDF |
| Live updates in the dashboard | **Added** | `GET /api/v1/events` server-sent events |
| Prometheus metrics | **Added** | `GET /metrics`, bearer-token protected |
| Single version across server and UI | **Added** | Health endpoint is the source of truth |
| Windows offline scan (`wsusscn2.cab`) | **Missing** | See priority 1 |
| Embedded APT/RPM mirror proxy | **Missing** | See priority 1 |
| macOS `.pkg` cache / Installomator / PPPC export | **Missing** | See priority 2 |
| Winget manifest sync and silent install | **Partial** | Inventory via `winget export`; third-party catalogue v1 uses operator-uploaded cached `.msi/.exe/.ps1` recipes, winget manifest sync not implemented |
| Reboot on operator request / automatic reboot or user deferral dialog | **Partly added in Unreleased** | **Reboot endpoint** button only when `pending_reboot` is reported: queues a `REBOOT` task, respects ring `reboot_policy` (`never` rejects) and maintenance windows, explicit **Reboot now** override, audited; agent reports result then restarts after a delay. Automatic rebooting without an operator and desktop deferral dialogs are still missing |
| MFA/TOTP | **Added in 0.4.0** | RFC 6238, recovery codes, login challenges, sealed secrets |
| Signed outbound webhooks | **Added in 0.4.0** | `patch.failed` and `rollout.paused`, HMAC-SHA256, retries, delivery log |
| OIDC/SAML SSO | **Missing** | Local password, LDAP and TOTP are available |
| Android endpoint agent | **Added in 0.4.0, tested (phone + TV)** | Inventory and 11 hardening checks (no CVE feed for Android packages); APK installs via PackageInstaller with on-device approval; OS updates guided, not silent |
| Proxmox / VM one-command install | **Done, tested (package path)** | Unattended `.deb` install verified on PVE 9.3.1 + Debian 13; Docker path inside LXC not yet run |
| Debian package (`make deb`) | **Done, tested** | Server, dashboard, migrations, agents, PostgreSQL/Redis setup and systemd unit |
| Scoped API tokens | **Added in Unreleased** | `read-only` and `patch-operator` tokens with optional expiry, revocation, last-used timestamp and audit entry on every use; managed in **Security & access** or `/api/v1/api-tokens`; see [api.md](api.md) |
| Agent self-update | **Added in Unreleased** | Signed Ed25519 manifest + `UPDATE_AGENT`; Linux systemd verified in a Debian 13 container; macOS/Windows service helpers implemented, exercised in T0.3 |
| UI paging beyond 500 endpoints | **Missing** | API supports limit/offset; the dashboard asks for 500 |
| OpenAPI schema | **Added in Unreleased** | OpenAPI 3.0.3 generated from the server router at `/api/v1/openapi.json`, with routes, permissions and operator/agent examples |
| Container reboot guard | **Added in 0.4.2** | Linux agents report `virtualization`; LXC/docker/podman/systemd-nspawn/openvz nodes hide Reboot endpoint, API rejects with `reboot_container_managed`, agent refuses self-reboot |
| Host power adapters (Proxmox / VMware / Hyper-V) | **Proxmox v1 added in Unreleased; VMware/Hyper-V planned — P3** | Server-side adapter interface + Proxmox API client (`PVEAPIToken`), sealed token secret, test/discover, MAC-mapped endpoint→guest links, operator **Restart via Proxmox** for pending-reboot containers, audit `node.host_reboot_requested` with Proxmox UPID; verified live on CT139 (8/8 endpoints mapped); credentials never enter agents |
| Auditor evidence packs | **Added in Unreleased (v1)** | Signed Ed25519 JSON + printable HTML/PDF pack per endpoint: before/after patch ledger, pending/completed reboot proof, CVE/KEV/EPSS posture, hardening, audit excerpt, retention, and RBI CSF/ISO 27001:2022/PCI DSS v4.0 mapping tables (not a certification); offline verifier `server/cmd/verify-evidence`; four-eyes approval gating and Jira/ServiceNow change-ticket links enforced in 0.4.7 (migration 0028) and extracted from audit metadata |
| Reboot deferral/SLA | **Added in Unreleased (0.4.9)** | Per-ring reboot window + SLA hours; pending-since/deferral fields; audited defer API; `reboot.overdue` alert + `node.reboot_overdue_notified` once/24h; evidence `reboot_proof` includes SLA/overdue/deferrals; automatic reboot remains opt-in |
| Four-eyes approvals | **Added in Unreleased (0.4.7)** | Per-ring policy requires a second operator for patch pushes, endpoint reboots and Proxmox host restarts; requester cannot self-approve; optional/required Jira/ServiceNow ticket key or URL; approvals queue, approval/change-ticket audit actions and evidence-pack links; migration 0028 |
| Windows real-host verification / installer | **Missing — P2** | Agent exists; MSI/MSIX packaging and Windows 11/Server verification pending (roadmap T0.3) |
| Third-party application patching | **Added in Unreleased (0.4.8) — v1** | Signed Ed25519 catalogue manifest, 29 seeded app definitions (metadata/detection only), operator-published release installers from `patch_cache` with SHA-256/checksum binding, silent recipes and rollback for script/MSI recipes; Linux/Windows/macOS task execution; UI, API and evidence/audit; winget manifest sync not included |
| CIS hardening remediation | **Partial — P3** | Checks/evidence exist; approved auto-fix scripts with rollback pending |
| Risk exceptions and SLA workflow | **Missing — P3** | Asset criticality, risk acceptance/expiry and aging reports pending |
| Mobile MDM posture ingest | **Missing — P3** | No iOS agent (impossible for silent OS updates); ingest Intune/Jamf compliance as evidence instead |
| Agent sync v2 + presence fast path | **Added in Unreleased** | `POST /api/v1/agents/sync` long-poll/gzip/jitter, Redis presence flushed in bulk, async task-result pool; 5,000-node target met in `docs/benchmarks.md`; legacy v1 endpoints kept |
| Backup automation | **Documented** | `pg_dump` + data folder; no scheduler in the UI |

## Priority 1 — affects the offline promise

### Windows offline update scanning

The agent asks Windows Update through the COM API and installs through the same
API. That works on a connected or WSUS-managed network, but it does not use
Microsoft's `wsusscn2.cab` offline catalog, so a truly air-gapped Windows host
cannot discover which updates it is missing. Closing this needs:

1. a server worker that downloads and refreshes `wsusscn2.cab`;
2. `.msu`/`.cab` retrieval and checksum storage in the patch cache;
3. agent-side `AddScanPackageService` plus `wusa.exe`/DISM install;
4. an operator-visible fallback when the catalog is older than the cache.

Until then, treat Windows OS patching as **online/WSUS only**.

### Linux package mirroring

Linux agents use the host's configured repositories. The system does not run a
selective APT/RPM mirror, so an isolated Linux host needs its own mirror or a
pre-populated cache. The cache can already store `.deb`/`.rpm` files and the
agent can install them; what is missing is automatic metadata mirroring and
dependency closure.

## Priority 2 — product gaps operators notice

- **Notifications.** Signed webhooks now cover failed patches and paused
  rollouts. KEV findings, certificate expiry and cache pressure are the next
  events to add; Slack/Teams formatting can sit in the receiver.
- **macOS packaging.** `softwareupdate` and Homebrew inventory work, but there
  is no `.pkg`/`.dmg` cache flow, Installomator integration or exported PPPC
  profile.
- **Reboot policy.** An operator can now request a reboot for an endpoint that
  reports `pending_reboot` (respecting `reboot_policy` and maintenance windows),
  and containers are refused with a host-restart hint; the P1 host power
  adapter adds Proxmox-driven LXC restarts. Automatic reboot without an operator
  and the desktop deferral dialog/notification remain missing; keep automatic
  reboot opt-in.
- **SSO.** TOTP and scoped API tokens now remove the shared admin token from
  daily use. OIDC/SAML SSO is the remaining identity work; local, LDAP and API
  token authentication stay.
- **Agent self-update.** Implemented in the roadmap's T0.2: signed manifest,
  SHA-256 and version checks, atomic swap with a `.bak` fallback and service
  restart; pushed with `POST /api/v1/nodes/{id}/agent-update`.

## Priority 3 — scale and operations

- Server-side paging and virtualised tables in the dashboard beyond 500 nodes.
- OpenAPI 3 document generated from the router, with request/response examples.
- Durable job queue (Redis Streams) so a restart cannot lose a rollout task.
- High availability: the current design is one server process; sessions and
  rate limits are in-process.
- Audit retention policy and export to cold storage (the trail is append-only).
- SBOM and signed release artifacts in CI — done in the roadmap's T0.1
  (release workflow with CycloneDX SBOM, Sigstore-signed `SHA256SUMS`, see
  [releases.md](releases.md)); first signed release is the next `v*` tag.
- Load test at 5,000 endpoints and 100,000 findings.

## Deliberate differences from the specification

| Specification | What this build does | Why |
| --- | --- | --- |
| MinIO / S3 object store | Local disk cache with the same checksum, Range download and LRU behaviour | One less service to run and secure; air-gap bundles move bytes between sites |
| Gin or Fiber | Go standard library `net/http` router | Fewer dependencies; the API surface is small and explicit |
| `sqlc` or GORM | `pgx` with hand-written SQL and indexed migrations | Full control of the queries and no code-generation step |
| Separate React container or nginx | Dashboard compiled into the server binary | Same origin, one port, no CORS or second web tier |
| 100% of the specification on day one | Working core with the gaps listed above | Honest scope beats placeholder screens |

## Repository and release checks

Fixed in this review:

- CI referenced `target/debug/openpatch-check` while Cargo produced
  `openpatch-console`; the binary is named `openpatch-check` again.
- The API reported version `0.2.0` while the footer said `0.1.0`; one version
  package now feeds the health endpoint, the dashboard footer and the build.
- The public health endpoint returned raw database/cache error strings; it now
  says `unavailable` and logs the detail server-side.
- The runtime image was on Alpine 3.20; it is now on a supported 3.23.
- Live updates and Prometheus metrics were absent; both are implemented.
- The repository had no tags or releases. `v0.4.0` is now published with both
  architecture packages, all six agent binaries and a `SHA256SUMS` file, and
  the build, CodeQL and Dependabot runs on `main` are green.

Still worth doing:

- Keep Dependabot enabled for Go, npm, Cargo, Docker and Actions (it is now
  configured; semver-major bumps are left for a reviewed migration branch).
- Add a `govulncheck` job once the dependency surface is stable.
  (Added with the roadmap T0.1 trust rails; it found and fixed a reachable
  klauspost/compress zstd panic, GO-2026-6865.)
- Run the Windows and macOS agents on real hardware before claiming full
  cross-platform patch coverage.

## Suggested next request

Pick one:

1. **Windows offline path** — implement `wsusscn2.cab` download, scan and cached
   `.msu` install, then test on one disconnected Windows VM.
2. **Transactional health-gated patching** — roadmap Phase 1 (T1.1–T1.5):
   snapshots, health probes and automatic rollback on a Debian 13 lab guest.
3. **OIDC/SAML SSO** — add authorization-code + PKCE for human accounts while
   keeping local, LDAP, TOTP and scoped API tokens working.
