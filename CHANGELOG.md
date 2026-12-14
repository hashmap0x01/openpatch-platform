# Changelog

All notable changes to OpenPatch are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
semantic versioning.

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
