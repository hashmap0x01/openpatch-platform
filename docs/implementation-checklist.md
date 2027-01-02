# OpenPatch implementation checklist

Living tracker for making OpenPatch a self-hosted, OSS, enterprise-ready patch + vulnerability management platform.  
Rule: ship small PR-sized changes, update this file and CHANGELOG/docs as items land.

Status: `[ ]` todo · `[~]` in progress · `[x]` done · `[-]` deferred

## P0 — OSS “clone and run”

- [x] Clear failed-task UX: show what failed, why, raw output, Inspect, Ignore (audit-kept). (0.4.13-11/13)
- [x] Ring/AI/live-activity UI fixes (alignment, paging, model picker). (0.4.13-3..13)
- [x] **Quickstart README** (quickstart.md + README links): 10-minute path (prereqs, copy env, bootstrap, compose up, first login, enroll first agent, first scan/patch). Add architecture + screenshots + supported OS matrix.
- [x] **.env.example cleanup** (prod notes/defaults clarified): documented safe defaults, required vs optional, timezone/public URL/bootstrap/admin token guidance, no confusing placeholders.
- [x] **docker-compose.prod.yml** (prod overlay added) (or prod overlay): TLS/reverse-proxy example (Caddy/Traefik), healthchecks/restart/resource notes, external DB/Redis option, backup volumes.
- [x] **bootstrap.sh** (docker checks + clearer next steps): idempotent, validates Docker/Compose, generates secrets/master key/CA-safe dirs, sets UID/GID, prints next steps and URLs.
- [x] **Makefile** (prod-up/backup/restore targets): `up/down/logs/ps/backup/restore/test/lint/sbom/release-check`.
- [~] **Install/upgrade/backup docs** (backup-restore.md added; upgrade doc still needed): one page for install, upgrade, backup/restore Postgres+data dirs, rollback, air-gap.
- [ ] **Agent install docs**: Linux/Windows/macOS install, enrollment token, service management, update/troubleshooting.
- [ ] **Release docs**: versioned images/packages, checksums/signatures/SBOM verification, compatibility matrix.

## P1 — Enterprise/security baseline

- [ ] **Admin bootstrap & auth**: first-run admin creation flow (no static default creds in prod), password policy, session timeout, MFA docs.
- [ ] **RBAC clarity**: roles/permissions matrix in docs; UI hides unauthorized actions (partly done); server enforces (verify).
- [ ] **OIDC/SSO**: provider config, login, group-to-role mapping (design + implement).
- [ ] **API tokens**: scoped tokens UI + rotation + expiry + audit (partly exists).
- [ ] **Audit/export**: CSV/JSON export, retention, SIEM/webhook event stream, immutable audit notes.
- [ ] **Secrets/logging**: never log secrets/tokens; redact; master key rotation procedure.
- [ ] **Observability**: Prometheus `/metrics`, structured JSON logs, build/version endpoint, readiness/liveness.
- [ ] **Backup/restore**: script + tested restore drill; include CA, patch cache metadata, DB.
- [ ] **Agent trust/update**: signed agent releases, update channel, rollback, compatibility checks.

## P1 — Product reliability (patch/VA)

- [x] **Failed-task clarity** (reason + raw output + advisory/severity + inspect/ignore) : distinguish patch failure vs task-runtime failure vs historical/unknown-task-kind; show package/advisory/severity/host/action everywhere.
- [~] **Retry/ignore failed patches**: bulk ignore/select-failed in Endpoints (PR #61); retry/re-queue action still todo.
- [x] **Unknown task kind handling** (clear explanation shown; task-only failures labeled): don’t surface raw “Unknown task kind REBOOT” as user-facing failure without explanation; mark unsupported/legacy task cleanly.
- [~] **Reconcile counters** (UI labels clarified; global vs ring patch-task counters still need explicit UI note): global task errors vs ring patch errors labeled clearly in UI.
- [ ] **Patch source/caching errors**: show missing artifact/404 download reason with fix action (re-cache/upload).
- [ ] **Agent update management**: show outdated agents, push update, compatibility.
- [ ] **Scheduling/timezone**: global default timezone setting; clear local/server/browser display (partly done).
- [ ] **VA quality**: feed sync status, CVE match confidence/source, KEV/EPSS freshness, false-positive handling.

## P2 — Enterprise features

- [ ] **SSO/OIDC/SAML** (priority after OIDC).
- [ ] **Email/Slack/Teams alerts** polish + test + rate limiting.
- [ ] **Compliance/report scheduling** (signed evidence packs, exports).
- [ ] **HA/external services**: external Postgres/Redis/object storage, scaling notes.
- [ ] **Multi-site/air-gap bundles**: signed import/export workflow.
- [ ] **API stability**: OpenAPI complete, versioned API, SDK examples.

## P2 — Quality / project hygiene

- [ ] **CI quality gates**: tests, lint, govulncheck, Trivy/grype, npm audit policy, CodeQL (exists), SBOM.
- [ ] **Tests**: migration apply test, API smoke tests, agent task execution tests, UI smoke.
- [ ] **Docs**: architecture, threat model, data flow, support matrix, troubleshooting, FAQ.
- [ ] **Governance**: CONTRIBUTING, SECURITY, CODE_OF_CONDUCT, issue/PR templates, release checklist.
- [ ] **Demo/eval**: seed demo data + screenshots + quick demo script.

## Current focus (active)

1. P0 quickstart/README/env/bootstrap/compose docs.
2. P1 failed-task UX + counter clarity + retry/ignore bulk actions.
3. P1 observability/backup/auth hardening.

## Change log (this tracker)

- 2027-01-02: Created tracker; recorded shipped UI/failure-handling fixes (0.4.13.x).
