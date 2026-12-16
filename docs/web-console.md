# Dashboard

The OpenPatch dashboard is a React 18 + TypeScript single-page app built with
Vite and Tailwind. It runs in any current browser on any operating system, so
the server can be managed from Windows, Linux, macOS or a tablet without
installing anything on the operator machine.

There is no native client and no separate web container. The Go server embeds
the compiled dashboard and serves it at `http://<server>:3000/` from the same
process that answers the API. The browser is always same-origin, so the normal
deployment needs no CORS settings and no nginx tier.

## Views

| View | What it shows |
| --- | --- |
| Fleet overview | Health, online/offline counts, exposure trend, severity mix, cache usage, rollout progress and recent activity |
| Runbook | Plain-English explanation of Canary → Pilot → Production and an eight-step end-to-end test plan |
| Endpoints | Sortable inventory with OS/ring/status filters, ring moves for selected endpoints and a slide-over for system info, software, missing patches, CVEs, hardening checks and an AI risk brief |
| Vulnerabilities | CVE, CISA KEV and EPSS prioritisation, affected endpoints and remediation detail |
| Patch rings | Create and edit rings, maintenance windows and failure budgets, live job progress and pause/resume/rollback actions |
| App catalogue | Starter third-party app definitions, operator-published cached release installers with silent/rollback recipes, signed manifest and endpoint sync |
| Patch cache | Cached binaries, platform split, upstream sync, manual upload and signed air-gap export/import |
| Deploy & directory | Enrollment tokens, copy-paste installers, GPO package, WinRM/SSH/Ansible jobs, AD/LDAP discovery and the Proxmox host power adapter with endpoint-to-guest mappings |
| Security & access | Internal CA, agent certificates, revocation, authenticator two-step sign-in, scoped API tokens, users, roles, active sessions, session sign-out and CRL download |
| Approvals | Four-eyes approval queue for gated patch pushes, endpoint reboots and Proxmox host restarts; each request shows requester, decision, change ticket and execution result, with Approve & execute / Reject actions |
| Alerts | Custom signed webhook channels plus Slack, Discord and Telegram providers, event subscriptions, test delivery and the last 50 delivery attempts |
| Audit & reports | Compliance score, benchmark breakdown, append-only audit trail and CSV/PDF exports |
| AI copilot | Saved OpenAI-compatible endpoint, model and sealed API key, live chat, fleet and endpoint briefs, root-cause analysis and recipe generation |

## First run and live mode

The dashboard is always a live view. It never substitutes invented fleet rows.
On an empty installation it shows zero counts and a **No endpoints yet** panel
that points to Deploy, so the first real client appears the moment it enrolls.

When the browser is on the same machine as the server and the page is opened at
`localhost`, the server hands the dashboard a console token automatically and
the page is connected immediately. A request through a LAN address or a public
host name is refused; use **Connection** there and sign in with **Email and
password** for a local or AD/LDAP account. The shared admin token is the
break-glass option. The browser session token is stored in `sessionStorage`,
not persisted to disk.

Live mode reads nodes, patches, cache entries, CVEs, tokens, certificates,
users, roles, directory settings, PKI status, rings, deployments and feeds from
the API. Approve, cache, push, rollback, pause, resume, revoke, token issue,
ring create/edit, user invite/role/disable, directory sync and bundle actions
are sent back to the server and audited there.

The page subscribes to `/api/v1/events` and refreshes about a second after any
server-side change, so another operator's approval or a finished agent task
appears without a reload. A slower poll (60 seconds while the stream is healthy,
10 seconds otherwise) is the safety net, and the footer shows **Live updates** or
**Polling**. The footer also shows the server's real version from
`/api/v1/health`.

## AI copilot

The copilot is optional. Open **AI copilot**, leave the toggle on, and save:

1. a base URL such as `http://ollama:11434/v1` or a hosted
   OpenAI-compatible gateway,
2. the model name (`List models` asks the endpoint when it supports
   `/v1/models`),
3. an API key only when the endpoint needs one.

The key is sent once, encrypted with AES-256-GCM under
`OPENPATCH_MASTER_KEY`, and never returned by the read API. **Test connection**
uses the values currently in the form, so it works before Save; leave the key
blank to reuse the sealed key. **List models** also queries the form values. Every chat is written to the audit trail with
actor type `llm` when a model answered, and `system` when the deterministic
local analysis answered. Fleet and endpoint briefs include the server's
current totals, rings, patches, CVEs and hardening checks; the browser does not
upload the fleet.

If no model is saved or the endpoint is unreachable, the answer is clearly
labelled local analysis and the failure is shown under the message. Patch,
VAPT, report and deployment actions never depend on the model.

The mode is remembered in this browser only. The session token is kept in
`sessionStorage` and sent as a bearer token; it is never written into a URL.

## Connect

1. Open http://localhost:3000 with the stack running.
2. Choose **Connect server**. The Server URL is prefilled with the page origin;
   leave it empty or unchanged for the normal same-origin deployment.
3. Sign in with your operator email and password (a local account created by
   `OPENPATCH_BOOTSTRAP_EMAIL` / `OPENPATCH_BOOTSTRAP_PASSWORD` or a directory
   account). Use `OPENPATCH_ADMIN_TOKEN` from `.env` only as the break-glass
   connection credential.
4. Choose **Connect**. A 401 means the credential does not match. A network
   error means the server is not running or the URL is wrong.

For automation, sign in and create a scoped API token under **Security &
access → API tokens** instead of copying the admin token into scripts. See
[api.md](api.md) for the scopes and curl examples.

The URL only needs changing when the dashboard is hosted somewhere other than
the OpenPatch server. In that case set `OPENPATCH_ALLOWED_ORIGIN` to that exact
browser origin and enter the OpenPatch server URL explicitly.

## Build and serve

```bash
cd web
npm ci
npm run dev      # http://localhost:5173, proxies /api to http://localhost:3000
npm run build    # static bundle in web/dist
```

The Go server finds `web/dist` automatically in a source checkout. `make
server` builds the bundle first and then starts the server on port 3000.

To build one self-contained binary with the dashboard inside:

```bash
make
./openpatch-server
```

The Docker image does the same. The packaged binary can also save the dashboard
as a PNG for docs or CI:

```bash
./openpatch-server --screenshot docs/dashboard.png
```

Set `OPENPATCH_SCREENSHOT_PATH='/#/alerts'` (or any sidebar hash) to capture a
specific view instead of the overview. It launches the installed
Chrome/Chromium headlessly (set `OPENPATCH_CHROME` if it is not on `PATH`) and
needs no database. If no bundle is available, the server still starts and `/`
explains the one command that builds it; the API and agents keep working.

The build also produces a small `openpatch-check` helper for automated
screenshot checks in this repository. It is not a desktop client and is not
shipped to operators; it only starts the server and forwards `--screenshot`.

## Two-step sign-in and alerts

**Two-step sign-in** lives under Security & access. Sign in with your own user
account (not the shared admin token), open the card, and add the setup key to
any TOTP authenticator. Confirm one code, then store the ten recovery codes.
Later sign-ins ask for the password and the current code. Turning it off needs a
current code as well. The admin token remains a break-glass credential and
cannot hold a second factor.

**API tokens** on the same screen issue scoped credentials for CI, scripts and
Prometheus. Choose `read-only` or `patch-operator`, an optional expiry, and
copy the token once when the create dialog shows it. The table lists prefix,
scope, expiry, last use and state, and **Revoke** disables a token immediately.
Only a `super_admin` can manage tokens; every use is written to the audit
trail. The machine-readable API description is served at
`GET /api/v1/openapi.json`.

**Alerts** sends a signed POST for `patch.failed` and `rollout.paused`. Add a
channel with a name, URL and optional signing secret; when the secret is left
blank the server generates one and shows it once. The receiver verifies
`X-OpenPatch-Signature: sha256=HMAC-SHA256(secret, timestamp + "." + raw body)`
against `X-OpenPatch-Timestamp`. Failed deliveries retry twice and every attempt
is visible in the delivery log. Channel settings are stored in PostgreSQL and
the signing secret is sealed with the server master key.

**Approvals** is the four-eyes queue. Enable **Require a second approver** or
**Require a Jira/ServiceNow change ticket** in **Patch rings** → edit ring →
**Change control**. Push, reboot and host-restart requests from that ring then
wait in Approvals; enter the ticket reference in the endpoint drawer footer (or
the reboot/host-restart modal). The requester sees a 409
`self_approval_forbidden` if they try to approve their own request, so a second
operator account is required. **Approve & execute** runs the original action
immediately with the stored arguments; **Reject** cancels it. The audit trail and
signed evidence packs record the requester, approver, decision note, change
ticket and execution result.

## Exports

The server generates CSV reports for endpoints, patches, vulnerabilities,
cache and audit rows. The browser's **Print / PDF** action produces a printable
copy of the current view with the dark chrome removed; use the browser's
**Save as PDF** destination for a PDF file.

## Limits

- The AI view calls the model from the server. Without a saved model it returns
  a deterministic local analysis; it is not a substitute for change approval.
- Keyboard navigation covers the main controls, but full screen-reader and
  keyboard-only traversal has not been verified end to end.
- Very large fleets render the first page returned by the API; the server caps
  list sizes. Pagination is a future addition.
- The build uses root-relative asset paths. Hosting the bundle under a
  sub-path requires setting Vite's `base` and the API URL explicitly.
