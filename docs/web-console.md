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
| Endpoints | Sortable inventory with OS/ring/status filters and a slide-over for system info, software, missing patches, CVEs, hardening checks and an AI risk brief |
| Vulnerabilities | CVE, CISA KEV and EPSS prioritisation, affected endpoints and remediation detail |
| Patch rings | Ring definitions, maintenance windows, failure budgets, live job progress and pause/resume/rollback actions |
| Patch cache | Cached binaries, platform split, upstream sync, manual upload and signed air-gap export/import |
| Deploy & directory | Enrollment tokens, copy-paste installers, GPO package, WinRM/SSH/Ansible jobs and AD/LDAP discovery |
| Security & access | Internal CA, agent certificates, revocation, roles, sessions and CRL download |
| Audit & reports | Compliance score, benchmark breakdown, append-only audit trail and CSV/PDF exports |
| AI copilot | Optional local model endpoint, prompt library and a rule-based risk preview |

## Sample mode and live mode

With no server configured, the dashboard opens in sample mode. The badge says
**SAMPLE** and a banner explains that the rows are invented. **Clear sample
data** leaves an honest empty state instead of fake charts; **Connect server**
opens the connection dialog.

Live mode reads nodes, patches, cache entries, CVEs, tokens, certificates,
roles, directory settings, PKI status, rings, deployments and feeds from the
API. Approve, cache, push, rollback, pause, resume, revoke, token issue,
directory sync and bundle actions are sent back to the server and audited
there.

The mode is remembered in this browser only. The admin token is stored in
`localStorage` and sent as a bearer token; it is never written into a URL.

## Connect

1. Open http://localhost:3000 with the stack running.
2. Choose **Connect server**. The Server URL is prefilled with the page origin;
   leave it empty or unchanged for the normal same-origin deployment.
3. Paste `OPENPATCH_ADMIN_TOKEN` from the server `.env`.
4. Choose **Connect**. A 401 means the token does not match. A network error
   means the server is not running or the URL is wrong.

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

It launches the installed Chrome/Chromium headlessly (set `OPENPATCH_CHROME` if
it is not on `PATH`) and needs no database. If no bundle is available, the
server still starts and `/` explains the one command that builds it; the API and
agents keep working.

## Exports

The server generates CSV reports for endpoints, patches, vulnerabilities,
cache and audit rows. The browser's **Print / PDF** action produces a printable
copy of the current view with the dark chrome removed; use the browser's
**Save as PDF** destination for a PDF file.

## Limits

- The AI view is a local rule-based preview. The model call itself runs in the
  server worker through the configured Ollama/OpenAI-compatible endpoint; this
  page never holds a provider key.
- Keyboard navigation covers the main controls, but full screen-reader and
  keyboard-only traversal has not been verified end to end.
- Very large fleets render the first page returned by the API; the server caps
  list sizes. Pagination is a future addition.
- The build uses root-relative asset paths. Hosting the bundle under a
  sub-path requires setting Vite's `base` and the API URL explicitly.
