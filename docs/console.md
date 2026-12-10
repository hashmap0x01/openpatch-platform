# Desktop console

The OpenPatch console is a native Rust window built with `eframe`/`egui`. It
runs on the operator's computer and talks to the control plane over HTTP. It is
not a container and does not need a browser.

## Views

| View | What it shows |
| --- | --- |
| Fleet overview | Health, online/offline counts, patch activity, cache usage, critical exposures and rollout progress |
| Endpoints | Inventory table with filters and a slide-over for system info, software, missing patches, CVEs, hardening checks and AI risk notes |
| Vulnerabilities | CVE, CISA KEV and EPSS prioritisation across the fleet |
| Patch rings | Ring definitions, maintenance windows, rollout state and job progress |
| Patch cache | Cached binaries, upstream sync, manual upload and air-gap export/import |
| Deploy & directory | Enrollment tokens, installers, GPO export, remote deployment jobs and AD/LDAP discovery |
| Security & access | Internal CA, agent certificates, roles and sessions |
| Audit & reports | Append-only audit trail and CSV exports |
| AI copilot | Optional model-assisted triage, patch priority, root cause, install recipes and summaries |
| Trust & roadmap | Hardening scorecard, threat model, market notes and public roadmap |

## Sample mode and live mode

With no server configured, the console opens in sample mode. The banner says
the rows are invented and offers **Clear sample data**, which leaves an honest
empty start instead of fake charts. The Deploy card labels its preview
**SAMPLE TOKEN** and never invents a real-looking enrollment token.

Live mode reads nodes, patches, cache entries, CVEs, tokens, certificates,
roles, directory settings, PKI status, rings and feeds from the API. Approve,
cache, push, rollback, pause, resume and retry actions are sent back to the
server and audited there.

Use the connection panel in the top right to enter a server URL and admin token.
The one-use enrollment tokens on the Deploy view are different from the admin
token; sample mode needs neither.

## Running and screenshots

```bash
# Normal launch.
cargo run

# Launch live.
cargo run -- --api http://localhost:8080 --api-token "$OPENPATCH_ADMIN_TOKEN"

# Save a screenshot without taking focus, then exit.
cargo run -- --screenshot shots/now.png

# Choose a starting view and theme.
cargo run -- --screenshot shots/rings.png --tab rings --theme light
```

`--screenshot` draws about 120 frames, saves the requested PNG at 1440x900 by
default and exits. It opens without activating the window; on Windows it is
placed at the bottom of the window stack, and on macOS it asks the app not to
force activation. The option is intended for documentation and automated
checks; a normal launch behaves as usual.

Useful helper flags:

| Flag | Effect |
| --- | --- |
| `--size WxH` | Logical window size (minimum 960x640) |
| `--zoom FACTOR` | Scale the UI, useful for 1280x800 checks |
| `--demo-nodes N` | Grow the sample fleet to N unique rows |
| `--tab NAME` | Start on `overview`, `endpoints`, `vulnerabilities`, `rings`, `cache`, `deploy`, `security`, `audit`, `ai` or `trust` |
| `--theme light` / `dark` | Start in the chosen theme |
| `--search TEXT` | Prefill table filters |
| `--node N` | Open the endpoint drawer on row N |
| `--node-tab NAME` | Drawer panel: `overview`, `software`, `patches`, `vulns`, `hardening`, `ai` |
| `--scroll-bottom` | Start long pages at the bottom for screenshots |
| `--deploy-preview` | Load sample directory rows and generate a demo deployment plan |
| `--ai-sample` | Load a deterministic sample AI answer |

There is also `--discover` to run one directory discovery after the first live
snapshot, and `--notifications` to open the notification panel.

## Layout

The console is tuned for 1280x800 and 1440x900 logical windows. Long pages
scroll as a whole, dense tables keep a sticky header and scroll vertically, and
a table wider than the window gains a horizontal scrollbar instead of clipping a
column. The left navigation and sub-tab rows scroll horizontally when they
cannot fit.

## AI copilot

The AI view can use the control plane's audited model, a self-hosted endpoint
(Ollama, vLLM, LM Studio) or any OpenAI-compatible API. Select **Self-hosted**
or **API provider**, then enter the endpoint, model and optional key. **Test
endpoint** calls `/v1/models` only, so it can be tried before fleet context is
sent.

Rules:

- Keys are held in the window's memory for the session. They are never written
  to disk, never put in the audit log and never posted to the OpenPatch server.
- The prompt contains counts, CVE ids, ring names and failure text. It does not
  contain agent secrets, directory bind passwords, API keys or personal data.
- Model output is advisory. Approve, cache, push and rollback remain explicit
  operator actions; the copilot has no write tool.
- Live prompts and answers are audited as `llm` actor events. Sample answers are
  labelled `SAMPLE` and make no claim about a live scan.
- If the model is unavailable, the console falls back to a deterministic sample
  and all patch operations continue.

The server-side model endpoint is configured with `OPENPATCH_OLLAMA_URL`,
`OPENPATCH_OLLAMA_MODEL` and optionally `OPENPATCH_OLLAMA_API_KEY`. If the
endpoint is empty or offline, the request returns an ordinary error and the
view shows a persistent "local model unavailable" message. Patch approval,
cache, reports and rollback never depend on the model.

## Trust and roadmap view

The **Trust & roadmap** view is a scorecard, not a certification claim:

- **Hardening** — 16 controls grouped by identity, supply chain, data/audit and
  operations, each marked shipped, next or design.
- **Market** — a directional comparison with other patch and vulnerability
  tools. It is public information, not a price sheet or procurement advice.
  Verify licensing and current limits before buying.
- **Sustainability** — the open-source covenant: the server, agent, console,
  patching, assessment, audit export and security fixes remain free, with no
  endpoint cap.
- **Roadmap** — now/next/later items, each tied to the risk it retires.

These are design statements, not a substitute for an independent penetration
test, backup restore drill or legal review.
