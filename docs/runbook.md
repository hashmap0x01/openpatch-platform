# Start-to-end runbook

This guide walks one operator from a fresh control plane to a verified, staged
patch rollout. It also explains the three rings that every installation seeds:
Canary, Pilot and Production.

![The in-app Runbook](screenshots/web-runbook.png)

## The three stages

| Stage | Ring | Who is in it | Default window | Failure budget | Reboot |
| --- | --- | --- | --- | --- | --- |
| 1 | Canary | One or two representative machines | Tuesday 02:00 | 2% | Prompt the user; deferral allowed |
| 2 | Pilot | A wider group of friendly users | Thursday 02:00 | 5% | Prompt the user; deferral allowed |
| 3 | Production | The rest of the fleet | Saturday 02:00 | 8% | Reboot automatically when required |

The windows are ordinary five-field cron expressions read in each ring's own
timezone. They are editable, so "Tuesday 02:00" can mean your local time. The
failure budget pauses the rollout when too many tasks fail. Auto-approve
severity is the ring's policy: as inventory arrives, updates at or above the
threshold are marked approved automatically. Approval alone installs nothing;
you still cache and push, and the window still gates the install.

### Why every endpoint went to Pilot

Earlier install examples included `OPENPATCH_RING=pilot` in the one-line
command. That placed every machine in Pilot, so Canary had no members and
Production stayed empty. A ring install is not a problem by itself — the problem
was that Pilot was the default.

The current build fixes that in three places:

- the installer starts in the first ring when no ring is named;
- the Deploy screen has a **Initial patch ring** picker that starts at Canary;
- remote push jobs use the first ring when the request does not name one.

### Existing endpoints

You do not need to reinstall an agent to change its ring:

1. Open **Endpoints**.
2. Set the ring filter to **Pilot**.
3. Tick the machines you want to move. The header checkbox selects everything
   currently shown.
4. In the selection bar choose **Canary** (or Production) and press **Move**.

Moving an endpoint changes which window and failure budget govern its next
work. It does not uninstall patches that are already installed, and queued work
follows the endpoint.

## How a patch moves through a ring

1. **Approve** — the update is allowed but nothing is installed.
2. **Attach cached** — an installer-backed update is matched to a verified local
   artifact. A Linux/Windows system update skips this step because the host's
   own package manager fetches it.
3. **Push** — an install task is queued. Unless **Push now** is ticked, it waits
   for the ring's maintenance window.
4. **Rollback** — the inverse operation is queued and the endpoint's real result
   is recorded.

Approval and push do not cascade between rings. When Canary has passed, move its
endpoints forward (or move a fresh group into Pilot) and repeat the same actions
there. Production is simply the last ring; it has no special automation that
pulls work from earlier stages.

## Test plan

### 1. Confirm the control plane

Open **Fleet overview**. The live badge should read `LIVE`, and
**Patch rings** should show three cards: Canary, Pilot and Production.

### 2. Enroll one test machine into Canary

1. **Deploy & directory → New token**. One use is enough.
2. Leave **Initial patch ring** on **Canary**.
3. Copy the command for the endpoint's OS and run it with administrator rights.

Linux or macOS:

```bash
curl -fsSL https://patch.example.lan/api/v1/agents/install.sh | \
  sudo OPENPATCH_TOKEN=op_enroll_your_token OPENPATCH_RING=canary bash
```

Windows (elevated PowerShell):

```powershell
$env:OPENPATCH_TOKEN="op_enroll_your_token"
$env:OPENPATCH_RING="canary"
iwr https://patch.example.lan/api/v1/agents/install.ps1 -UseBasicParsing | iex
```

The endpoint should appear under **Endpoints** within a minute, with its real
hostname, OS, software and hardening results.

### 3. Prove the pipeline without changing the host

Open the endpoint, go to **Missing patches**, and run the **Patch pipeline
self-test**. It downloads a harmless artifact, installs a marker through the
normal task path, reports the exit code, and then removes it with rollback. The
audit log records both steps.

### 4. Test a real patch in Canary

1. Pick a low-risk update and tick it.
2. **Approve selected**.
3. For an installer-backed patch, **Attach cached**. For a system update, go
   straight to the next step.
4. **Push selected** with **Push now** off, so the ring window is exercised.
5. Open **Patch rings**. The task appears as queued, then running, then done or
   failed. A failure shows the endpoint's own output.

To test the escape hatch, repeat with **Push now** ticked; the task is dispatched
without waiting for the window.

### 5. Test rollback

Use the self-test rollback, or **Rollback** on an installed patch. Confirm the
endpoint reports the real result and both the ring activity and audit trail show
it.

### 6. Promote to Pilot and Production

1. **Endpoints** → filter Canary → select the proven machines.
2. **Move** to Pilot.
3. Repeat approve/cache/push in Pilot and watch the activity.
4. Select the wider group, move it to Production, and repeat for the final push.

If a ring crosses its failure budget it pauses. Read the error panel, fix the
cause, then **Resume** or **Retry rollout** from the ring card. If the
maintenance window is closed, **Resume** queues the remaining work for the next
opening; **Run now** releases it immediately. A resume resets the failure
baseline so old failures do not re-pause the rollout on the next failure.

### 7. Exercise the rest of the console

- **Vulnerabilities**: CVE, KEV and EPSS triage from synced feeds.
- **Patch cache**: upload a small file, verify its SHA-256, then download it.
- **Patch cache → Air-gapped transfer**: export a signed bundle, import it back.
- **Security & access**: inspect the internal CA, certificates and sessions.
- **Audit & reports**: search the trail and download CSV/PDF reports.
- **AI copilot**: optional; connect a local OpenAI-compatible model and run a
  risk brief. It is disabled unless configured.

## When reporting back

Include the endpoint name, ring, OS, the button you pressed, the status you saw,
and the endpoint's own output from **Patch rings** for any failure. Note whether
the task waited for the window or used **Push now**. Windows and macOS install
paths and remote push are implemented but are not proven on real hardware in
this build.
