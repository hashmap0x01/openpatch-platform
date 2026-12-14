# Capacity benchmarks

The `loadtest` harness (`loadtest/`) drives a synthetic fleet against a
disposable OpenPatch server. It creates enrollment tokens, registers agents,
posts each agent's first inventory, then runs the normal agent cycle
(heartbeat, task poll, periodic inventory) for a fixed duration and reports
latency percentiles, throughput, errors and the server's `/metrics` delta.

**Never point it at a production server.** A run creates enrollment tokens,
nodes, inventories and audit rows, and stub-completes any task it is given
(without downloading or installing anything). Use a throwaway stack.

## Harness

```bash
make loadtest                 # builds ./openpatch-loadtest
# or: cd loadtest && go build -o ../openpatch-loadtest .

OPENPATCH_ADMIN_TOKEN=... ./openpatch-loadtest \
  -server http://192.168.1.180:3100 \
  -nodes 5000 -interval 30s -duration 120s \
  -apps 150 -updates 5 -checks 10 -concurrency 64 \
  -jitter 0 -prefix base -run-id n5000 \
  -json /tmp/loadtest-n5000.json
```

Flags (see `-h`): `-nodes`, `-interval` (agent heartbeat/task-poll cadence),
`-duration`, `-jitter` (per-agent random phase offset; 0 matches agents today),
`-inventory-interval`, `-apps`/`-updates`/`-checks` (synthetic payload size),
`-concurrency` (enrollment workers), `-timeout`, `-metrics` (scrape `/metrics`
before/after), `-complete-tasks` (stub result POSTs), `-json`.

The server caps `max_uses` at 100 per enrollment token, so the harness creates
`ceil(nodes/100)` tokens itself through the admin API.

For container-level CPU, memory and lock samples while a run is in progress,
`scripts/benchmark-sampler.sh <seconds>` writes one sample every ~5 s; it
expects the Compose service names from `docker-compose.yml`.

## Baseline environment (2026-12-15)

- Server under test: `dev-vps` (192.168.1.180), 4 vCPU, 7.9 GB RAM, shared with
  idle unrelated containers; Docker 29.10.1, Compose 5.8.1.
- Deployment: `docker compose` from tag `v0.4.1` (single Go server + embedded
  dashboard), `openssl`-free plain HTTP on port 3100, PostgreSQL 18-alpine,
  Redis 7-alpine, `OPENPATCH_FEED_SYNC=false` to isolate patch/inventory API
  load from feed jobs. Fresh database volume before each size.
- Load generator: `loadtest` running on the workstation over the LAN.
- Workload: 30 s interval, no jitter (all agents tick together, as the real
  agent does today), 120 s steady window after enrollment, 150 packages, 5
  pending updates and 10 hardening checks per inventory, enrollment concurrency
  64. Sizes run in ascending order, each with a clean database.

## Baseline results (v0.4.1, single server, 4 vCPU)

| Nodes | Enroll all | Steady RPS | Requests | Client errors | Heartbeat p50/p95/p99 (ms) | Task poll p50/p95/p99 (ms) | Register p50 (ms) | Inventory p50 (ms) |
| ---: | ---: | ---: | ---: | ---: | --- | --- | ---: | ---: |
| 200 | 8.2 s | 11.7 | 1,602 | 0 | 156 / 219 / 229 | 164 / 307 / 321 | 604 | 1,420 |
| 1,000 | 34.3 s | 58.3 | 8,010 | 0 | 1,282 / 1,860 / 2,341 | 719 / 1,277 / 1,544 | 550 | 1,193 |
| 5,000 | 161.3 s | 291.0 | 40,050 | 19 (0.047%) | 6,639 / 12,522 / 14,171 | 7,487 / 12,822 / 15,518 | 551 | 1,120 |

Notes: client errors at 5,000 were 19 transport resets on heartbeat requests;
the run itself completed with all 5,000 agents enrolled. The 500 responses at
the end of each run come from the harness cancelling in-flight requests at the
steady-window cutoff; the server logs those cancellations as `ERROR` and HTTP
500 (see findings).

Server-side resource samples (Docker stats every ~5 s, 4 vCPU):

| Nodes | Server peak CPU | Server avg CPU | Postgres peak CPU | Postgres avg CPU | Max blocked locks | Server RSS | Postgres RSS |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1,000 | 128% | 26% | 389% | 73% | 2 | 60 MB | 183 MB |
| 5,000 | 168% | 77% | 510% | 228% | 7 | 275 MB (ended at 275; ~25 MB during early enrollment) | 257 MB |

200-node CPU samples were partial (sampler restarted mid-run); the observed
peak was Postgres ~418% during enrollment and ~100% on a synchronized cycle.

## Findings

1. **Latency grows super-linearly with synchronized bursts.** Heartbeat p50
   went 156 ms (200 nodes) → 1.28 s (1,000) → 6.64 s (5,000). Every heartbeat
   does an `UPDATE nodes ... last_seen` plus a pending-patch count subquery, and
   every task poll resolves the agent secret and runs the task-claim CTE, all in
   the same 30 s instant for the whole fleet. Postgres reached ~4-5 cores busy
   while the Go server stayed near one core, so the database write path is the
   bottleneck, not the HTTP tier. This is the exact target of T0.5 (sync v2,
   jitter, long-poll) and T0.6 (Redis presence, batched last_seen, async result
   processing).
2. **Enrollment and inventory are expensive per agent.** Registration costs a
   CA certificate issuance, audit insert and node upsert (p50 ~0.5 s; p95 up to
   1.6 s), and a 150-package inventory costs ~1.1-1.4 s p50. Enrolling 5,000
   agents at concurrency 64 took 161 s. Batch rollouts or fleet-wide
   reinstalls will be slow and should be paced.
3. **Client cancellation is logged as server failure.** When the load
   generator stops, in-flight heartbeats report `context canceled` and the
   server answers HTTP 500 and logs `ERROR` (83 responses at 1,000 nodes, ~3,160
   at 5,000). Request-context cancellation should be a quiet client cancel
   (e.g. 499/aborted, no error log). Added to T0.6.
4. **Health endpoint can miss its own timeout under load.** At 5,000 nodes,
   two `/healthz` probes hit the 2 s internal timeout and returned 503 while the
   synchronized cycle was running. The health check (and Docker healthcheck)
   must not depend on a slow database path; added to T0.6.
5. **Server memory rose to 275 MB RSS during the 5k run** (from ~25 MB early
   on), consistent with thousands of queued/cancelled handlers holding buffers.
   Worth re-checking after the async result/presence work in T0.6.
6. **No data loss or write errors.** All 5,000 agents enrolled, no request
   failed with a 4xx/5xx during steady windows apart from the health and
   cancellation artifacts above; blocked locks stayed ≤ 7.

## Sync v2 + presence fast path results (T0.5/T0.6, 2026-12-15)

The same matrix was re-run after sync v2, Redis presence and the result worker
pool landed. Flags: `-protocol v2 -gzip -jitter 15s`, otherwise identical
(30 s interval, 120 s steady window, 150 packages / 5 updates / 10 checks,
enrollment concurrency 64, fresh database per size). The harness was run on
the same 4 vCPU `dev-vps` host over loopback instead of the workstation: the
baseline client over the LAN/workstation added its own noise (enrollment and
latency swings when the workstation was busy or on Wi-Fi), while loopback
measures server latency without that confound. Jitter is the new default
(`OPENPATCH_SYNC_JITTER=15s`), deterministically derived from `hash(node_id)`,
so an effective sync cycle is 30-45 s.

| Nodes | Enroll all | Steady RPS | Requests | Client errors | Sync p50/p95/p99 (ms) | Register p50 (ms) | Inventory p50 (ms) |
| ---: | ---: | ---: | ---: | ---: | --- | ---: | ---: |
| 200 | 6.0 s | 5.95 | 1,116 | 0 | 3.1 / 10.4 / 18.8 | 554 | 989 |
| 1,000 | 38.7 s | 29.0 | 5,491 | 0 | 2.8 / 11.8 / 28.6 | 619 | 1,496 |
| 5,000 | 169.2 s | 146.0 | 27,572 | 0 | 3.3 / 22.4 / 57.0 (max 401) | 540 | 1,280 |

Steady-window resource samples (sampler filtered to the steady window only,
16 samples per size; baseline table above included enrollment in its sampling
window, so the reduction is larger than a naive comparison suggests):

| Nodes | Server CPU avg/max | Postgres CPU avg/max | Redis CPU avg/max | Max blocked locks | Server RSS max/end | Postgres RSS max |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 200 | 2.0% / 14.5% | 2.3% / 12.7% | 2.6% / 14.9% | 0 | 31.9 / 31.7 MB | 190 MB |
| 1,000 | 6.3% / 13.8% | 4.0% / 11.7% | 3.4% / 16.4% | 0 | 37.7 / 37.7 MB | 252 MB |
| 5,000 | 27.6% / 59.1% | 20.0% / 89.2% | 11.1% / 20.8% | 0 | 43.6 / 43.6 MB | 360 MB |

### Target check (5,000 nodes)

- Sync/heartbeat p50 < 200 ms, p95 < 500 ms, p99 < 1 s: **met** — 3.3 / 22.4 /
  57.0 ms.
- Zero transport resets, zero 5xx/cancellation failures: **met** — 0 errors in
  27,572 requests; all 17,522 sync requests logged HTTP 200; server logs had 0
  ERROR lines.
- Postgres CPU < ~150%, server < ~100% on 4 vCPU, blocked locks 0, server RSS
  < ~100 MB: **met** — Postgres avg 20% / max 89%, server avg 28% / max 59%,
  0 blocked locks, server RSS 31-44 MB across sizes (vs 275 MB in baseline).
- Health probes healthy (< 200 ms) during synchronized cycles: **met** — in a
  separate 1,000-node `-jitter 0` burst test (sync p50 531 ms p95 935 ms), 259
  `/healthz` probes all returned 200: p50 1.69 ms, p95 9.63 ms, max 46.8 ms.
  `/healthz` is now a dependency-free liveness probe; dependency readiness is
  `/api/v1/health`.
- 5,000-node enrollment within 2x of v0.4.1 per-agent time: **met** — 169 s
  vs 161 s (+5%).
- No per-sync PostgreSQL write: the sync handler writes presence to Redis
  (`openpatch:presence:<node>` TTL 15 m, dirty set) and a 5 s loop flushes dirty
  nodes in bulk `UPDATE ... FROM unnest(...)` batches of up to 1,000; results
  are queued to an 8-worker pool (queue 4,096). Legacy `/heartbeat` falls back
  to the equivalent Redis path when Redis is configured.

### Long-poll and fallback verification

- 200 agents, `-protocol v2 -long-poll -gzip -jitter 15s -dispatch-probe`,
  interval 60 s, 140 s steady: 401 sync requests (~2.0 per agent over the
  window, i.e. one per ~60-75 s), 0 errors, sync hold p50 25.00 s. A
  pipeline-test task pushed to agent 0 was received and started **44 ms**
  after the operator POST (target < 1 s); 1 task stubbed.
- Legacy protocol preserved: 20-agent `-protocol v1` smoke (10 s interval,
  12 s window): 81 requests, 0 errors; heartbeat p50 76.6 ms, tasks 11.9 ms.
- Real agent binary (built from the branch) enrolled against the disposable
  stack and ran the v2 loop through `/api/v1/agents/sync` with long-poll and
  inventory upload; server logged 200 responses and no errors.
- The agent waits a deterministic boot jitter (hash of node id, up to 15 s)
  before its first sync, then follows the server-advertised jitter; it disables
  long-poll after a 429/5xx and falls back to the legacy loop if the server
  answers 404/405 to `/agents/sync`.

### Why the tail disappeared

- One request per cycle instead of three (heartbeat + tasks + separate result).
- Redis holds ephemeral presence, the secret→node cache, the ensure-tasks
  throttle, wakeup pub/sub and per-agent token buckets; the sync handler does
  no PostgreSQL writes and no pending-count joins.
- `ensureTasks` short-circuits on an indexed EXISTS for idle endpoints and is
  throttled per node (120 s); scheduled window openings get a deterministic
  per-node offset (default 10 min, `OPENPATCH_WINDOW_JITTER`) so a fleet does
  not start installing at the same second.
- The 15 s deterministic sync jitter spreads each wave over 15 s instead of
  the 5 s default first tried; with 5,000 nodes the 5 s window still saturated
  the 4 vCPU host (p95 in the multi-second range), while 15 s leaves headroom
  (p95 22 ms). Tune `OPENPATCH_SYNC_JITTER` down only with more server capacity.

Reproducibility notes: container sampling (`scripts/benchmark-sampler.sh`) and
the Compose service names assume the stack in `docker-compose.yml`. Keep the
server host idle apart from OpenPatch when quoting numbers, and always record
the tag/commit, host size and flag set alongside the results.
