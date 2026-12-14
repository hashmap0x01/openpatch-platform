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

## Targets for the T0.5/T0.6 follow-up

Re-run this exact matrix (same sizes, flags and fresh-DB protocol) after sync v2
and the presence fast path land, and update the tables above with a comparison:

- 5,000 nodes: heartbeat p50 < 200 ms, p95 < 500 ms, p99 < 1 s; zero transport
  resets; zero 5xx from expired/cancelled clients (only expected cancellation
  handling).
- 5,000 nodes: Postgres CPU below ~150% and server below ~100% on 4 vCPU during
  a steady cycle; blocked locks 0; server RSS stable under ~100 MB.
- Health probes stay healthy (< 200 ms) during synchronized cycles.
- Enrollment of 5,000 nodes scales linearly with concurrency without more than
  2x the v0.4.1 per-agent time.

Reproducibility notes: container sampling (`scripts/benchmark-sampler.sh`) and
the Compose service names assume the stack in `docker-compose.yml`. Keep the
server host idle apart from OpenPatch when quoting numbers, and always record
the tag/commit, host size and flag set alongside the results.
