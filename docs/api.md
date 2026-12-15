# API, scoped tokens and OpenAPI

The server exposes a JSON API and the dashboard on the same origin on port
3000. The complete, machine-readable description is generated from the server
route table and served without authentication at:

```bash
curl -s http://localhost:3000/api/v1/openapi.json | jq '.info, (.paths | keys | length)'
```

The document is OpenAPI 3.0.3 and includes every public, agent and operator
route, the permission each route requires (`x-openpatch-permission`), the
authentication scheme, and request/response examples for the operator and
agent flows. Because it is generated from the same route list that mounts the
handlers, it cannot drift from the running server.

## Authentication

| Credential | Header | Use |
| --- | --- | --- |
| Operator session | `Authorization: Bearer op_sess_...` | Browser dashboard and human operators. Created by `POST /api/v1/auth/login` (with TOTP when enabled), expires after `OPENPATCH_SESSION_TTL` (default 12h). |
| Scoped API token | `Authorization: Bearer op_api_...` | Daily automation: CI, scripts, schedulers and Prometheus. Scoped to `read-only` or `patch-operator`, optional expiry, revocable, last-used tracked, every use audited. |
| Break-glass admin token | `Authorization: Bearer $OPENPATCH_ADMIN_TOKEN` | Bootstrap, recovery and super-admin-only actions. It is a `super_admin` wildcard credential — keep it out of cron jobs and scripts. |
| Enrollment token | body `token` on `POST /api/v1/agents/register` | One-use, short-lived token that enrolls a new endpoint. |
| Agent secret | `X-Agent-Token: <secret>` or `Authorization: Bearer <secret>` | Per-endpoint credential returned once at registration. |
| Agent mTLS certificate | TLS client certificate | Optional transport identity for agents when `OPENPATCH_CLIENT_CA_FILE` is configured. |

The legacy `X-Admin-Token` header still works for the break-glass token.

### Scopes

API tokens map to a fixed permission set; they never receive `super_admin` and
cannot create, revoke or list API tokens, manage users, or change directory/AI
settings.

| Scope | Role permissions | Can do | Cannot do |
| --- | --- | --- | --- |
| `read-only` | `security_auditor` + `metrics:read` | Read endpoints, patches, vulnerabilities, rings, cache, feeds, reports, certificates, audit logs and `GET /metrics` | Any change, including creating enrollment or API tokens |
| `patch-operator` | `patch_operator` | Everything `read-only` can do except audit/metrics, plus approve/cache/push/roll back patches, manage rings, enrollment tokens, feeds, certificates and deployments | Manage users, API tokens, directory or AI settings |

Management of API tokens (`/api/v1/api-tokens`) requires the
`api_tokens:read` / `api_tokens:write` permissions, which only `super_admin`
holds (through the wildcard). Use a signed-in super-admin session or the
break-glass token to create tokens.

## Manage scoped API tokens

Create a token with a session or the break-glass token. The plaintext value is
returned once; the server stores only its SHA-256 hash, a display prefix and
metadata.

```bash
BASE=http://localhost:3000
# Sign in as a super_admin (or substitute the break-glass token).
SESSION=$(curl -s -X POST "$BASE/api/v1/auth/login" \
  -H 'Content-Type: application/json' \
  -d '{"email":"admin@corp.internal","password":"<password>"}' | jq -r .token)

# Read-only token for 90 days (a scraper or audit export).
READ_TOKEN=$(curl -s -X POST "$BASE/api/v1/api-tokens" \
  -H "Authorization: Bearer $SESSION" -H 'Content-Type: application/json' \
  -d '{"name":"prometheus-scraper","scope":"read-only","expires_in_days":90}' | jq -r .token)

# Patch-operator token that does not expire until revoked.
PATCH_TOKEN=$(curl -s -X POST "$BASE/api/v1/api-tokens" \
  -H "Authorization: Bearer $SESSION" -H 'Content-Type: application/json' \
  -d '{"name":"nightly-patch-runner","scope":"patch-operator","expires_in_days":0}' | jq -r .token)

# List tokens: metadata only, never hashes or plaintext.
curl -s "$BASE/api/v1/api-tokens" -H "Authorization: Bearer $SESSION" \
  | jq '.api_tokens[] | {id,name,scope,token_prefix,state,expires_at,last_used_at}'

# Use a scoped token.
curl -s "$BASE/api/v1/nodes?limit=5" -H "Authorization: Bearer $READ_TOKEN" | jq '.total'
curl -s "$BASE/metrics" -H "Authorization: Bearer $READ_TOKEN" | head
# Expected: HTTP 403, read-only cannot push.
curl -i -X POST "$BASE/api/v1/patches/approve/actions" \
  -H "Authorization: Bearer $READ_TOKEN" -H 'Content-Type: application/json' \
  -d '{"action":"push","node_id":"<node-id>"}'

# Revoke immediately. Later requests with the token answer 401.
curl -s -X DELETE "$BASE/api/v1/api-tokens/<token-id>" \
  -H "Authorization: Bearer $SESSION" | jq
```

`expires_in_days` accepts 1–730, or `0`/omitted for no expiry. Expired and
revoked tokens fail with `401`. Each successful use updates `last_used_at` and
`last_used_ip` and writes an `api_token.used` row to the append-only audit log
(actor `api_token:<prefix>`, with method, path and scope). Creating or revoking
a token writes `api_token.created` / `api_token.revoked`.

The same controls are in the dashboard under **Security & access → API
tokens**: create, copy once, see scope/expiry/last use and revoke.

## Operator flow

1. Sign in with an operator account (preferred) or the break-glass token.

   ```bash
   LOGIN=$(curl -s -X POST "$BASE/api/v1/auth/login" \
     -H 'Content-Type: application/json' \
     -d '{"email":"admin@corp.internal","password":"<password>"}')
   SESSION=$(echo "$LOGIN" | jq -r .token)
   echo "$LOGIN" | jq '{role, via, expires_at, mfa_required}'
   ```

   If the account has two-step sign-in, the response has `mfa_required: true`
   and a `challenge`; finish with `POST /api/v1/auth/mfa/verify`
   `{"challenge":"...","code":"123456"}`.

2. Read the fleet and act on a patch.

   ```bash
   curl -s "$BASE/api/v1/nodes?limit=50" \
     -H "Authorization: Bearer $PATCH_TOKEN" | jq '.nodes[] | {id, hostname, status, ring_id}'

   # Approve a discovered update, upload its cached artifact, then push it.
   curl -s -X POST "$BASE/api/v1/patches/approve/actions" \
     -H "Authorization: Bearer $PATCH_TOKEN" -H 'Content-Type: application/json' \
     -d '{"action":"approve","node_id":"<node-id>"}'

   curl -s -X POST "$BASE/api/v1/patches/approve/actions" \
     -H "Authorization: Bearer $PATCH_TOKEN" -H 'Content-Type: application/json' \
     -d '{"action":"push","node_id":"<node-id>","run_now":false}'
   ```

3. Pause or resume a ring rollout.

   ```bash
   curl -s -X POST "$BASE/api/v1/rings/canary/actions" \
     -H "Authorization: Bearer $PATCH_TOKEN" -H 'Content-Type: application/json' \
     -d '{"action":"pause"}' | jq '{ring_id, state, action}'
   ```

4. Inspect the audit trail of token use (read-only token or auditor session).

   ```bash
   curl -s "$BASE/api/v1/audit-logs?search=api_token&limit=20" \
     -H "Authorization: Bearer $READ_TOKEN" | jq '.audit_logs[]? // .[] | {action, actor_id, target_id}'
   ```

## Agent flow

Agents only make outbound requests. Enrollment uses a one-use token; after
registration every call uses the per-endpoint agent secret.

1. Issue a one-use enrollment token (a `patch-operator` API token can do this).

   ```bash
   ENROLL=$(curl -s -X POST "$BASE/api/v1/tokens" \
     -H "Authorization: Bearer $PATCH_TOKEN" -H 'Content-Type: application/json' \
     -d '{"note":"linux canary","expires_in_hours":24,"max_uses":1}' | jq -r .token)
   ```

2. Register the endpoint. The response returns the persistent `agent_secret`
   and, when the internal CA is enabled, the client certificate exactly once.

   ```bash
   curl -s -X POST "$BASE/api/v1/agents/register" \
     -H 'Content-Type: application/json' \
     -d '{"token":"'"$ENROLL"'","hostname":"lab-debian-13","os_type":"linux",
          "os_version":"Debian 13","arch":"amd64","agent_version":"0.4.1",
          "agent_privilege":"root","ring_id":"canary"}' | jq '{node_id, agent_secret}'
   ```

3. Heartbeat and report inventory.

   ```bash
   AGENT_SECRET='<agent_secret from register>'
   curl -s -X POST "$BASE/api/v1/agents/inventory" \
     -H "X-Agent-Token: $AGENT_SECRET" -H 'Content-Type: application/json' \
     -d '{"host":{"hostname":"lab-debian-13","os_type":"linux","os_version":"Debian 13"},
          "apps":[{"name":"openssl","version":"3.5.0-2","source_manager":"apt"}],
          "checks":[],"updates":[]}'
   ```

4. Sync v2 in one request: send presence and finished task results, receive
   claimed tasks. Set `"long_poll":true` to wait up to `long_poll_seconds`
   (default 25 s) for new work; gzip/deflate request bodies are accepted.

   ```bash
   curl -s -X POST "$BASE/api/v1/agents/sync" \
     -H "X-Agent-Token: $AGENT_SECRET" -H 'Content-Type: application/json' \
     -d '{"status":"online","arch":"amd64","os_type":"linux","agent_version":"0.4.1",
          "agent_privilege":"root","protocol":"v2","long_poll":false,
          "results":[{"task_id":"<task-id>","status":"succeeded","exit_code":0,"output":"..."}]}' \
     | jq '{protocol, tasks, heartbeat_interval_seconds, jitter_seconds}'
   ```

5. Older agents can still call `POST /api/v1/agents/heartbeat`,
   `GET /api/v1/agents/tasks` and
   `POST /api/v1/agents/tasks/{id}/result`. The agent self-update manifest is
   at `GET /api/v1/agents/releases/manifest`; an operator queues an update
   with `POST /api/v1/nodes/{id}/agent-update`.

## Errors and limits

Errors use one JSON shape:

```json
{"error":{"code":"forbidden","message":"role read-only cannot perform patches:write"}}
```

Common status codes: `400` invalid JSON/fields, `401` missing/expired/revoked
credential, `403` authenticated but lacking the permission, `404` not found,
`409` state conflict (paused ring, exhausted token), `422` rejected bundle
signature, `429` rate limited (with `Retry-After`). Agent endpoints use a
per-agent token bucket; sign-in uses a per-IP and per-email limiter.

## Related

- [Endpoints](endpoints.md) — agent installers, rings, rollback and bundles.
- [Deployment](deployment.md) — environment settings, TLS and production checklist.
- [Web console](web-console.md) — dashboard screens including API tokens.
- [Security](../SECURITY.md) — CA, RBAC and audit model.
