# Security hardening quick start

This slice adds three opt-in layers on top of the existing control plane:

- an internal ECDSA P-256 CA that issues per-agent client certificates and a signed CRL;
- local or directory-backed sign-in with role permissions and a tamper-evident audit trail;
- an optional AD/LDAP connector whose bind password is sealed with AES-256-GCM.

Nothing here is required for a local demo. The console keeps working with demo data or an admin token.

## 1. Configure the server

```bash
# run from the repository root
cp .env.example .env
# Set at least OPENPATCH_ADMIN_TOKEN and OPENPATCH_MASTER_KEY.
# Generate the master key with:
openssl rand -base64 32

# Create the first local super_admin (remove these two lines after the first start):
# OPENPATCH_BOOTSTRAP_EMAIL=admin@corp.internal
# OPENPATCH_BOOTSTRAP_PASSWORD=<at least 10 characters>

docker compose up -d --build
curl -s http://localhost:3000/api/v1/health
```

`OPENPATCH_CA_DIR` defaults to `/data/ca` inside the server container and is
mounted from `data/ca`; the CA private key never leaves that volume. TLS is
optional but recommended: mount certificates under `certs/` and set
`OPENPATCH_TLS_CERT_FILE`, `OPENPATCH_TLS_KEY_FILE` and, for agent client-cert
verification, `OPENPATCH_CLIENT_CA_FILE`.

## 2. Enroll an agent and rotate its certificate

```bash
# Break-glass token from .env; used here once to create a scoped credential.
ADMIN_TOKEN='change-me-admin-token'

# Create a patch-operator API token for the examples (see docs/api.md). Use a
# read-only token for inspection and keep the shared admin token out of scripts.
OP_TOKEN=$(curl -s -X POST http://localhost:3000/api/v1/api-tokens \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"name":"security-guide","scope":"patch-operator","expires_in_days":30}' \
  | jq -r .token)

# Issue a one-use enrollment token.
ENROLL=$(curl -s -X POST http://localhost:3000/api/v1/tokens \
  -H "Authorization: Bearer $OP_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"note":"linux canary","expires_in_hours":24,"max_uses":1}' \
  | jq -r .token)

# Run one agent. It enrolls, stores the certificate state under
# OPENPATCH_DATA_DIR (default /var/lib/openpatch) and then heartbeats.
cd ../agent
OPENPATCH_SERVER_URL=http://localhost:3000 \
OPENPATCH_DATA_DIR=/tmp/openpatch-agent \
OPENPATCH_ENROLLMENT_TOKEN="$ENROLL" \
go run .
```

The agent renews automatically when the certificate is within 14 days of
expiry. To inspect or revoke certificates:

```bash
curl -s http://localhost:3000/api/v1/certificates \
  -H "Authorization: Bearer $OP_TOKEN" | jq '.certificates[] | {serial,hostname,state,expires_at}'

SERIAL=1234567890 # from the previous command
curl -s -X POST "http://localhost:3000/api/v1/certificates/$SERIAL/revoke" \
  -H "Authorization: Bearer $OP_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"reason":"key_compromise"}'

curl -s http://localhost:3000/api/v1/pki/crl.pem \
  | openssl crl -inform PEM -text -noout
```

## 3. Test RBAC

The admin token is a `super_admin` break-glass credential. For real operators,
sign in with a local or directory account; for automation, create a scoped
`op_api_` token (`read-only` or `patch-operator`) under **Security & access →
API tokens**. Session tokens start with `op_sess_` and expire after
`OPENPATCH_SESSION_TTL` (default 12h). The machine-readable API description is
at `GET /api/v1/openapi.json`; full examples are in [docs/api.md](docs/api.md).

```bash
LOGIN=$(curl -s -X POST http://localhost:3000/api/v1/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"email":"admin@corp.internal","password":"<bootstrap password>"}')
SESSION=$(echo "$LOGIN" | jq -r .token)
echo "$LOGIN" | jq '{role,via,expires_at}'

curl -s http://localhost:3000/api/v1/auth/me \
  -H "Authorization: Bearer $SESSION" | jq

# Create an auditor, then prove they cannot create enrollment tokens.
curl -s -X POST http://localhost:3000/api/v1/users \
  -H "Authorization: Bearer $SESSION" \
  -H 'Content-Type: application/json' \
  -d '{"email":"auditor@corp.internal","display_name":"Security Auditor","password":"long-enough-password","role":"security_auditor"}'

AUDIT_LOGIN=$(curl -s -X POST http://localhost:3000/api/v1/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"email":"auditor@corp.internal","password":"long-enough-password"}')
AUDIT_SESSION=$(echo "$AUDIT_LOGIN" | jq -r .token)

# Expected: HTTP 403, because security_auditor has no tokens:write permission.
curl -i -X POST http://localhost:3000/api/v1/tokens \
  -H "Authorization: Bearer $AUDIT_SESSION" \
  -H 'Content-Type: application/json' \
  -d '{"note":"must fail"}'

# Expected: HTTP 200, because security_auditor has audit:read.
curl -s "http://localhost:3000/api/v1/audit-logs?limit=5" \
  -H "Authorization: Bearer $AUDIT_SESSION" | jq '.audit_logs | length'
```

Sign-ins, permission denials, user changes, certificate issuance/rotation/
revocation, directory test/sync and directory config changes are written to
`audit_logs`. Passwords and session tokens are never logged; tokens are stored
as SHA-256 hashes.

## 4. Configure optional AD / LDAP

The connector is disabled until `enabled` is true and the server is restarted
only if you change `OPENPATCH_MASTER_KEY`. Saving the bind password requires the
master key. For a test directory:

```bash
docker run --rm -d --name openpatch-ldap -p 1389:389 \
  -e LDAP_ORGANISATION=Corp -e LDAP_DOMAIN=corp.internal \
  -e LDAP_ADMIN_PASSWORD='admin-password' osixia/openldap:1.5.0
```

Save the integration (use your real host and service account). Saving needs
`directory:write`, which only a super admin holds; use an admin session or the
break-glass token for these writes:

```bash
# Optional: pin a private CA instead of relying on system trust.
CA=$(awk '{printf "%s\\n",$0}' corp-ca.pem)
jq -n --arg ca "$CA" '{
  host:"ldap.corp.internal", port:636, use_tls:true, tls_ca_pem:$ca,
  bind_dn:"CN=svc-openpatch,OU=Service,DC=corp,DC=internal",
  bind_password:"service-account-password",
  base_dn:"DC=corp,DC=internal",
  ou_ring_mappings:[
    {kind:"ou",match:"OU=Canary",ring:"canary",tag:"early"},
    {kind:"ou",match:"OU=Workstations",ring:"production",tag:""}
  ],
  group_role_mappings:[
    {group:"OP-PatchOperators",role:"patch_operator"},
    {group:"OP-SecurityAuditors",role:"security_auditor"}
  ],
  user_filter:"(sAMAccountName=*)",
  computer_filter:"(objectCategory=computer)",
  username_attribute:"sAMAccountName",
  sync_interval_seconds:1800,
  enabled:true
}' > /tmp/openpatch-directory.json

curl -s -X PUT http://localhost:3000/api/v1/integrations/directory \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H 'Content-Type: application/json' \
  --data @/tmp/openpatch-directory.json | jq '.integration | {host,enabled,secret_set,tls_verify}'

curl -s -X POST http://localhost:3000/api/v1/integrations/directory/test \
  -H "Authorization: Bearer $ADMIN_TOKEN" | jq

curl -s -X POST http://localhost:3000/api/v1/integrations/directory/discover \
  -H "Authorization: Bearer $ADMIN_TOKEN" | jq

curl -s -X POST http://localhost:3000/api/v1/integrations/directory/sync \
  -H "Authorization: Bearer $ADMIN_TOKEN" | jq
```

Directory users sign in through the same `POST /api/v1/auth/login` route; the
server tries the local password first and then LDAP. The bind/account may be a
DN, a UPN or `DOMAIN\user`. A directory user with no mapped
`group_role_mappings` entry is refused with HTTP 403 unless an existing local
account already has a role; the server never grants administrator access
implicitly. The console exposes the same mapping as the **Admin groups** field
(`Group=role`, comma separated). Sync maps OUs/groups to ring ids or ring
display names (`Canary` becomes `canary`), imports discovered computers as
offline nodes, and writes every directory test, discovery, save and sync to the
audit trail.

Disable the connector at any time without deleting its config:

```bash
jq '.enabled = false | del(.bind_password)' /tmp/openpatch-directory.json \
  > /tmp/openpatch-directory-off.json
curl -s -X PUT http://localhost:3000/api/v1/integrations/directory \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H 'Content-Type: application/json' \
  --data @/tmp/openpatch-directory-off.json | jq '.integration.enabled'
```

## 5. Optional AI copilot

The copilot is advisory and does not receive a write tool.

- Prefer a model endpoint on the management network, configured from the
  dashboard or with `OPENPATCH_OLLAMA_URL` / `_MODEL`. A saved API key is
  sealed with AES-256-GCM under `OPENPATCH_MASTER_KEY`, is never returned by
  the read API, and is not stored in the browser.
- The prompt contains fleet counts, CVE ids, ring names and failure text. It does
  not contain agent secrets, bind passwords, API keys or personal data.
- Model output never approves, caches, pushes or rolls back. Those remain
  authenticated operator actions with their own audit rows.
- Treat package names and log lines as untrusted text. Keep the system prompt's
  no-tool / no-secret rules and run a prompt-injection corpus before enabling a
  provider.
- If the model is unavailable, patch, VAPT and reporting continue normally. The
  console returns a clearly labelled deterministic local analysis and shows the
  model error under the answer.

## 6. AI copilot guardrails

The copilot is optional and advisory. Keep it that way:

- Prefer a model endpoint on the management network (Ollama, vLLM, LM Studio) or
  the control plane's configured model. A hosted API is opt-in.
- The prompt carries fleet counts, CVE ids, ring names and failure text. Never
  include agent secrets, bind passwords, API keys or personal data.
- Keep keys on the control plane. The dashboard sends a new key once to the
  server, which seals it; it has no direct-provider mode and never stores a
  provider key in the browser.
- Treat package names, log lines and vendor text as untrusted data. The system
  prompt says so, and the model has no tool that can approve, cache, push or
  roll back.
- Review any generated install recipe, command or maintenance note before use.
  A model answer is not a change record.
- If the model is unavailable, the console falls back to deterministic local
  analysis and patching continues. Never make rollout depend on the model.
