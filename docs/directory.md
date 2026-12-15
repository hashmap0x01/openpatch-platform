# Active Directory and LDAP

OpenPatch can read computer objects from an existing Active Directory or LDAP
domain, import them into rings, and optionally let directory users sign in to
the console.

Adding a directory is **not** a domain join. OpenPatch reads computer objects
that already exist; it never joins a machine to the domain and does not need
domain-join rights.

## Connection fields

The examples use `example.com` and `192.0.2.10`, which are placeholders. Replace
them with your own domain and server.

Saving or changing the directory connector needs `directory:write`, which is a
`super_admin` action. Use a signed-in super-admin session or the break-glass
`OPENPATCH_ADMIN_TOKEN` for the commands below; read-only and patch-operator
API tokens can test, discover and view the configuration but cannot save it.

| Field | Value |
| --- | --- |
| Host | `192.0.2.10` or `dc01.example.com` |
| Port | `389` for LDAP/StartTLS, `636` for LDAPS |
| Bind DN | `svc-openpatch@example.com` (UPN), `EXAMPLE\svc-openpatch` (NetBIOS), or `CN=svc-openpatch,CN=Users,DC=example,DC=com` |
| Password | The service account password. It is sealed once saved. |
| Base DN | `DC=example,DC=com`; blank uses the domain naming context |
| Computer filter | `(objectCategory=computer)` |

A Windows PC being joined to the domain uses the DNS name `example.com` with no
`http://`, no leading `\\` and no `DC=`. That step is separate from this form
and must happen before discovery can see the machine.

Port handling:

- `389` with `use_tls:false` is plain LDAP.
- `389` with `use_tls:true` upgrades with StartTLS.
- `636` with `use_tls:true` is LDAPS.

## Test and discover

The console's **Deploy & directory** view edits the connector and has **Test
connection** and **Discover computers** buttons.

```bash
curl -s -X POST "$BASE/api/v1/integrations/directory/test" \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H 'Content-Type: application/json' \
  -d '{"host":"192.0.2.10","port":389,"use_tls":false}'
```

Discovery uses Active Directory's indexed `(objectCategory=computer)` filter
and returns hostnames, DNS names/FQDNs, OUs, OS name/version, enabled state and
last logon. It pages in 500, 200 and 100-entry batches, keeps partial results
when a server caps a page, and falls back to `objectClass` when the primary
filter matches nothing. A blank base DN uses the RootDSE
`defaultNamingContext`.

```bash
curl -s -X POST "$BASE/api/v1/integrations/directory/discover" \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H 'Content-Type: application/json' \
  -d '{"host":"192.0.2.10","port":389,"use_tls":false,
       "bind_dn":"CN=svc-openpatch,OU=Service,DC=example,DC=com",
       "bind_password":"<secret>","base_dn":"DC=example,DC=com"}'
```

Save the integration and enable sync when the probe works:

```bash
curl -s -X PUT "$BASE/api/v1/integrations/directory" \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H 'Content-Type: application/json' \
  -d '{"host":"192.0.2.10","port":389,"use_tls":false,
       "bind_dn":"CN=svc-openpatch,OU=Service,DC=example,DC=com",
       "bind_password":"<secret>","base_dn":"DC=example,DC=com",
       "computer_filter":"(objectCategory=computer)",
       "ou_ring_mappings":[{"kind":"ou","match":"OU=Canary","ring":"canary","tag":"early"}],
       "sync_interval_seconds":3600,"enabled":true}'

curl -s -X POST "$BASE/api/v1/integrations/directory/sync" \
  -H "Authorization: Bearer $ADMIN_TOKEN"
```

## Discovery versus management

Discovery creates a **Pending enrollment** node for each computer object. It
does not install or enable the agent. To patch, reboot, roll back or otherwise
control a machine, install the OpenPatch agent or push it with the deployment
plan or GPO package. The host becomes **Online** only after the agent enrolls
and heartbeats.

Discovered computers remain **Unassigned** until an OU or group mapping rule
matches. Synced computers appear as nodes; agents still connect outbound to the
control plane, so the server needs no inbound LDAP or SMB access to endpoints.

## Group-to-role mapping

Map directory groups to console roles in the **Admin groups** field, for
example:

```text
OP-PatchOperators=patch_operator, OP-Admins=super_admin
```

Possible roles are `super_admin`, `patch_operator` and `security_auditor`. An
existing local account keeps its role when no group mapping matches. New
directory accounts are refused unless a mapping or an existing local account
grants a role; there is no implicit administrator.

The service account may be entered as a distinguished name, a UPN or
`DOMAIN\user`. The same three forms work for operator sign-in.

A failed bind returns the LDAP result code as an actionable message:

- HTTP 401 for wrong user credentials;
- HTTP 502 for an unreachable server or a bad service-account bind;
- HTTP 403 when the account authenticated but no group maps to a role.

Local password and token sign-in continue to work alongside directory sign-in.

## Server-side directory access

The browser dashboard never connects to Active Directory or LDAP directly; the
bind password and LDAP traffic stay on the control plane. **Test connection**
and **Discover computers** call the server, which performs the bind over plain
LDAP, StartTLS or LDAPS according to the saved integration. The status line says
`LIVE AD` after a successful server-side discovery.

The Deploy view starts with an empty discovery table and says no directory has
been contacted. A failed or empty search leaves an honest empty table instead of
inventing computers.

## Storage and security

The bind password is sealed with AES-256-GCM under `OPENPATCH_MASTER_KEY`. A
saved integration is not required to test: the test and discovery endpoints
also accept a probe body. A blank probe field reuses the saved value rather than
clearing it.

`OPENPATCH_DIRECTORY_HOST`, `OPENPATCH_DIRECTORY_PORT` and
`OPENPATCH_DIRECTORY_BASE_DN` set the defaults shown in the form. Every field
remains editable.

## Limits

- Anonymous RootDSE reads work, but most domains refuse anonymous subtree
  searches. Use a read-only service account for discovery.
- Plain LDAP on 389 is the default. Enable LDAPS or StartTLS when the directory
  supports it.
- Validate group mappings and discovery against your own directory before a
  production sync. The connector has been exercised against a lab Active
  Directory, not every vendor variant.
