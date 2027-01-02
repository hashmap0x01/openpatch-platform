# Backup and restore

## What to back up

| Data | Path | Required | Notes |
|---|---|---:|---|
| PostgreSQL | Docker volume `postgres-data` (or your external DB) | Yes | Contains nodes, patches, audit, users, settings |
| CA / cert material | `./data/ca` | Yes | Agent trust/mTLS material |
| Patch cache | `./data/patch-cache` | Recommended | Re-downloadable but expensive/time-consuming |
| Bundles/deployments | `./data/bundles`, `./data/deployments` | Recommended | Air-gap/import artifacts |
| Environment/secrets | `.env` | Yes | Master key, DB creds, tokens, URLs |
| TLS certs (if mounted) | `./certs` | Yes | Reverse proxy/app TLS |

Also back up `docker-compose*.yml` and the exact app version/tag.

## PostgreSQL backup

```bash
mkdir -p backups
docker compose exec -T postgres pg_dump -U "$POSTGRES_USER" "$POSTGRES_DB" > backups/openpatch-$(date +%F).sql
```

Or volume snapshot (stop writes first for consistency).

## Restore (same version preferred)

```bash
docker compose down
# restore .env and ./data/ca first
# restore postgres volume or:
docker compose up -d postgres
cat backups/openpatch-YYYY-MM-DD.sql | docker compose exec -T postgres psql -U "$POSTGRES_USER" "$POSTGRES_DB"
docker compose up -d --build
curl -fsS http://localhost:3000/api/v1/health
```

## Notes

- Keep `OPENPATCH_MASTER_KEY` unchanged when restoring sealed secrets (directory bind passwords, AI key etc.). If lost, re-enter those secrets.
- Test restore on a staging host.
- For upgrades, backup before `docker compose up -d --build`; migrations run on start and are append-only.
