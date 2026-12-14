#!/bin/sh
# Sample Docker container CPU/memory and Postgres blocked locks during a
# loadtest run against the Compose stack in docker-compose.yml.
#
#   ./scripts/benchmark-sampler.sh [seconds]
#
# Run from the directory that holds the Compose file. Samples every ~5 s and
# writes to stdout; redirect it to a file and stop it when the run ends.
set -eu
DURATION="${1:-180}"
END=$(( $(date +%s) + DURATION ))
while [ "$(date +%s)" -lt "$END" ]; do
  TS=$(date +%s)
  STATS=$(docker stats --no-stream --format '{{.Name}} {{.CPUPerc}} {{.MemUsage}}' \
    openpatch-server-1 openpatch-postgres-1 openpatch-redis-1 2>/dev/null | tr '\n' '|')
  echo "ts=$TS $STATS"
  LOCKS=$(docker compose exec -T postgres psql -U openpatch -d openpatch -Atc \
    'select count(*) from pg_locks where not granted' 2>/dev/null || echo unknown)
  echo "blocked_locks=$LOCKS"
  sleep 5
done
