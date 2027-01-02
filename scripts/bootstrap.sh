#!/usr/bin/env bash
# Prepare a fresh checkout for Docker Compose.
#
#   ./scripts/bootstrap.sh
#   docker compose up -d --build
#
# The script creates .env from the documented example, fills every development
# placeholder with a random local value, and creates the data directories the
# server writes to. It never prints a secret and never overwrites a value the
# operator already changed. Run it again safely at any time.
set -euo pipefail
cd "$(dirname "$0")/.."

if ! command -v openssl >/dev/null 2>&1; then
    echo "openssl is required to generate local secrets." >&2
    exit 1
fi

if ! command -v docker >/dev/null 2>&1; then
    echo "Warning: docker not found in PATH. Install Docker Engine + Compose v2 before starting." >&2
fi
if command -v docker >/dev/null 2>&1 && ! docker compose version >/dev/null 2>&1; then
    echo "Warning: 'docker compose' not available. Install Docker Compose v2." >&2
fi

fresh_env=0
if [ ! -f .env ]; then
    cp .env.example .env
    fresh_env=1
    echo "Created .env from .env.example"
fi

get_value() {
    grep -m1 "^$1=" .env 2>/dev/null | cut -d= -f2- || true
}

replace_value() {
    key="$1"
    value="$2"
    tmp="$(mktemp)"
    KEY="$key" VALUE="$value" awk '
        BEGIN { done = 0 }
        index($0, ENVIRON["KEY"] "=") == 1 && !done {
            print ENVIRON["KEY"] "=" ENVIRON["VALUE"]
            done = 1
            next
        }
        { print }
        END { if (!done) print ENVIRON["KEY"] "=" ENVIRON["VALUE"] }
    ' .env >"$tmp"
    mv "$tmp" .env
}

fill_if_placeholder() {
    key="$1"
    placeholder="$2"
    value="$3"
    current="$(get_value "$key")"
    case "$current" in
        "" | "$placeholder" | change-me* | openpatch_dev_change_me)
            replace_value "$key" "$value"
            ;;
    esac
}

# Fill placeholders only when this run created .env. Replacing the database
# password or the master key later would lock the server out of an existing
# volume, so an existing .env is left exactly as the operator saved it.
if [ "$fresh_env" = "1" ]; then
    fill_if_placeholder OPENPATCH_ADMIN_TOKEN change-me-admin-token "$(openssl rand -hex 32)"
    fill_if_placeholder OPENPATCH_MASTER_KEY "" "$(openssl rand -base64 32)"
    fill_if_placeholder POSTGRES_PASSWORD openpatch_dev_change_me "$(openssl rand -hex 24)"

    # The server container runs as this host UID/GID so it can read the
    # bind-mounted CA key and write the patch cache. Default 1000 is wrong on
    # many Linux desktops and on macOS (usually 501).
    if [ "$(get_value OPENPATCH_UID)" = "1000" ] || [ -z "$(get_value OPENPATCH_UID)" ]; then
        replace_value OPENPATCH_UID "$(id -u)"
    fi
    if [ "$(get_value OPENPATCH_GID)" = "1000" ] || [ -z "$(get_value OPENPATCH_GID)" ]; then
        replace_value OPENPATCH_GID "$(id -g)"
    fi
else
    echo "Using the existing .env; existing values were left unchanged."
fi

# Docker would create these as root on first use; the non-root server could then
# not write its cache or read its CA key.
mkdir -p data/ca data/patch-cache data/bundles data/deployments certs
chmod 700 data/ca
chmod 600 .env

echo
echo "Local secrets and folders are ready (values were not printed)."
echo "Next steps:"
echo "  1) Review .env (set OPENPATCH_PUBLIC_URL / OPENPATCH_ALLOWED_ORIGIN / OPENPATCH_TIMEZONE for real deployments)"
echo "  2) Start:      docker compose up -d --build"
echo "  3) Health:     curl -fsS http://localhost:3000/api/v1/health"
echo "  4) Dashboard:  http://localhost:3000"
echo "  5) Docs:       docs/quickstart.md"
