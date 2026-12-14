#!/usr/bin/env bash
# OpenPatch — install or update the control plane inside a Debian LXC or VM.
#
# This is the second half of the Proxmox installer and also works on any
# Debian 12/13 host with internet access during installation:
#
#   bash -c "$(curl -fsSL https://raw.githubusercontent.com/hashmap0x01/openpatch-platform/main/proxmox/openpatch-inside.sh)"
#
# It installs Docker Engine, clones OpenPatch to /opt/openpatch-platform,
# creates local secrets, starts PostgreSQL + Redis + the Go server with the
# React dashboard on port 3000, and waits for a healthy API.
#
# Data lives in /opt/openpatch-platform/data and Docker volumes; updating keeps
# both. Nothing is exposed except the dashboard port.
set -Eeuo pipefail

APP="OpenPatch"
REPO_URL="${OPENPATCH_REPO_URL:-https://github.com/hashmap0x01/openpatch-platform}"
BRANCH="${OPENPATCH_BRANCH:-main}"
INSTALL_DIR="${OPENPATCH_DIR:-/opt/openpatch-platform}"
PORT="${OPENPATCH_PORT:-3000}"
PUBLIC_URL="${OPENPATCH_PUBLIC_URL:-}"
ADMIN_EMAIL="admin@openpatch.local"
ADMIN_PASSWORD=""
UPDATE=0
SKIP_BUILD=0
PORT_EXPLICIT=0

COLOR_G=$'\033[1;32m'; COLOR_Y=$'\033[1;33m'; COLOR_R=$'\033[1;31m'; COLOR_C=$'\033[1;36m'; COLOR_0=$'\033[0m'
msg()  { printf '%s\n' "${COLOR_C}==>${COLOR_0} $*"; }
ok()   { printf '%s\n' "${COLOR_G}  ✓${COLOR_0} $*"; }
warn() { printf '%s\n' "${COLOR_Y}  !${COLOR_0} $*"; }
die()  { printf '%s\n' "${COLOR_R}  ✗ $*${COLOR_0}" >&2; exit 1; }

usage() {
    cat <<EOF
${APP} in-container installer

Usage: openpatch-inside.sh [options]

  --repo <url>             Source repository (default: ${REPO_URL})
  --branch <name>          Git branch (default: ${BRANCH})
  --dir <path>             Install directory (default: ${INSTALL_DIR})
  --port <port>            Dashboard port (default: ${PORT})
  --public-url <url>       Stable dashboard URL used in agent installers
  --admin-email <email>    First administrator (default: ${ADMIN_EMAIL})
  --admin-password <pw>    Administrator password (default: generated, printed once)
  --update                 Pull the latest source and rebuild, keeping data
  --skip-build             Reuse the existing image (faster restart)
  -h, --help               Show this help
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --repo) REPO_URL="${2:?}"; shift 2 ;;
        --branch) BRANCH="${2:?}"; shift 2 ;;
        --dir) INSTALL_DIR="${2:?}"; shift 2 ;;
        --port) PORT="${2:?}"; PORT_EXPLICIT=1; shift 2 ;;
        --public-url) PUBLIC_URL="${2:?}"; shift 2 ;;
        --admin-email) ADMIN_EMAIL="${2:?}"; shift 2 ;;
        --admin-password) ADMIN_PASSWORD="${2:?}"; shift 2 ;;
        --update) UPDATE=1; shift ;;
        --skip-build) SKIP_BUILD=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) die "Unknown option: $1 (use --help)" ;;
    esac
done

[ "$(id -u)" -eq 0 ] || die "Run as root inside the container (or with sudo)."
command -v apt-get >/dev/null 2>&1 || die "This installer expects a Debian or Ubuntu system."

msg "${APP} installer"
command -v curl >/dev/null 2>&1 || { apt-get update -qq && apt-get install -y -qq curl ca-certificates; }
command -v git >/dev/null 2>&1 || apt-get install -y -qq git
command -v openssl >/dev/null 2>&1 || apt-get install -y -qq openssl

# --- Docker ---------------------------------------------------------------
if ! command -v docker >/dev/null 2>&1; then
    msg "Installing Docker Engine"
    curl -fsSL https://get.docker.com | sh >/dev/null
    systemctl enable --now docker >/dev/null 2>&1 || true
    ok "Docker installed"
else
    ok "Docker is already installed"
fi
docker compose version >/dev/null 2>&1 || die "The Docker Compose v2 plugin is missing. Install docker-compose-plugin and retry."
systemctl is-active --quiet docker || systemctl start docker >/dev/null 2>&1 || true

# --- Source ---------------------------------------------------------------
fresh_env=0
if [ -d "$INSTALL_DIR/.git" ]; then
    [ "$UPDATE" -eq 1 ] && msg "Update requested; keeping .env and data"
    msg "Updating source in ${INSTALL_DIR}"
    git -C "$INSTALL_DIR" remote set-url origin "$REPO_URL"
    git -C "$INSTALL_DIR" fetch --quiet origin "$BRANCH"
    git -C "$INSTALL_DIR" checkout --quiet "$BRANCH"
    git -C "$INSTALL_DIR" pull --quiet --ff-only origin "$BRANCH" || warn "Source was not fast-forwarded; keeping the local checkout"
elif [ -e "$INSTALL_DIR" ] && [ -n "$(ls -A "$INSTALL_DIR" 2>/dev/null)" ]; then
    die "${INSTALL_DIR} exists and is not an OpenPatch checkout. Choose another --dir."
else
    msg "Cloning ${REPO_URL}"
    mkdir -p "$(dirname "$INSTALL_DIR")"
    git clone --quiet --branch "$BRANCH" "$REPO_URL" "$INSTALL_DIR"
fi
cd "$INSTALL_DIR"

if [ ! -f docker-compose.yml ]; then
    die "${INSTALL_DIR}/docker-compose.yml is missing; the clone looks incomplete."
fi

# --- Configuration --------------------------------------------------------
if [ ! -f .env ]; then
    fresh_env=1
    cp .env.example .env
    ok "Created .env from the documented example"
fi

env_value() {
    grep -m1 "^$1=" .env 2>/dev/null | cut -d= -f2- || true
}

set_env() {
    key="$1"; value="$2"
    tmp="$(mktemp)"
    KEY="$key" VALUE="$value" awk '
        BEGIN { done = 0 }
        index($0, ENVIRON["KEY"] "=") == 1 && !done {
            print ENVIRON["KEY"] "=" ENVIRON["VALUE"]; done = 1; next
        }
        { print }
        END { if (!done) print ENVIRON["KEY"] "=" ENVIRON["VALUE"] }
    ' .env >"$tmp"
    mv "$tmp" .env
}

if [ "$fresh_env" = "1" ]; then
    [ -n "$ADMIN_PASSWORD" ] || ADMIN_PASSWORD="$(openssl rand -hex 12)"
    set_env OPENPATCH_BOOTSTRAP_EMAIL "$ADMIN_EMAIL"
    set_env OPENPATCH_BOOTSTRAP_PASSWORD "$ADMIN_PASSWORD"
    set_env OPENPATCH_UID "0"
    set_env OPENPATCH_GID "0"
    set_env SERVER_PORT "$PORT"
else
    ADMIN_PASSWORD="$(env_value OPENPATCH_BOOTSTRAP_PASSWORD)"
    if [ "$PORT_EXPLICIT" -eq 0 ]; then
        saved_port="$(env_value SERVER_PORT)"
        [ -n "$saved_port" ] && PORT="$saved_port"
    fi
    set_env SERVER_PORT "$PORT"
fi

if [ -z "$(env_value OPENPATCH_PUBLIC_URL)" ]; then
    if [ -n "$PUBLIC_URL" ]; then
        set_env OPENPATCH_PUBLIC_URL "$PUBLIC_URL"
    else
        host_ip="$(hostname -I 2>/dev/null | awk '{print $1}')"
        [ -n "$host_ip" ] && set_env OPENPATCH_PUBLIC_URL "http://${host_ip}:${PORT}"
    fi
fi
if [ -z "$(env_value OPENPATCH_TIMEZONE)" ] && command -v timedatectl >/dev/null 2>&1; then
    zone="$(timedatectl show -p Timezone --value 2>/dev/null || true)"
    [ -n "$zone" ] && [ "$zone" != "UTC" ] && set_env OPENPATCH_TIMEZONE "$zone"
fi
chmod 600 .env
ok "Local configuration is in place"

# --- Start ----------------------------------------------------------------
mkdir -p data/ca data/patch-cache data/bundles data/deployments certs
chmod 700 data/ca

if [ "$SKIP_BUILD" -eq 1 ] && docker image inspect openpatch-server >/dev/null 2>&1; then
    msg "Starting the stack without rebuilding"
    docker compose up -d --no-build
else
    msg "Building the dashboard and server image (first run takes a few minutes)"
    docker compose up -d --build
fi

msg "Waiting for the API to become healthy"
healthy=0
for _ in $(seq 1 90); do
    if curl -fsS "http://127.0.0.1:${PORT}/api/v1/health" >/dev/null 2>&1; then healthy=1; break; fi
    sleep 2
done
if [ "$healthy" -ne 1 ]; then
    warn "The API did not answer within three minutes. Recent server log:"
    docker compose logs --tail 40 server || true
    die "Installation did not become healthy. Fix the log above and run this script again."
fi

host_ip="$(hostname -I 2>/dev/null | awk '{print $1}')"
host_ip="${host_ip:-127.0.0.1}"
cat <<EOF

${COLOR_G}${APP} is running.${COLOR_0}

  Dashboard   http://${host_ip}:${PORT}
  Local API   http://127.0.0.1:${PORT}/api/v1/health
  Admin       ${ADMIN_EMAIL}
  Password    ${ADMIN_PASSWORD:-set in ${INSTALL_DIR}/.env}

  Source      ${INSTALL_DIR}
  Data        ${INSTALL_DIR}/data and the postgres-data Docker volume
  Admin token grep OPENPATCH_ADMIN_TOKEN ${INSTALL_DIR}/.env

Sign in from another computer with the email and password above. The automatic
localhost sign-in only works on the container itself. Install agents from the
Deploy screen; endpoints can stay on a closed LAN.

Update later:  bash ${INSTALL_DIR}/proxmox/openpatch-inside.sh --update
Logs:          docker compose -f ${INSTALL_DIR}/docker-compose.yml logs -f server
Stop:          docker compose -f ${INSTALL_DIR}/docker-compose.yml down
EOF
