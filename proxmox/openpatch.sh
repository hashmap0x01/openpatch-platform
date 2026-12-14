#!/usr/bin/env bash
# OpenPatch — unattended Proxmox VE installer.
#
# Creates one dedicated Debian LXC container and installs the OpenPatch
# control plane inside it. Two install modes are available:
#
#   package  install a prebuilt .deb (fast, no Docker, PostgreSQL + Redis from
#            Debian, recommended for a test cluster)
#   docker   clone the source and build the Compose stack (the public default)
#
# Typical unattended run on a Proxmox VE host, as root:
#
#   bash openpatch.sh --unattended --ctid 130 --hostname openpatch \
#     --package-file /root/openpatch-server_0.4.0-3_amd64.deb
#
# Or let the script fetch a published package:
#
#   bash openpatch.sh --unattended --package-url https://example/openpatch-server.deb
#
# The container is unprivileged and does not touch any existing guest. The
# script prints the dashboard address and where to read the generated password.
# MIT licensed; read it before running.
set -Eeuo pipefail

APP="OpenPatch"
REPO_URL="${OPENPATCH_REPO_URL:-https://github.com/hashmap0x01/openpatch-platform}"
BRANCH="${OPENPATCH_BRANCH:-main}"
RAW_BASE="${OPENPATCH_RAW_BASE:-https://raw.githubusercontent.com/hashmap0x01/openpatch-platform/${BRANCH}}"
CTID=""
HOSTNAME="openpatch"
CORES=2
RAM=2048
DISK=16
STORAGE=""
BRIDGE="vmbr0"
NET="dhcp"
GATEWAY=""
CT_PASSWORD=""
ADMIN_EMAIL="${OPENPATCH_ADMIN_EMAIL:-admin@openpatch.local}"
ADMIN_PASSWORD="${OPENPATCH_ADMIN_PASSWORD:-}"
PORT=3000
ASSUME_YES=0
UNATTENDED=0
UNPRIVILEGED=1
INSIDE=0
MODE=""
PACKAGE_FILE=""
PACKAGE_URL="${OPENPATCH_PACKAGE_URL:-}"
PACKAGE_SHA256="${OPENPATCH_PACKAGE_SHA256:-}"

COLOR_G=$'\033[1;32m'
COLOR_Y=$'\033[1;33m'
COLOR_R=$'\033[1;31m'
COLOR_C=$'\033[1;36m'
COLOR_0=$'\033[0m'
msg() { printf '%s\n' "${COLOR_C}==>${COLOR_0} $*"; }
ok() { printf '%s\n' "${COLOR_G}  ✓${COLOR_0} $*"; }
warn() { printf '%s\n' "${COLOR_Y}  !${COLOR_0} $*"; }
die() { printf '%s\n' "${COLOR_R}  ✗ $*${COLOR_0}" >&2; exit 1; }

usage() {
    cat <<EOF
${APP} Proxmox installer (unattended)

Usage: openpatch.sh [options]

Container
  --ctid <id>            Container ID (default: next free id)
  --hostname <name>      Container host name (default: ${HOSTNAME})
  --cores <n>            CPU cores (default: ${CORES})
  --ram <mb>             Memory in MB (default: ${RAM})
  --disk <gb>            Disk size in GB (default: ${DISK})
  --storage <name>       Proxmox storage for the root disk (default: auto)
  --bridge <name>        Network bridge (default: ${BRIDGE})
  --ip <cidr|dhcp>       Static address, e.g. 192.168.1.50/24 (default: dhcp)
  --gateway <ip>         Gateway when a static address is used
  --password <password>  Root password inside the container
  --privileged           Create a privileged container (off by default)

Install
  --package-file <path>  Local .deb on this Proxmox host (package mode)
  --package-url <url>    Download a .deb inside the container (package mode)
  --sha256 <hex>         Verify the downloaded package
  --docker               Clone and build the Docker Compose stack
  --admin-email <email>  First dashboard administrator (default: ${ADMIN_EMAIL})
  --admin-password <pw>  Dashboard password (default: generated and stored once)
  --port <port>          Dashboard port (default: ${PORT})
  --repo <git url>       Source repository for Docker mode
  --branch <name>        Git branch for Docker mode
  --inside               Install on this machine instead of creating a container
  --unattended           No prompts; fail instead of asking (also -y)
  -y, --yes              Do not ask for confirmation
  -h, --help             Show this help

Examples
  # Test a package you built on the Proxmox host itself
  bash openpatch.sh --unattended --ctid 130 \\
    --package-file /root/openpatch-server_0.4.0-3_amd64.deb

  # Fixed address and a chosen administrator
  bash openpatch.sh -y --ip 192.168.1.230/24 --gateway 192.168.1.1 \\
    --package-url https://internal.example/openpatch-server.deb \\
    --admin-email ops@example.internal

The container needs internet access during installation for Debian packages.
After installation the dashboard and agents work entirely on the LAN.
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --ctid) CTID="${2:?}"; shift 2 ;;
        --hostname) HOSTNAME="${2:?}"; shift 2 ;;
        --cores) CORES="${2:?}"; shift 2 ;;
        --ram) RAM="${2:?}"; shift 2 ;;
        --disk) DISK="${2:?}"; shift 2 ;;
        --storage) STORAGE="${2:?}"; shift 2 ;;
        --bridge) BRIDGE="${2:?}"; shift 2 ;;
        --ip) NET="${2:?}"; shift 2 ;;
        --gateway) GATEWAY="${2:?}"; shift 2 ;;
        --password) CT_PASSWORD="${2:?}"; shift 2 ;;
        --admin-email) ADMIN_EMAIL="${2:?}"; shift 2 ;;
        --admin-password) ADMIN_PASSWORD="${2:?}"; shift 2 ;;
        --port) PORT="${2:?}"; shift 2 ;;
        --repo) REPO_URL="${2:?}"; shift 2 ;;
        --branch) BRANCH="${2:?}"; shift 2 ;;
        --package-file|--package) PACKAGE_FILE="${2:?}"; shift 2 ;;
        --package-url) PACKAGE_URL="${2:?}"; shift 2 ;;
        --sha256) PACKAGE_SHA256="${2:?}"; shift 2 ;;
        --docker) MODE="docker"; shift ;;
        --inside) INSIDE=1; shift ;;
        --unattended) ASSUME_YES=1; UNATTENDED=1; shift ;;
        --privileged) UNPRIVILEGED=0; shift ;;
        -y|--yes) ASSUME_YES=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) die "Unknown option: $1 (use --help)" ;;
    esac
done

if [ -n "$PACKAGE_FILE" ] && [ -n "$PACKAGE_URL" ]; then
    die "Choose either --package-file or --package-url, not both."
fi
if [ -z "$MODE" ]; then
    if [ -n "$PACKAGE_FILE" ] || [ -n "$PACKAGE_URL" ]; then MODE="package"; else MODE="docker"; fi
fi
if [ "$MODE" = "package" ] && [ -z "$PACKAGE_FILE" ] && [ -z "$PACKAGE_URL" ]; then
    die "Package mode needs --package-file or --package-url."
fi
if [ -n "$PACKAGE_FILE" ] && [ "$INSIDE" -eq 0 ] && [ ! -f "$PACKAGE_FILE" ]; then
    die "Package file not found on the Proxmox host: $PACKAGE_FILE"
fi
case "${ADMIN_EMAIL}${ADMIN_PASSWORD}" in
    *$'\n'*|*$'\r'*) die "The administrator email and password cannot contain newlines." ;;
esac

# ---------------------------------------------------------------------------
# Install directly on this machine (existing LXC/VM or a Debian host).
# ---------------------------------------------------------------------------
install_here() {
    [ "$(id -u)" -eq 0 ] || die "Run as root."
    command -v apt-get >/dev/null 2>&1 || die "This installer expects Debian or Ubuntu."
    msg "Installing ${APP} on this machine (${MODE} mode)"

    export DEBIAN_FRONTEND=noninteractive
    export APT_LISTCHANGES_FRONTEND=none
    apt-get update -qq
    apt-get install -y -qq ca-certificates curl openssl

    if [ "$MODE" = "package" ]; then
        local deb="/root/openpatch-server.deb"
        if [ -n "$PACKAGE_FILE" ]; then
            cp "$PACKAGE_FILE" "$deb"
        else
            msg "Downloading the package"
            curl -fsSL "$PACKAGE_URL" -o "$deb" || die "Could not download $PACKAGE_URL"
        fi
        if [ -n "$PACKAGE_SHA256" ]; then
            echo "$PACKAGE_SHA256  $deb" | sha256sum -c - >/dev/null || die "Package checksum mismatch"
        fi
        if [ -n "$ADMIN_PASSWORD" ]; then
            install -d -m 0755 /etc/openpatch
            printf 'OPENPATCH_BOOTSTRAP_EMAIL=%s\nOPENPATCH_BOOTSTRAP_PASSWORD=%s\n' \
                "$ADMIN_EMAIL" "$ADMIN_PASSWORD" >/etc/openpatch/install-answers
            chmod 0600 /etc/openpatch/install-answers
        fi
        apt-get install -y --no-install-recommends "$deb" || die "The package install failed (read the apt output above)."
        rm -f "$deb"
        finish_summary "$(hostname -I 2>/dev/null | awk '{print $1}')"
        return
    fi

    local args=(--repo "$REPO_URL" --branch "$BRANCH" --port "$PORT" --admin-email "$ADMIN_EMAIL")
    [ -n "$ADMIN_PASSWORD" ] && args+=(--admin-password "$ADMIN_PASSWORD")
    local self_dir
    self_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" 2>/dev/null && pwd || true)"
    if [ -n "$self_dir" ] && [ -f "$self_dir/openpatch-inside.sh" ]; then
        bash "$self_dir/openpatch-inside.sh" "${args[@]}"
    else
        local tmp
        tmp="$(mktemp)"
        trap 'rm -f "$tmp"' EXIT
        curl -fsSL "${RAW_BASE}/proxmox/openpatch-inside.sh" -o "$tmp" || die "Could not download the in-container installer"
        bash "$tmp" "${args[@]}"
    fi
}

# ---------------------------------------------------------------------------
# Shared summary.
# ---------------------------------------------------------------------------
finish_summary() {
    local ip="$1"
    ip="${ip:-<container-ip>}"
    local prefix=""
    if [ -n "${CTID:-}" ] && command -v pct >/dev/null 2>&1; then
        prefix="pct exec ${CTID} -- "
    fi
    local password_hint service_hint log_hint
    if [ "$MODE" = "package" ]; then
        password_hint="${prefix}cat /etc/openpatch/admin-password"
        service_hint="${prefix}systemctl status openpatch-server"
        log_hint="${prefix}journalctl -u openpatch-server -n 50"
    else
        password_hint="${prefix}grep OPENPATCH_BOOTSTRAP_PASSWORD /opt/openpatch-platform/.env"
        service_hint="${prefix}docker compose -f /opt/openpatch-platform/docker-compose.yml ps"
        log_hint="${prefix}docker compose -f /opt/openpatch-platform/docker-compose.yml logs -f server"
    fi
    cat <<EOF

${COLOR_G}${APP} is installed.${COLOR_0}

  Dashboard   http://${ip}:${PORT}
  Admin       ${ADMIN_EMAIL}
  Password    read it as root:
              ${password_hint}
  Health      http://${ip}:${PORT}/api/v1/health

  Install agents from the Deploy screen; managed endpoints only need to reach
  this server on the LAN. The generated password is shown once at install and
  kept in a root-only file; change it after the first sign-in.

Useful commands:
  ${service_hint}
  ${log_hint}

EOF
}

if [ "$INSIDE" -eq 1 ] || ! command -v pct >/dev/null 2>&1 || [ ! -d /etc/pve ]; then
    install_here
    exit 0
fi

# ---------------------------------------------------------------------------
# Proxmox VE path.
# ---------------------------------------------------------------------------
[ "$(id -u)" -eq 0 ] || die "Run this on the Proxmox host as root."

msg "${APP} unattended installer for Proxmox VE"
echo "    container   ${HOSTNAME} (${CORES} cores, ${RAM} MB RAM, ${DISK} GB disk)"
echo "    network     ${NET} on ${BRIDGE}"
echo "    install     ${MODE}"
if [ "$MODE" = "package" ]; then
    echo "    package     ${PACKAGE_FILE:-$PACKAGE_URL}"
else
    echo "    source      ${REPO_URL} (${BRANCH})"
fi
echo "    dashboard   port ${PORT}"

if [ "$ASSUME_YES" -eq 0 ]; then
    if [ -t 0 ]; then
        read -r -p "Continue? [Y/n] " answer
        case "${answer:-y}" in
            y|Y|yes|YES) ;;
            *) echo "Cancelled."; exit 0 ;;
        esac
    else
        warn "No terminal; continuing without a prompt. Use --unattended explicitly in scripts."
    fi
fi

# --- template -------------------------------------------------------------
msg "Preparing a Debian template"
HOST_ARCH="$(dpkg --print-architecture 2>/dev/null || true)"
case "$HOST_ARCH" in
    amd64|arm64) ;;
    *) HOST_ARCH="amd64" ;;
esac
pveam update >/dev/null 2>&1 || warn "pveam update failed; using the local catalogue"
TEMPLATE="$(pveam available --section system 2>/dev/null | awk '{print $2}' \
    | grep -E "^debian-(12|13)-standard_.*_${HOST_ARCH}\\.tar\\.(zst|xz)$" \
    | sort -V | tail -1 || true)"
[ -n "$TEMPLATE" ] || die "No Debian 12/13 ${HOST_ARCH} template is available. Run 'pveam update' and try again."
if ! pveam list local 2>/dev/null | awk '{print $1}' | grep "/${TEMPLATE}$" >/dev/null; then
    msg "Downloading ${TEMPLATE}"
    pveam download local "$TEMPLATE" >/dev/null || die "Could not download ${TEMPLATE}"
fi
TEMPLATE_PATH="local:vztmpl/${TEMPLATE}"
ok "Template ${TEMPLATE}"

# --- storage --------------------------------------------------------------
if [ -z "$STORAGE" ]; then
    if pvesm status -content rootdir 2>/dev/null | awk 'NR>1 {print $1}' | grep -q "local-lvm"; then
        STORAGE="local-lvm"
    else
        STORAGE="$(pvesm status -content rootdir 2>/dev/null | awk 'NR>1 {print $1}' | head -1)"
    fi
fi
[ -n "$STORAGE" ] || die "No storage that supports container disks was found. Pass --storage."
ok "Root disk on ${STORAGE}"

# --- container ------------------------------------------------------------
if [ -z "$CTID" ]; then
    CTID="$(pvesh get /cluster/nextid 2>/dev/null || true)"
    [ -n "$CTID" ] || die "Could not allocate a container id; pass --ctid."
fi
if pct status "$CTID" >/dev/null 2>&1 || qm status "$CTID" >/dev/null 2>&1; then
    die "Container/VM ${CTID} already exists. Choose another id with --ctid."
fi

if [ -z "$CT_PASSWORD" ]; then
    CT_PASSWORD="$(openssl rand -base64 18 2>/dev/null || head -c 24 /dev/urandom | base64)"
fi

NET_CONFIG="name=eth0,bridge=${BRIDGE},ip=${NET}"
if [ "$NET" != "dhcp" ]; then
    [ -n "$GATEWAY" ] || die "--gateway is required with a static --ip"
    NET_CONFIG="${NET_CONFIG},gw=${GATEWAY}"
fi

FEATURES="nesting=1,keyctl=1"
PRIV_ARG="--unprivileged 1"
[ "$UNPRIVILEGED" -eq 0 ] && PRIV_ARG="--unprivileged 0"

msg "Creating container ${CTID}"
pct create "$CTID" "$TEMPLATE_PATH" \
    --hostname "$HOSTNAME" \
    --cores "$CORES" --memory "$RAM" --swap 512 \
    --rootfs "${STORAGE}:${DISK}" \
    --net0 "$NET_CONFIG" \
    --features "$FEATURES" \
    $PRIV_ARG \
    --password "$CT_PASSWORD" \
    --onboot 1 --start 1 >/dev/null || die "pct create failed"

msg "Waiting for the container network"
ready=0
for _ in $(seq 1 90); do
    if pct exec "$CTID" -- bash -lc 'getent hosts deb.debian.org' >/dev/null 2>&1; then
        ready=1
        break
    fi
    sleep 2
done
if [ "$ready" -ne 1 ]; then
    warn "DNS is not answering yet; continuing and letting apt retry."
fi

msg "Installing prerequisites inside the container"
pct exec "$CTID" -- bash -lc \
    'export DEBIAN_FRONTEND=noninteractive APT_LISTCHANGES_FRONTEND=none; apt-get update -qq && apt-get install -y -qq ca-certificates curl openssl' \
    >/dev/null 2>&1 || die "Could not install ca-certificates/curl in the container"

if [ "$MODE" = "package" ]; then
    if [ -n "$ADMIN_PASSWORD" ]; then
        payload="$(printf 'OPENPATCH_BOOTSTRAP_EMAIL=%s\nOPENPATCH_BOOTSTRAP_PASSWORD=%s\n' "$ADMIN_EMAIL" "$ADMIN_PASSWORD" | base64 | tr -d '\n')"
        pct exec "$CTID" -- bash -lc \
            "install -d -m 0755 /etc/openpatch && printf '%s' '$payload' | base64 -d >/etc/openpatch/install-answers && chmod 0600 /etc/openpatch/install-answers" \
            || die "Could not stage the administrator answer file"
    fi

    REMOTE_DEB="/root/openpatch-server.deb"
    if [ -n "$PACKAGE_FILE" ]; then
        msg "Copying the package into container ${CTID}"
        pct push "$CTID" "$PACKAGE_FILE" "$REMOTE_DEB" --perms 0644 >/dev/null || die "Could not copy the package"
    else
        msg "Downloading the package inside container ${CTID}"
        pct exec "$CTID" -- bash -lc "curl -fsSL '$PACKAGE_URL' -o '$REMOTE_DEB'" \
            || die "Could not download $PACKAGE_URL"
    fi
    if [ -n "$PACKAGE_SHA256" ]; then
        pct exec "$CTID" -- bash -lc "echo '$PACKAGE_SHA256  $REMOTE_DEB' | sha256sum -c - >/dev/null" \
            || die "Package checksum mismatch"
    fi

    msg "Installing ${APP} from the package (PostgreSQL and Redis are pulled from Debian)"
    if ! pct exec "$CTID" -- bash -lc \
        "export DEBIAN_FRONTEND=noninteractive APT_LISTCHANGES_FRONTEND=none; apt-get install -y --no-install-recommends '$REMOTE_DEB'"; then
        warn "Recent server log:"
        pct exec "$CTID" -- journalctl -u openpatch-server --no-pager -n 30 || true
        die "The package install failed inside container ${CTID}."
    fi
    pct exec "$CTID" -- rm -f "$REMOTE_DEB" >/dev/null 2>&1 || true
else
    msg "Installing ${APP} from source (this builds the dashboard and downloads images)"
    INSTALL_ARGS=(--repo "$REPO_URL" --branch "$BRANCH" --port "$PORT" --admin-email "$ADMIN_EMAIL")
    [ -n "$ADMIN_PASSWORD" ] && INSTALL_ARGS+=(--admin-password "$ADMIN_PASSWORD")
    printf -v REMOTE_CMD '%q ' "${INSTALL_ARGS[@]}"
    pct exec "$CTID" -- bash -lc \
        "curl -fsSL '${RAW_BASE}/proxmox/openpatch-inside.sh' -o /root/openpatch-inside.sh && bash /root/openpatch-inside.sh ${REMOTE_CMD}" \
        || die "The in-container installer failed. Re-run it inside the container with: pct enter ${CTID}"
fi

msg "Waiting for the dashboard to answer"
healthy=0
for _ in $(seq 1 90); do
    if pct exec "$CTID" -- curl -fsS "http://127.0.0.1:${PORT}/api/v1/health" >/dev/null 2>&1; then
        healthy=1
        break
    fi
    sleep 2
done
if [ "$healthy" -ne 1 ]; then
    warn "The dashboard did not answer within three minutes. Recent log:"
    pct exec "$CTID" -- journalctl -u openpatch-server --no-pager -n 40 || true
    die "Installation did not become healthy."
fi
ok "Health endpoint answered"

IP="$(pct exec "$CTID" -- bash -lc "ip -4 -o addr show dev eth0 2>/dev/null | awk '{print \$4}' | cut -d/ -f1" 2>/dev/null || true)"
IP="${IP:-<container-ip>}"

finish_summary "$IP"
