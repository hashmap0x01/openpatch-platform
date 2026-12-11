#!/usr/bin/env bash
# Install this machine's OpenPatch agent as a root system service.
#
# Run it from the repository root:
#   ./scripts/install-agent-root.sh
#
# It issues a one-use enrollment token through the local server, then hands the
# generated installer to sudo. The password prompt is handled by sudo, not by
# this script, and no secret is printed.
set -euo pipefail

case "${1:-}" in
  -h|--help)
    cat <<'EOF'
Install this computer's OpenPatch agent as a root system service.

  ./scripts/install-agent-root.sh

The server must already be running (default http://localhost:3000) and .env
must hold OPENPATCH_ADMIN_TOKEN. The script issues one short-lived enrollment
token, then calls sudo to run the generated installer. sudo handles the
password prompt; the token is never printed in full.
EOF
    exit 0
    ;;
  "") ;;
  *) echo "Unknown option: $1" >&2; exit 2 ;;
esac

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

BASE="${OPENPATCH_PUBLIC_URL:-http://localhost:3000}"
RING="${OPENPATCH_RING:-canary}"
ADMIN="${OPENPATCH_ADMIN_TOKEN:-}"

if [[ -z "$ADMIN" && -f .env ]]; then
  ADMIN="$(sed -n 's/^OPENPATCH_ADMIN_TOKEN=//p' .env | head -1 | tr -d '"')"
fi
if [[ -z "$ADMIN" ]]; then
  echo "OPENPATCH_ADMIN_TOKEN is not set in the environment or .env" >&2
  exit 1
fi
if ! command -v curl >/dev/null 2>&1; then
  echo "curl is required" >&2
  exit 1
fi
if ! command -v python3 >/dev/null 2>&1; then
  echo "python3 is required to read the token response" >&2
  exit 1
fi
if [[ "$(id -u)" -eq 0 ]]; then
  echo "Run this script as your normal user; it calls sudo for the installer." >&2
  exit 1
fi

echo "Requesting a one-use enrollment token from $BASE"
RESPONSE="$(curl -fsS -X POST "$BASE/api/v1/tokens" \
  -H "Authorization: Bearer $ADMIN" \
  -H 'Content-Type: application/json' \
  -d '{"note":"local root agent install","expires_in_hours":1,"max_uses":1}')"
TOKEN="$(printf '%s' "$RESPONSE" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("token",""))')"
if [[ -z "$TOKEN" ]]; then
  echo "The server did not return an enrollment token." >&2
  exit 1
fi
echo "Token issued: ${TOKEN:0:16}… (the server stores only its hash)"

echo "Installing the root agent service; sudo may ask for your password."
curl -fsSL "$BASE/api/v1/agents/install.sh" | \
  sudo OPENPATCH_TOKEN="$TOKEN" OPENPATCH_RING="$RING" bash

echo
echo "Waiting for the first heartbeat and checking the privilege report..."
HOST="$(hostname -f 2>/dev/null || hostname)"
for _ in $(seq 1 20); do
  sleep 3
  NODES="$(curl -fsS "$BASE/api/v1/nodes" -H "Authorization: Bearer $ADMIN")"
  STATE="$(printf '%s' "$NODES" | HOST="$HOST" python3 -c '
import json, os, sys
host = os.environ["HOST"].lower()
data = json.load(sys.stdin)
for node in data.get("nodes", []):
    if node.get("hostname", "").lower() == host or node.get("fqdn", "").lower() == host:
        print(node.get("agent_privilege", "") or "unknown")
        break
')"
  if [[ "$STATE" == "root" || "$STATE" == "admin" ]]; then
    echo "Verified: this agent reports $STATE and can install system packages."
    exit 0
  fi
done

echo "The service was installed, but the dashboard has not reported root yet." >&2
echo "Open the dashboard's Endpoints view or run: systemctl status openpatch-agent --no-pager" >&2
exit 1
