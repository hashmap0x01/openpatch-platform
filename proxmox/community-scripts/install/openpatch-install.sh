#!/usr/bin/env bash

# Copyright (c) 2021-2026 community-scripts ORG
# Author: OpenPatch (hashmap0x01)
# License: MIT | https://github.com/community-scripts/DevScripts/raw/main/LICENSE
# Source: https://github.com/hashmap0x01/openpatch-platform

source /dev/stdin <<<"$FUNCTIONS_FILE_PATH"
color
verb_ip6
catch_errors
setting_up_container
network_check
update_os

if [[ -n "${var_admin_email:-}" || -n "${var_admin_password:-}" ]]; then
  msg_info "Preparing the first administrator"
  install -d -m 0755 /etc/openpatch
  {
    [[ -n "${var_admin_email:-}" ]] && printf 'OPENPATCH_BOOTSTRAP_EMAIL=%s\n' "$var_admin_email"
    [[ -n "${var_admin_password:-}" ]] && printf 'OPENPATCH_BOOTSTRAP_PASSWORD=%s\n' "$var_admin_password"
  } >/etc/openpatch/install-answers
  chmod 0600 /etc/openpatch/install-answers
  msg_ok "Prepared the first administrator"
fi

fetch_and_deploy_gh_release "openpatch" "hashmap0x01/openpatch-platform" "binary"

msg_info "Starting Services"
systemctl enable --now redis-server >/dev/null 2>&1 || true
systemctl enable --now openpatch-server >/dev/null 2>&1 || true
msg_ok "Started Services"

msg_info "Waiting for OpenPatch"
healthy=0
for _ in $(seq 1 90); do
  if curl -fsS http://127.0.0.1:3000/api/v1/health >/dev/null 2>&1; then
    healthy=1
    break
  fi
  sleep 2
done
if [[ "$healthy" -ne 1 ]]; then
  journalctl -u openpatch-server --no-pager -n 40 >&2 || true
  msg_error "OpenPatch did not become healthy on port 3000."
  exit 1
fi
msg_ok "OpenPatch is healthy"

motd_ssh
customize
cleanup_lxc
