#!/usr/bin/env bash
_CS_DEFAULT_URL="https://raw.githubusercontent.com/community-scripts/DevScripts/main"
_cs_boot="${COMMUNITY_SCRIPTS_CORE_DIR:-$(dirname "${BASH_SOURCE[0]}")/../../core}/core/build.func"
source "$_cs_boot" 2>/dev/null || source <(curl -fsSL "${COMMUNITY_SCRIPTS_CORE_URL:-https://raw.githubusercontent.com/community-scripts/core/main}/core/build.func")

# Copyright (c) 2021-2026 community-scripts ORG
# Author: OpenPatch (hashmap0x01)
# License: MIT | https://github.com/community-scripts/DevScripts/raw/main/LICENSE
# Source: https://github.com/hashmap0x01/openpatch-platform

APP="OpenPatch"
var_tags="${var_tags:-security;monitoring}"
var_cpu="${var_cpu:-2}"
var_ram="${var_ram:-2048}"
var_disk="${var_disk:-16}"
var_os="${var_os:-debian}"
var_version="${var_version:-13}"
var_arm64="${var_arm64:-no}" # arm64 .deb builds, but the LXC flow is not tested on arm64 yet
var_unprivileged="${var_unprivileged:-1}"

export var_admin_email="${var_admin_email:-}"
export var_admin_password="${var_admin_password:-}"

header_info "$APP"
variables
color
catch_errors

function update_script() {
  header_info
  check_container_storage
  check_container_resources

  if ! dpkg -s openpatch-server >/dev/null 2>&1; then
    msg_error "No ${APP} Installation Found!"
    exit
  fi

  if check_for_gh_release "openpatch" "hashmap0x01/openpatch-platform"; then
    msg_info "Stopping Service"
    systemctl stop openpatch-server
    msg_ok "Stopped Service"

    fetch_and_deploy_gh_release "openpatch" "hashmap0x01/openpatch-platform" "binary"

    msg_info "Starting Service"
    systemctl start openpatch-server
    msg_ok "Started Service"

    for _ in $(seq 1 60); do
      if curl -fsS http://127.0.0.1:3000/api/v1/health >/dev/null 2>&1; then
        msg_ok "Updated successfully!"
        exit
      fi
      sleep 2
    done
    msg_error "The dashboard did not become healthy after the update."
    exit 1
  fi
  exit
}

start
build_container
description

msg_ok "Completed successfully!\n"
echo -e "${CREATING}${GN}${APP} setup has been successfully initialized!${CL}"
echo -e "${INFO}${YW}Access it using the following URL:${CL}"
echo -e "${GATEWAY}${BGN}http://${IP}:3000${CL}"
echo -e "${INFO}${YW}Administrator password: ${BGN}/etc/openpatch/admin-password${CL}"
