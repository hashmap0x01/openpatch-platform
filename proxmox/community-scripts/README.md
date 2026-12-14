# OpenPatch for Proxmox VE Community Scripts

This folder holds the three files a new
[community-scripts](https://github.com/community-scripts) application needs,
already filled in for OpenPatch:

| File | Purpose |
| --- | --- |
| `ct/openpatch.sh` | Container defaults and the in-container `update` command |
| `install/openpatch-install.sh` | Installs the published OpenPatch `.deb` inside the new LXC |
| `json/openpatch.json` | Website metadata, resources, notes and administrator fields |

They follow the current templates at
[community-scripts.org/docs/contribution](https://community-scripts.org/docs/contribution):
the shared core engine creates the container, and the `ct` script only
declares the application.

## Where a new script goes

New applications are **not** accepted in `community-scripts/ProxmoxVE`.
They are tested in [community-scripts/DevScripts](https://github.com/community-scripts/DevScripts)
first and promoted to ProxmoxVE by a maintainer after review. A pull request
that adds a brand-new script to ProxmoxVE is closed automatically.

## The path in

1. Meet the application requirements: **1,000+ GitHub stars**, at least six
   months of public history, active maintenance, official releases, and an
   install that does not depend on Docker. OpenPatch's package path satisfies
   the last two; the age and star requirements are the current blockers.
2. Publish a GitHub release with the server package attached. The install
   script asks the community-scripts helper for the newest `binary` asset, so
   the release must contain
   `openpatch-server_<version>-<revision>_amd64.deb` (and the `arm64` package
   once arm64 has been tested). `make deb` builds the amd64 package.
3. Fork DevScripts, create a branch, and copy the three files into it:

   ```bash
   git clone https://github.com/<you>/DevScripts
   cd DevScripts
   git switch -c feat/openpatch
   cp -R /path/to/openpatch-platform/proxmox/community-scripts/ct .
   cp -R /path/to/openpatch-platform/proxmox/community-scripts/install .
   cp -R /path/to/openpatch-platform/proxmox/community-scripts/json .
   ```

4. Run the script from the fork before opening the pull request. On a spare
   Proxmox VE host, as root:

   ```bash
   COMMUNITY_SCRIPTS_URL=https://raw.githubusercontent.com/<you>/DevScripts/feat/openpatch \
     bash -c "$(curl -fsSL https://raw.githubusercontent.com/<you>/DevScripts/feat/openpatch/ct/openpatch.sh)"
   ```

   Check the container console, `systemctl status openpatch-server`, the health
   endpoint on port 3000, sign-in with the generated password, and the
   `update` command inside the container.
5. Open the pull request against **DevScripts** and fill in its template.
   Report the test result and the container id. After review the script is
   published as a development script, collects tester feedback, and is then
   promoted to ProxmoxVE.

## What the install script does

- Creates a Debian 13 unprivileged container with systemd, 2 vCPU, 2 GB RAM
  and a 16 GB disk, and enables the `nesting` and `keyctl` features.
- Downloads the newest OpenPatch server `.deb` from the GitHub release and
  installs it with the community-scripts release helper.
- The package creates PostgreSQL, Redis, the service account, the local
  database, a random master key and the first administrator.
- The first administrator email and password can be supplied up front with
  `var_admin_email` and `var_admin_password`; otherwise a password is
  generated and stored root-only in `/etc/openpatch/admin-password`.
- Waits for the health endpoint and prints the dashboard address.

## Requirements and limits

- Debian 13 only. The package is built for amd64; an arm64 package builds but
  the container flow has not been run on arm64, so `var_arm64` is `no`.
- The container needs internet access during installation to fetch the release
  and Debian packages. Managed endpoints do not.
- The application is MIT licensed and has no Docker dependency in package mode.
- This folder is a submission kit, not a claim that the script has been
  accepted by the community-scripts project.
