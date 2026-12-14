# OpenPatch on Proxmox VE

A community installer that turns one Proxmox container into a self-hosted patch
and vulnerability management server. It is the same control plane described in
the main README: Go server, React dashboard, PostgreSQL, Redis, local patch
cache and endpoint agents.

Two install modes share one script:

| Mode | What happens | Best for |
| --- | --- | --- |
| **package** | A prebuilt `.deb` is installed inside the LXC. PostgreSQL and Redis come from Debian; no Docker. | Fast test installs and small sites |
| **docker** | The script clones the project and builds the Compose stack inside the LXC. | The public one-line install and source users |

The package path was tested end to end on a real **PVE 9.3.1** host with a
**Debian 13** container. The Docker path inside a Proxmox container has not been
run on a live host yet. Try either on a spare node first.

This is an independent community script, not an official Proxmox product. Read
it before running it; it is MIT licensed.

The files for the official community-scripts catalogue (the `ct/`, `install/`
and `json/` trio, with the DevScripts submission steps) are in
[`community-scripts/`](community-scripts/README.md).

## What it creates

- One unprivileged Debian 12/13 LXC with `nesting=1` and `keyctl=1`, 2 vCPU,
  2 GB RAM and a 16 GB disk by default. The installer picks the template that
  matches the host architecture.
- In package mode: the OpenPatch server, its embedded dashboard, the SQL
  migrations, all six endpoint agents, PostgreSQL 17 and Redis from Debian, and
  an enabled `openpatch-server` systemd service.
- In Docker mode: Docker Engine, the Compose v2 plugin, `/opt/openpatch-platform`
  and the PostgreSQL, Redis and server containers.
- A dashboard on `http://<container-ip>:3000` plus the API on the same port.
- A generated administrator password in a root-only file. It is printed once
  and can be read later with `pct exec <ctid> -- cat /etc/openpatch/admin-password`.

Managed endpoints do not need internet access. Only this container needs it to
install Debian packages, pull the source or fetch update metadata.

## Unattended package install (recommended)

On your workstation, build the package:

```bash
make deb
ls -lh dist/openpatch-server_*_amd64.deb
```

Copy it and the installer to the Proxmox host, then run one command:

```bash
scp dist/openpatch-server_*_amd64.deb proxmox/openpatch.sh root@<pve-host>:/root/
ssh root@<pve-host> -- bash /root/openpatch.sh --unattended --ctid 130 \
  --hostname openpatch --package-file /root/openpatch-server_0.4.0-3_amd64.deb
```

The script creates the container, waits for DHCP, installs the package, waits
for the health endpoint, and prints the dashboard address. It does not touch any
existing container or VM.

### Choose values up front

```bash
bash openpatch.sh --unattended --ctid 130 --hostname patches \
  --ip 192.168.1.230/24 --gateway 192.168.1.1 \
  --cores 4 --ram 4096 --disk 40 \
  --admin-email ops@example.internal \
  --package-file /root/openpatch-server_0.4.0-3_amd64.deb
```

| Option | Default | Notes |
| --- | --- | --- |
| `--ctid` | next free id | The container is created fresh; an existing id is refused |
| `--hostname` | `openpatch` | Container host name |
| `--cores` / `--ram` / `--disk` | `2` / `2048` / `16` | Size for the fleet and cache |
| `--storage` | `local-lvm` when present | Root disk storage |
| `--bridge` | `vmbr0` | Network bridge |
| `--ip` | `dhcp` | Use `192.168.1.230/24` for a fixed address |
| `--gateway` | — | Required with a static address |
| `--package-file` | — | Local `.deb` on the Proxmox host |
| `--package-url` | — | Download the `.deb` inside the container |
| `--sha256` | — | Verify a downloaded package |
| `--admin-email` | `admin@openpatch.local` | First dashboard administrator |
| `--admin-password` | generated | Stored once in `/etc/openpatch/admin-password` |
| `--port` | `3000` | Dashboard port |
| `--unattended` | off | No prompts; fail instead of asking |
| `--privileged` | off | Not normally needed |
| `--inside` | off | Install on this machine instead of creating a container |

### Host the package once, install many times

`--package-url` is meant for a small internal file server or a published release
asset. The URL must be reachable from inside the new container.

The project publishes both architectures on the
[0.4.0 release](https://github.com/hashmap0x01/openpatch-platform/releases/tag/v0.4.0):

```bash
bash openpatch.sh --unattended \
  --package-url https://github.com/hashmap0x01/openpatch-platform/releases/download/v0.4.0/openpatch-server_0.4.0-3_amd64.deb \
  --sha256 a45d83c2b1aadf2a407fb05da9bc339e9ddd0c723d40bb2f32f907f5a70e3c11
```

The build and the release both print the checksum. Passing it makes a tampered
or truncated download fail before installation. The `SHA256SUMS` asset covers
both packages and all six agent binaries.

## One-command Docker install

On a Proxmox VE 8/9 host, as root:

```bash
bash -c "$(curl -fsSL https://raw.githubusercontent.com/hashmap0x01/openpatch-platform/main/proxmox/openpatch.sh)"
```

Add `--unattended` and the options above for a hands-off Docker install. The
container needs internet access to clone and build.

## Install into an existing LXC or VM

No Proxmox host required. On a Debian 12/13 machine with internet access:

```bash
# Package mode
sudo bash proxmox/openpatch.sh --inside --unattended \
  --package-file /root/openpatch-server_0.4.0-3_amd64.deb

# Docker mode
sudo bash proxmox/openpatch-inside.sh --public-url https://patches.example.internal
```

The package path uses `apt` to pull PostgreSQL and Redis. The Docker path
installs Docker when missing, clones to `/opt/openpatch-platform`, creates
`.env`, starts the stack and waits for `/api/v1/health`.

## After installation

```bash
# Replace 130 with your container id.
pct exec 130 -- systemctl status openpatch-server
pct exec 130 -- journalctl -u openpatch-server -n 50
pct exec 130 -- cat /etc/openpatch/admin-password
pct exec 130 -- cat /etc/openpatch/openpatch.env
```

Then open `http://<container-ip>:3000`, sign in with the administrator email
and the generated password, and change the password. Automatic localhost
sign-in is off in the package; a remote browser must sign in.

- Open **Deploy & directory**, create an enrollment token and install the agent
  from the generated command. Windows, Linux, macOS and Android enroll the same
  way.
- Add a signed webhook under **Alerts** so failed patches and automatic rollout
  pauses reach your chat or ticketing system.
- Enable authenticator two-step sign-in for your own account under
  **Security & access → Two-step sign-in**.

### Package layout

| Path | Holds |
| --- | --- |
| `/usr/bin/openpatch-server` | Go server with the dashboard embedded |
| `/usr/lib/openpatch/migrations` | Versioned SQL migrations |
| `/usr/lib/openpatch/agent` | Endpoint binaries for all supported OS/architectures |
| `/etc/openpatch/openpatch.env` | Database URL, master key, admin token and settings |
| `/etc/openpatch/admin-password` | Generated dashboard password, root only |
| `/var/lib/openpatch` | CA, patch cache, bundles, deployment artifacts and local state |

The service runs as the unprivileged `openpatch` account. The environment file
is root-owned and group-readable only by `openpatch`; secrets never reach the
browser.

## Update

Package mode:

```bash
pct push 130 /root/openpatch-server_0.4.0-3_amd64.deb /root/openpatch-server.deb
pct exec 130 -- bash -lc 'apt-get install -y /root/openpatch-server.deb'
```

The post-install step keeps the existing `/etc/openpatch/openpatch.env`, the
database and the patch cache. It restarts the service and waits for health.

Docker mode:

```bash
pct exec 130 -- bash /opt/openpatch-platform/proxmox/openpatch-inside.sh --update
```

## Back up and restore

Package mode: back up `/etc/openpatch`, `/var/lib/openpatch` and a PostgreSQL
dump.

```bash
pct exec 130 -- bash -lc \
  'pg_dump -U openpatch openpatch | gzip >/root/openpatch-db-$(date +%F).sql.gz'
pct exec 130 -- tar -czf /root/openpatch-data-$(date +%F).tar.gz \
  /etc/openpatch /var/lib/openpatch
```

Docker mode keeps `.env`, `data/` and the `openpatch_postgres-data` volume under
`/opt/openpatch-platform`.

Copy the archives off the container. To restore, recreate the container with the
same package, stop the service, unpack the two paths, import the SQL dump and
start the service again.

## Resource notes

- 2 vCPU / 2 GB RAM is enough for a few hundred endpoints with metadata only.
- The disk holds cached patch binaries. Size it for the Windows, Linux and
  third-party installers you intend to keep offline; 40–100 GB is common.
- A static address is worth setting: agent installers embed the server URL. If
  the address changes later, set `OPENPATCH_PUBLIC_URL` in the environment file
  and restart.

## Air-gapped sites

Package mode can install without internet if you provide PostgreSQL, Redis and
the `.deb` in a local Debian mirror or pre-install the dependencies. For a fully
isolated site, build the package and dependencies on a connected staging
machine, transfer them, then install with `apt`. Docker mode can use
`docker save` / `docker load` and `--skip-build`. Patch content moves with the
signed air-gap bundles from the dashboard (**Patch cache → Air-gap**).

## Remove

Package mode:

```bash
pct exec 130 -- apt-get purge -y openpatch-server
pct stop 130 && pct destroy 130
```

`purge` removes `/etc/openpatch` and `/var/lib/openpatch`; the PostgreSQL
database and package are left alone unless you remove them explicitly. Docker
mode is removed with `pct stop 130 && pct destroy 130` (back up first).

## Security notes

- The container is unprivileged; Docker mode adds the required `nesting` and
  `keyctl` features but no `--privileged`.
- Only the dashboard port is published from the container.
- The package's PostgreSQL and Redis listen on loopback only.
- The dashboard auto-signs-in only from localhost in Docker mode; the package
  turns that off. Remote users need an account or the admin token.
- The generated environment file contains the database password, master key and
  admin token. It is mode `0640` and not part of the dashboard.
- Put HTTPS in front of the dashboard before exposing it outside a trusted LAN
  (for example a Caddy or nginx reverse proxy with a private certificate), then
  set `OPENPATCH_PUBLIC_URL` to that address.

## Status and limits

- Package mode: tested on PVE 9.3.1 with a Debian 13 amd64 container; install,
  health, dashboard, PostgreSQL, Redis, administrator sign-in and systemd
  services answered.
- Docker mode: written for PVE 8/9 and Debian 12/13, not yet run inside a
  Proxmox container. It is the public default and remains supported.
- The installer chooses the Debian template that matches the host architecture;
  a mismatched arm64 template on an amd64 host was found and fixed during the
  live test.
- Android patching is limited by the platform: a normal app can inventory the
  device and report security posture, and can send the user to the system update
  screen, but silently installing OS updates requires Android Enterprise
  device-owner provisioning.
