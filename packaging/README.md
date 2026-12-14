# Debian package

`build-deb.sh` produces one `.deb` that runs OpenPatch without Docker:

- the Go server with the React dashboard embedded,
- the SQL migrations,
- all six endpoint agents,
- a systemd unit and first-run configuration.

On first install the package creates an `openpatch` system account, a local
PostgreSQL database and random credentials. The generated dashboard password is
written to `/etc/openpatch/admin-password` (root only). Point a browser at
`http://<host>:3000` and sign in as `admin@openpatch.local`.

```bash
./packaging/build-deb.sh
sudo apt-get install ./dist/openpatch-server_*_amd64.deb
```

Configuration lives in `/etc/openpatch/openpatch.env`; runtime data, the
internal CA and the patch cache live under `/var/lib/openpatch`. The package
depends on PostgreSQL and Redis from Debian, so a small LXC is enough.

For a Proxmox VE test install, see [`../proxmox/README.md`](../proxmox/README.md).
