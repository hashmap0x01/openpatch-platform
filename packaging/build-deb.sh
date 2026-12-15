#!/usr/bin/env bash
# Build a self-contained Debian package for the OpenPatch server.
#
#   ./packaging/build-deb.sh
#   VERSION=0.5.0 ARCH=arm64 ./packaging/build-deb.sh
#
# The package installs the Go server with the React dashboard embedded, all
# cross-built endpoint agents, the SQL migrations and a systemd unit. It pulls
# PostgreSQL and Redis from Debian and creates its own database on first
# install. No Docker is needed on the target host.
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION="${VERSION:-0.4.1}"
DEB_REVISION="${DEB_REVISION:-3}"
ARCH="${ARCH:-$(dpkg --print-architecture 2>/dev/null || uname -m)}"

case "$ARCH" in
    x86_64) ARCH=amd64 ;;
    aarch64) ARCH=arm64 ;;
esac
case "$ARCH" in
    amd64) GOARCH_TARGET=amd64 ;;
    arm64) GOARCH_TARGET=arm64 ;;
    *) echo "unsupported ARCH: $ARCH (use amd64 or arm64)" >&2; exit 1 ;;
esac

for tool in go npm tar ar gzip; do
    command -v "$tool" >/dev/null 2>&1 || { echo "missing build tool: $tool" >&2; exit 1; }
done

DIST="${ROOT}/dist"
PKG_NAME="openpatch-server_${VERSION}-${DEB_REVISION}_${ARCH}.deb"
OUT="${DIST}/${PKG_NAME}"
BUILD="$(mktemp -d)"
ARCHIVE="$(mktemp -d)"
trap 'rm -rf "$BUILD" "$ARCHIVE"' EXIT

echo "==> building the dashboard"
if [ "${SKIP_WEB:-0}" != "1" ]; then
    if [ ! -d "${ROOT}/web/node_modules" ]; then
        npm --prefix "${ROOT}/web" ci --no-audit --no-fund
    fi
    npm --prefix "${ROOT}/web" run build
fi
[ -f "${ROOT}/web/dist/index.html" ] || { echo "web/dist is missing; run without SKIP_WEB=1" >&2; exit 1; }
rm -rf "${ROOT}/server/internal/webui/dist"
cp -R "${ROOT}/web/dist" "${ROOT}/server/internal/webui/dist"

echo "==> building the server (${ARCH})"
mkdir -p "${BUILD}/usr/bin"
(
    cd "${ROOT}/server"
    CGO_ENABLED=0 GOOS=linux GOARCH="$GOARCH_TARGET" \
        go build -tags webui -trimpath \
        -ldflags="-s -w -X github.com/openpatch/server/internal/version.Version=${VERSION}" \
        -o "${BUILD}/usr/bin/openpatch-server" ./cmd/server
)

echo "==> staging endpoint agents"
mkdir -p "${BUILD}/usr/lib/openpatch/agent"
REUSE_AGENTS=1
for target in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64; do
    os="${target%/*}"
    goarch="${target#*/}"
    suffix=""
    [ "$os" = "windows" ] && suffix=".exe"
    if [ ! -f "${ROOT}/dist/agent/openpatch-agent-${os}-${goarch}${suffix}" ]; then
        REUSE_AGENTS=0
    fi
done
if [ "$REUSE_AGENTS" = "1" ]; then
    # Release builds already cross-compiled and signed dist/agent; package the
    # exact binaries the self-update manifest refers to.
    for target in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64; do
        os="${target%/*}"
        goarch="${target#*/}"
        suffix=""
        [ "$os" = "windows" ] && suffix=".exe"
        cp "${ROOT}/dist/agent/openpatch-agent-${os}-${goarch}${suffix}" "${BUILD}/usr/lib/openpatch/agent/"
    done
else
    (
        cd "${ROOT}/agent"
        for target in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64; do
            os="${target%/*}"
            goarch="${target#*/}"
            suffix=""
            [ "$os" = "windows" ] && suffix=".exe"
            CGO_ENABLED=0 GOOS="$os" GOARCH="$goarch" \
                go build -trimpath \
                -ldflags="-s -w -X github.com/openpatch/agent/internal/config.Version=${VERSION}" \
                -o "${BUILD}/usr/lib/openpatch/agent/openpatch-agent-${os}-${goarch}${suffix}" .
        done
    )
fi

if [ -f "${ROOT}/dist/agent/openpatch-agent-manifest.json" ]; then
    cp "${ROOT}/dist/agent/openpatch-agent-manifest.json" "${BUILD}/usr/lib/openpatch/agent/openpatch-agent-manifest.json"
fi

echo "==> assembling the package"
install -d "${BUILD}/usr/lib/openpatch/migrations"
cp "${ROOT}"/migrations/*.sql "${BUILD}/usr/lib/openpatch/migrations/"
install -d "${BUILD}/lib/systemd/system"
cp "${ROOT}/packaging/openpatch-server.service" "${BUILD}/lib/systemd/system/"
install -d "${BUILD}/usr/share/doc/openpatch-server"
cp "${ROOT}/LICENSE" "${BUILD}/usr/share/doc/openpatch-server/copyright"

install -d "${BUILD}/DEBIAN"
cp "${ROOT}/packaging/postinst" "${BUILD}/DEBIAN/postinst"
cp "${ROOT}/packaging/prerm" "${BUILD}/DEBIAN/prerm"
cp "${ROOT}/packaging/postrm" "${BUILD}/DEBIAN/postrm"
chmod 0755 "${BUILD}/DEBIAN/postinst" "${BUILD}/DEBIAN/prerm" "${BUILD}/DEBIAN/postrm"

INSTALLED_SIZE="$(du -sk "${BUILD}" | awk '{print $1}')"
cat >"${BUILD}/DEBIAN/control" <<EOF
Package: openpatch-server
Version: ${VERSION}-${DEB_REVISION}
Section: admin
Priority: optional
Architecture: ${ARCH}
Maintainer: OpenPatch <maintainers@openpatch.invalid>
Installed-Size: ${INSTALLED_SIZE}
Depends: adduser, ca-certificates, curl, openssl, postgresql (>= 13), redis-server, tzdata
Homepage: https://github.com/hashmap0x01/openpatch-platform
Description: self-hosted patch management and vulnerability server
 OpenPatch stores approved updates on a local server, serves them to
 outbound-only agents over the LAN, and assesses vulnerabilities and
 configuration hardening for Windows, Linux, macOS and Android endpoints.
 .
 This package runs the Go API and the embedded React dashboard as a systemd
 service, backed by a local PostgreSQL database. Use the proxmox installer or
 docker-compose.yml if you prefer a container deployment.
EOF

(
    cd "${BUILD}"
    find . -path ./DEBIAN -prune -o -type f -printf '%P\0' | sort -z | xargs -0 md5sum >DEBIAN/md5sums
)

# Deterministic archives. dpkg accepts the standard ar container with these
# three members; building them directly keeps the package script portable to
# development machines that do not have dpkg-deb installed. The archives live
# outside the package root so they cannot include themselves.
tar -C "${BUILD}/DEBIAN" --owner=0 --group=0 --numeric-owner --mtime='UTC 2020-01-01' \
    -czf "${ARCHIVE}/control.tar.gz" .
tar -C "${BUILD}" --exclude=./DEBIAN --owner=0 --group=0 --numeric-owner --mtime='UTC 2020-01-01' \
    -czf "${ARCHIVE}/data.tar.gz" .
printf '2.0\n' >"${ARCHIVE}/debian-binary"

mkdir -p "${DIST}"
rm -f "$OUT"
(
    cd "${ARCHIVE}"
    ar rcs "$OUT" debian-binary control.tar.gz data.tar.gz
)

echo
echo "built ${OUT}"
echo "size  $(du -h "$OUT" | awk '{print $1}')"
echo "sha256 $(sha256sum "$OUT" | awk '{print $1}')"
