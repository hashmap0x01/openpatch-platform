# Releases, SBOM and verification

OpenPatch releases are built by the `release` GitHub Actions workflow
(`.github/workflows/release.yml`) when a tag matching `v*` is pushed. The
workflow builds every artifact, writes a CycloneDX SBOM, signs the checksum
file with Sigstore keyless signing, verifies that signature, and publishes the
GitHub release.

## What a release contains

| Asset | What it is |
| --- | --- |
| `openpatch-agent-<os>-<arch>[.exe]` | Cross-built agent binaries for linux/darwin/windows on amd64/arm64 |
| `openpatch-agent-manifest.json` | Signed self-update manifest: one Ed25519-signed entry per binary (`version`, `os`, `arch`, `url`, `sha256`, `size`, `signature`) |
| `openpatch-server_<version>-<revision>_amd64.deb` | Debian package with the server, embedded dashboard, migrations, agents and systemd unit |
| `openpatch-server_<version>-<revision>_arm64.deb` | Same for arm64 |
| `openpatch-sbom.cdx.json` | CycloneDX JSON SBOM of the source tree: server and agent Go modules, web npm packages, GitHub Actions references |
| `SHA256SUMS` | SHA-256 of every other release asset |
| `SHA256SUMS.sigstore.json` | Sigstore bundle (certificate, signature, transparency log proof) for `SHA256SUMS` |

## Agent self-update manifest

Releases sign an agent release manifest so enrolled endpoints can update
themselves without trusting the server with their binaries (roadmap T0.2):

- `agent/cmd/sign-manifest` builds `openpatch-agent-manifest.json` from
  `dist/agent/` and signs each asset entry with Ed25519. The release workflow
  runs it before packaging, using the repository secret
  `OPENPATCH_RELEASE_SIGNING_KEY` (base64 32-byte seed). The public key is
  embedded in the agent (`agent/internal/selfupdate/manifest.go`,
  `PublicKeyBase64`); override it at build time with
  `-ldflags "-X github.com/openpatch/agent/internal/selfupdate.PublicKeyBase64=<base64 public key>"`
  for forks or private builds.
- The manifest is served unchanged at `GET /api/v1/agents/releases/manifest`
  and shipped in the Debian package next to the binaries. Operators queue an
  update with `POST /api/v1/nodes/{id}/agent-update`; the server copies the
  signed entry into an `UPDATE_AGENT` task.
- The agent verifies the signature and SHA-256, runs the staged binary's
  `version` command to confirm it reports the manifest version, keeps the old
  binary at `<executable>.bak`, swaps atomically and restarts the service
  (`systemctl restart openpatch-agent` on Linux, `launchctl kickstart -k
  system/com.openpatch.agent` on macOS, a detached `sc.exe` helper on Windows).
  The task result is reported before the restart; the new process confirms the
  version and clears the pending marker. A failed signature, checksum or
  version check leaves the old binary and running process untouched and reports
  a failed task.
- Generate a signing key for a fork:
  `cd agent && go run ./cmd/sign-manifest -generate-key` (store the output as
  a secret; never commit it), then sign locally with
  `KEY_FILE=/secure/key make agent-manifest`. Rotate by publishing a release
  whose agent embeds the new public key and updating
  `OPENPATCH_RELEASE_SIGNING_KEY` in the same release.
- Compose-built servers do not have the private key at image build time. Install
  a manifest signed with your key next to the agent binaries
  (`OPENPATCH_AGENT_DIR`, default `data/agent` or `/data/agent`) to enable
  self-update there. If the agent runs under a custom supervisor instead of
  systemd/launchd, set `OPENPATCH_SELFUPDATE_RESTART_COMMAND` to a command that
  restarts it.
- Android endpoints stay on the APK path: the manifest has no Android asset, so
  `agent-update` returns `409 unsupported_platform` for them.

## Verify a download

```bash
# 1. Check the file hashes
sha256sum -c SHA256SUMS

# 2. Verify the checksum file was signed by this repository's release workflow
#    (replace v0.5.0 with the release tag)
cosign verify-blob \
  --bundle SHA256SUMS.sigstore.json \
  --certificate-identity "https://github.com/hashmap0x01/openpatch-platform/.github/workflows/release.yml@refs/tags/v0.5.0" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  SHA256SUMS
```

The certificate identity pins both the repository and the exact workflow file:
a signature produced by any other workflow or fork fails verification. The
certificate is short-lived and anchored in the Sigstore public-good
transparency log, so no long-lived private key is stored in this repository.

For the earlier `v0.4.0` release (published before this workflow existed),
verify `SHA256SUMS` against the hashes on the release page and check the files
with `sha256sum -c`.

## SBOM

The SBOM is generated with [syft](https://github.com/anchore/syft) from the
tagged source tree and lockfiles. It covers the server and agent Go modules
(`server/go.mod`, `agent/go.mod`), the dashboard npm dependencies
(`web/package-lock.json`), and the GitHub Actions references used by CI.

Generate the same file locally:

```bash
# needs syft on PATH
make sbom            # writes dist/openpatch-sbom.cdx.json

# inspect or scan it with any CycloneDX-compatible tool
grype sbom:dist/openpatch-sbom.cdx.json
```

The release workflow asserts that the SBOM is valid CycloneDX and non-empty
before publishing it.

## Dependency vulnerability checks

- CI runs `govulncheck` over the server and agent on every push and pull
  request (`build.yml`, job "Dependency vulnerability check"), pinned to
  `golang.org/x/vuln/cmd/govulncheck@v1.11.0`.
- Locally: `make vulncheck` (install with
  `go install golang.org/x/vuln/cmd/govulncheck@latest`).
- The same scan runs inside `./scripts/verify-release.sh` when `govulncheck` is
  installed.
- The first scan found a reachable zstd decompression panic in
  `github.com/klauspost/compress v1.18.0` (GO-2026-6865); the dependency was
  upgraded to v1.21.0.

## Feed data licenses

Release artifacts and the server use third-party vulnerability feeds with their
own terms; see [feeds.md](feeds.md) for OSV, CISA KEV, EPSS and the Arch Linux
security advisories.

## Build reproducibility

The build uses flags chosen for reproducibility and to reduce accidental
leakage of build paths:

- Go binaries: `CGO_ENABLED=0`, `-trimpath`, `-ldflags "-s -w"` (plus the
  version injection `-X .../internal/version.Version=<version>`);
- Debian packages: archive members are written with fixed ownership (0:0) and
  mtime (`UTC 2020-01-01`), with sorted `md5sums`;
- toolchains are pinned in CI (`go-version: "1.27.5"`, Node 22); Go 1.26.x was
  rejected by govulncheck because its latest patch still carried five standard
  library advisories fixed in 1.26.12/1.27;
- there are no generated timestamps inside the binaries.

Bit-identical output still requires the same Go toolchain, Node version and
environment; publish the tag and workflow run URL alongside any hash you quote
so others can compare against the same CI output.

## Cutting a release

1. Update the version in `Makefile` and `CHANGELOG.md` (move `[Unreleased]`
   entries under the new version) and merge to `main`.
2. Push a tag: `git tag -a v<version> -m "OpenPatch <version>" && git push origin v<version>`.
3. Watch the `release` workflow. It builds assets, writes the SBOM and
   `SHA256SUMS`, signs and verifies the signature, and creates or updates the
   GitHub release.
4. Verify from a clean directory using the commands above.
5. Update `docs/audit.md` and the roadmap checkboxes for anything the release
   shipped.

If the workflow is re-run for an existing tag it overwrites the assets with
`gh release upload --clobber`; avoid re-running after the tag is immutable
unless a build failed before publishing.
