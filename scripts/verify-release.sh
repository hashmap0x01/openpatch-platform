#!/usr/bin/env bash
# Verify that this checkout is safe to hand to another person or agent.
#
#   ./scripts/verify-release.sh
#
# It checks that no runtime state or obvious secret is tracked, builds the
# console, server and agent, runs the tests, validates Compose and takes one
# non-focusing screenshot. It does not print secret values and does not start a
# long-running service. Run it from any clone of the repository.
set -euo pipefail
cd "$(dirname "$0")/.."
fail=0

section() { printf '\n== %s ==\n' "$1"; }

section "no .env, certificates, databases or runtime data in git"
bad_paths="$(git ls-files | grep -E '(^|/)(\.env$|data/|certs?/)|\.(pem|key|crt|cer|p12|pfx|jks|keystore|db|sqlite|sqlite3|dump|backup|bak)$' | grep -v '^\.env\.example$' || true)"
if [ -n "$bad_paths" ]; then
    echo "$bad_paths"
    echo "FAIL: runtime or secret files are tracked"
    fail=1
else
    echo "ok: no runtime or secret paths are tracked"
fi

section "no private keys or provider tokens in tracked text"
if git grep -qE -- '-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----' -- .; then
    git grep -nE -- '-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----' -- .
    echo "FAIL: a private key is tracked"
    fail=1
elif git grep -qE -- 'AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{36,}' -- .; then
    git grep -nE -- 'AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{36,}' -- .
    echo "FAIL: a provider token is tracked"
    fail=1
else
    echo "ok: no private key header or provider token found"
fi

section "console build"
cargo build

section "console tests"
cargo test --quiet

section "server checks"
(
    cd server
    go vet ./...
    go test ./...
)

section "agent build"
(
    cd agent
    go vet ./...
    go build ./...
)

section "Compose file"
docker compose config --quiet
echo "ok: Compose config validates"

section "non-focusing screenshot"
shot_dir="$(mktemp -d)"
cargo run --quiet -- --screenshot "$shot_dir/release.png"
test -s "$shot_dir/release.png"
echo "ok: saved $(stat -c %s "$shot_dir/release.png" 2>/dev/null || stat -f %z "$shot_dir/release.png") bytes to $shot_dir/release.png"

section "result"
if [ "$fail" -ne 0 ]; then
    echo "FAIL: review the messages above before sharing this copy."
    exit 1
fi
echo "PASS: this copy builds and contains no tracked runtime secrets."
