# OpenPatch developer shortcuts. Run from the repository root.
VERSION ?= 0.4.1
LDFLAGS := -X github.com/openpatch/server/internal/version.Version=$(VERSION)
AGENT_LDFLAGS := -s -w -X github.com/openpatch/agent/internal/config.Version=$(VERSION)

.DEFAULT_GOAL := all
.PHONY: help all build bundle agents agent agent-root agent-manifest init up down logs ps migrate server web web-dev check check-fast deb vulncheck sbom loadtest backup restore prod-up

help:
	@echo "all        build the dashboard, cross-built agents and ./openpatch-server"
	@echo "init       create .env, local secrets and data folders (safe to re-run)"
	@echo "up         start PostgreSQL 18, Redis 7 and the server (dashboard on :3000)"
	@echo "down       stop the stack (volumes are kept)"
	@echo "logs       follow server logs"
	@echo "migrate    apply SQL migrations to the running database"
	@echo "server     build the dashboard and agents, then run the Go server on :3000"
	@echo "agents     cross-build linux/macOS/Windows agent binaries into dist/agent"
	@echo "agent-root install this machine's agent as a root systemd/launchd service (asks sudo)"
	@echo "web        build the React dashboard into web/dist"
	@echo "web-dev    run the Vite dev server on :5173 (proxies /api to :3000)"
	@echo "deb        build an installable Debian package in dist/"
	@echo "vulncheck  scan server and agent Go dependencies with govulncheck"
	@echo "sbom       write a CycloneDX SBOM of the repository to dist/ (needs syft)"
	@echo "loadtest   build the synthetic fleet load generator (./openpatch-loadtest)"
	@echo "check      run the full release guard (builds, tests, secrets)"
	@echo "check-fast build and test the dashboard, server and agent"

all: build

build: web bundle agents agent
	cd server && go build -tags webui -trimpath -ldflags="$(LDFLAGS)" -o ../openpatch-server ./cmd/server
	cargo build --quiet
	@echo "Built ./openpatch-server (dashboard and API on :3000), dist/agent/* and the openpatch-check screenshot helper"

# Cross-build every supported endpoint. The server serves these files from
# OPENPATCH_AGENT_DIR (./dist/agent by default), so install.sh never points at
# a missing binary.
agents:
	rm -rf dist/agent
	mkdir -p dist/agent
	cd agent && \
	for target in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64; do \
		os="$${target%/*}"; arch="$${target#*/}"; suffix=""; \
		if [ "$$os" = "windows" ]; then suffix=".exe"; fi; \
		CGO_ENABLED=0 GOOS="$$os" GOARCH="$$arch" go build -trimpath -ldflags="$(AGENT_LDFLAGS)" \
			-o "../dist/agent/openpatch-agent-$${os}-$${arch}$${suffix}" . || exit 1; \
	done
	@echo "Cross-built the agent for linux, macOS and Windows into dist/agent"

# Keep a current-platform copy for `./openpatch-agent version` and quick tests.
agent:
	cd agent && go build -trimpath -ldflags="$(AGENT_LDFLAGS)" -o ../openpatch-agent .

# Install the agent on this computer as a root system service. The server must
# already be running on :3000 and .env must hold OPENPATCH_ADMIN_TOKEN.
agent-root:
	./scripts/install-agent-root.sh

# Sign dist/agent/openpatch-agent-manifest.json with the release key.
# CI uses OPENPATCH_RELEASE_SIGNING_KEY; locally pass KEY_FILE=/path/to/key.
agent-manifest:
	@if [ -z "$(KEY_FILE)" ]; then echo "KEY_FILE=<base64 Ed25519 key file> make agent-manifest" >&2; exit 1; fi
	cd agent && go run ./cmd/sign-manifest -dir ../dist/agent -version "$(VERSION)" -key-file "$(KEY_FILE)"

bundle:
	rm -rf server/internal/webui/dist
	cp -R web/dist server/internal/webui/dist

init:
	./scripts/bootstrap.sh

up: init
	docker compose up -d --build

prod-up: init
	docker compose -f docker-compose.yml -f docker-compose.prod.yml up -d --build

down:
	docker compose down

logs:
	docker compose logs -f server

backup:
	mkdir -p backups
	docker compose exec -T postgres pg_dump -U $${POSTGRES_USER:-openpatch} $${POSTGRES_DB:-openpatch} > backups/openpatch-$$(date +%F-%H%M%S).sql
	@echo "DB backup written to backups/ (also back up .env and ./data/ca)"

restore:
	@echo "Usage: make restore FILE=backups/openpatch-YYYY-MM-DD.sql" && test -n "$${FILE}" && cat "$${FILE}" | docker compose exec -T postgres psql -U $${POSTGRES_USER:-openpatch} $${POSTGRES_DB:-openpatch}

ps:
	docker compose ps

migrate:
	docker compose run --rm --no-deps server migrate

server: web agents
	cd server && go run ./cmd/server

web:
	cd web && (test -d node_modules || npm ci --no-audit --no-fund) && npm run build

web-build: web

deb:
	./packaging/build-deb.sh

vulncheck:
	@command -v govulncheck >/dev/null 2>&1 || { echo "govulncheck not found: go install golang.org/x/vuln/cmd/govulncheck@latest" >&2; exit 1; }
	cd server && govulncheck ./...
	cd agent && govulncheck ./...

sbom:
	@command -v syft >/dev/null 2>&1 || { echo "syft not found: https://github.com/anchore/syft" >&2; exit 1; }
	mkdir -p dist
	syft scan dir:. --exclude './dist/**' --exclude './web/node_modules/**' \
		--exclude './server/internal/webui/dist/**' --exclude './.git/**' \
		--source-name openpatch-platform --source-version "$(VERSION)" \
		-o cyclonedx-json=dist/openpatch-sbom.cdx.json
	@echo "wrote dist/openpatch-sbom.cdx.json"

loadtest:
	cd loadtest && go build -o ../openpatch-loadtest .

web-dev:
	npm --prefix web run dev

check:
	./scripts/verify-release.sh

check-fast:
	npm --prefix web ci
	npm --prefix web run build
	cd server && go vet ./... && go test ./...
	cd agent && go vet ./... && go build ./...
	cd loadtest && go vet ./... && go test ./...
