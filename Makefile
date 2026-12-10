# OpenPatch developer shortcuts. Run from the repository root.
.DEFAULT_GOAL := all
.PHONY: help all build bundle init up down logs ps migrate server web web-dev check check-fast

help:
	@echo "all        build the dashboard and a single server binary at ./openpatch-server"
	@echo "init       create .env, local secrets and data folders (safe to re-run)"
	@echo "up         start PostgreSQL 18, Redis 7 and the server (dashboard on :3000)"
	@echo "down       stop the stack (volumes are kept)"
	@echo "logs       follow server logs"
	@echo "migrate    apply SQL migrations to the running database"
	@echo "server     build the dashboard, then run the Go server on :3000"
	@echo "web        build the React dashboard into web/dist"
	@echo "web-dev    run the Vite dev server on :5173 (proxies /api to :3000)"
	@echo "check      run the full release guard (builds, tests, secrets)"
	@echo "check-fast build and test the dashboard, server and agent"

all: build

build: web bundle
	cd server && go build -tags webui -trimpath -o ../openpatch-server ./cmd/server
	cd agent && go build -o ../openpatch-agent .
	cargo build --quiet
	@echo "Built ./openpatch-server (dashboard and API on :3000), ./openpatch-agent and the screenshot check helper"

bundle:
	rm -rf server/internal/webui/dist
	cp -R web/dist server/internal/webui/dist

init:
	./scripts/bootstrap.sh

up: init
	docker compose up -d --build

down:
	docker compose down

logs:
	docker compose logs -f server

ps:
	docker compose ps

migrate:
	docker compose run --rm --no-deps server migrate

server: web
	cd server && go run ./cmd/server

web:
	cd web && (test -d node_modules || npm ci --no-audit --no-fund) && npm run build

web-build: web

web-dev:
	npm --prefix web run dev

check:
	./scripts/verify-release.sh

check-fast:
	npm --prefix web ci
	npm --prefix web run build
	cd server && go vet ./... && go test ./...
	cd agent && go vet ./... && go build ./...
