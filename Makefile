# OpenPatch developer shortcuts. Run from the repository root.
.PHONY: help init up down logs ps migrate server ui ui-run check

help:
	@echo "init     create .env, local secrets and data folders (safe to re-run)"
	@echo "up       start PostgreSQL 18, Redis 7 and the Go server"
	@echo "down     stop the stack (volumes are kept)"
	@echo "logs     follow server logs"
	@echo "migrate  apply SQL migrations to the running database"
	@echo "server   run the Go server locally (needs DATABASE_URL)"
	@echo "ui       build the Rust desktop console"
	@echo "ui-run   launch the desktop console"
	@echo "check    run the full release guard (builds, tests, secrets, screenshot)"
	@echo "check-fast  build and test the console, server and agent"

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

server:
	cd server && go run ./cmd/server

ui:
	cd . && cargo build

ui-run:
	cargo run

check:
	./scripts/verify-release.sh

check-fast:
	cd server && go vet ./... && go test ./...
	cargo test
	cd agent && go vet ./... && go build ./...
