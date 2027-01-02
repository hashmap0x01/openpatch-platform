# Build the React dashboard, then compile it into the Go control-plane binary.
# The finished image runs one process that serves both the dashboard and the
# API on port 3000.

FROM node:22-alpine AS web
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/ ./
RUN npm run build

FROM golang:1.27-alpine AS build

WORKDIR /src
RUN apk add --no-cache ca-certificates

COPY server/go.mod server/go.sum* ./
RUN go mod download

COPY server/ ./
# Embed the compiled dashboard under the `webui` build tag.
COPY --from=web /web/dist ./internal/webui/dist
ARG VERSION=0.4.1
RUN CGO_ENABLED=0 go build -tags webui -trimpath \
    -ldflags="-s -w -X github.com/openpatch/server/internal/version.Version=${VERSION}" \
    -o /out/openpatch-server ./cmd/server

# Cross-build the endpoint agent so the installer can actually download it.
COPY agent/go.mod /agent/
WORKDIR /agent
RUN go mod download
COPY agent/ ./
RUN mkdir -p /out/agent && \
    for target in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64; do \
      os="${target%/*}"; arch="${target#*/}"; suffix=""; \
      if [ "$os" = "windows" ]; then suffix=".exe"; fi; \
      CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" go build -trimpath \
        -ldflags="-s -w -X github.com/openpatch/agent/internal/config.Version=${VERSION}" \
        -o "/out/agent/openpatch-agent-${os}-${arch}${suffix}" . || exit 1; \
    done

FROM alpine:3.25

RUN apk add --no-cache ca-certificates tzdata && adduser -D -H -u 10001 openpatch

COPY --from=build /out/openpatch-server /usr/local/bin/openpatch-server
COPY --from=build /out/agent /data/agent
RUN chmod 0755 /data/agent/*

USER openpatch
EXPOSE 3000
ENTRYPOINT ["/usr/local/bin/openpatch-server"]
