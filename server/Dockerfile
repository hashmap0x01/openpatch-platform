# Build the React dashboard, then compile it into the Go control-plane binary.
# The finished image runs one process that serves both the dashboard and the
# API on port 3000.

FROM node:22-alpine AS web
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/ ./
RUN npm run build

FROM golang:1.26-alpine AS build

WORKDIR /src
RUN apk add --no-cache ca-certificates

COPY server/go.mod server/go.sum* ./
RUN go mod download

COPY server/ ./
# Embed the compiled dashboard under the `webui` build tag.
COPY --from=web /web/dist ./internal/webui/dist
RUN CGO_ENABLED=0 go build -tags webui -trimpath -ldflags="-s -w" -o /out/openpatch-server ./cmd/server

FROM alpine:3.20

RUN apk add --no-cache ca-certificates tzdata && adduser -D -H -u 10001 openpatch

COPY --from=build /out/openpatch-server /usr/local/bin/openpatch-server

USER openpatch
EXPOSE 3000
ENTRYPOINT ["/usr/local/bin/openpatch-server"]
