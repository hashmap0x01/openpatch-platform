# Build the Go control-plane binary and keep the runtime image small.
FROM golang:1.26-alpine AS build

WORKDIR /src
RUN apk add --no-cache ca-certificates

COPY server/go.mod server/go.sum* ./
RUN go mod download

COPY server/ ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/openpatch-server ./cmd/server

FROM alpine:3.20

RUN apk add --no-cache ca-certificates tzdata && adduser -D -H -u 10001 openpatch

COPY --from=build /out/openpatch-server /usr/local/bin/openpatch-server

USER openpatch
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/openpatch-server"]
