#!/bin/sh
# Check, test and cross-compile in Docker. Nothing to install but Docker.
set -eu
cd "$(dirname "$0")"
exec docker run --rm -v "$PWD":/src -w /src -v pq-doctor-gocache:/root/.cache/go-build \
  -e VERSION="${VERSION:-dev}" "${GO_IMAGE:-golang:1-trixie}" bash -euo pipefail -c '
  go version
  bad=$(gofmt -l .); [ -z "$bad" ] || { echo "gofmt needed: $bad" >&2; gofmt -d . >&2; exit 1; }
  go vet ./... && GOOS=darwin go vet ./...
  go test -race -count=1 -v ./... | grep -vE "^=== "
  for t in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64; do
    CGO_ENABLED=0 GOOS=${t%/*} GOARCH=${t#*/} go build -trimpath -buildvcs=false \
      -ldflags "-s -w -X main.version=$VERSION" -o dist/pq-doctor-${t%/*}-${t#*/} .
  done
  ls -lh dist'
