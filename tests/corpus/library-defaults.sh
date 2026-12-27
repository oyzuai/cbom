#!/usr/bin/env bash
# Go 1.27.5 and Node.js 24.14.1. Builds fixtures without running them.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export GOTOOLCHAIN=local CGO_ENABLED=0 GOOS=linux GOARCH=amd64
test "$(go env GOVERSION)" = go1.27.5
test "$(node --version)" = v24.14.1
for fixture in tls tls-custom clean; do
  (cd "$here/src/go" && go build -trimpath -buildvcs=false -ldflags="-s -w" -o "$work/$fixture" "./$fixture")
  node "$here/zstd.js" < "$work/$fixture" > "$here/built/go-$fixture.zst"
done
