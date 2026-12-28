#!/usr/bin/env bash
# Go 1.27.5 and Node.js 24.14.1. Builds fixtures without running them.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d "$here/.library-defaults.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
if [[ ${1:-} == --packages ]]; then
  # Read both published packages as data.
  scanner=${2:?pass the path of the CBOM scanner}
  curl -fLsS --proto '=https' --proto-redir '=https' \
    https://security.debian.org/debian-security/pool/updates/main/o/openssl/libssl3t64_3.5.10-1~deb13u1_amd64.deb \
    -o "$work/openssl.deb"
  curl -fLsS --proto '=https' --proto-redir '=https' \
    https://deb.debian.org/debian/pool/main/o/openssh/openssh-client_10.0p1-7+deb13u4_amd64.deb \
    -o "$work/openssh.deb"
  (
    cd "$work"
    sha256sum -c <<'SHA256'
0637cf06d62cb22ef7b285b2e9b43a2ad6c27efcd6cc477e4b17115ded573031  openssl.deb
8fff343654f86c3b3266f94cd338c7b4da2e386da029327815118ea00bce03b9  openssh.deb
SHA256
  )
  "$scanner" scan "$work/openssl.deb" "$work/openssh.deb"
  exit
fi
export GOTOOLCHAIN=local CGO_ENABLED=0 GOOS=linux GOARCH=amd64
test "$(go env GOVERSION)" = go1.27.5
test "$(node --version)" = v24.14.1
for fixture in tls tls-custom tls-debug clean; do
  (cd "$here/src/go" && go build -trimpath -buildvcs=false -ldflags="-s -w" -o "$work/$fixture" "./$fixture")
  node "$here/zstd.js" < "$work/$fixture" > "$here/built/go-$fixture.zst"
done
