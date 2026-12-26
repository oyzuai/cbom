#!/usr/bin/env bash
# Builds the apps for iPhones and Macs into the folder it is given. It needs
# zig 0.17, openssl and python3, and nothing of Apple's.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=$1
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"

for processor in aarch64 x86_64; do
  flags=(-target "$processor-macos" -O2 -Wl,-undefined,dynamic_lookup)
  zig cc "${flags[@]}" "$here/src/apple/swift.c" -o "vault-$processor"
  zig cc "${flags[@]}" -dynamiclib "$here/src/apple/store.m" -o "store-$processor"
  zig cc -target "$processor-macos" -O2 -c "$here/src/apple/swift.c" -o vault.o
  zig ar rcD "libvault-$processor.a" vault.o
done
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout key.pem -out signer.pem \
  -days 36500 -subj "/CN=signer.example" 2>/dev/null
python3 -I "$here/apple.py" "$out"
