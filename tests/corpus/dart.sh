#!/usr/bin/env bash
# Builds the Flutter apps into the folder it is given: Dart's compiler makes the
# same library that Flutter puts into an app. What Flutter adds itself is left
# out. It needs python3 and the Dart SDK 3.14 for Linux on x86-64, whose folder
# is in DART.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=$1
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cp -r "$here/src/dart" "$work/vault" && cd "$work/vault"
"$DART/bin/dart" pub get --enforce-lockfile >/dev/null

"$DART/bin/dartaotruntime" "$DART/bin/snapshots/gen_kernel_aot.dart.snapshot" --aot --no-embed-sources \
  --platform "$DART/lib/_internal/vm_platform_product.dill" --packages .dart_tool/package_config.json \
  -o app.dill package:vault/main.dart
library() { "$DART/bin/utils/gen_snapshot" --strip "$@" app.dill; }
library --snapshot_kind=app-aot-elf --elf=libapp.so
library --snapshot_kind=app-aot-elf --elf=libhidden.so --obfuscate
library --snapshot_kind=app-aot-macho-dylib --macho=App
python3 -I "$here/dart.py" "$out"
