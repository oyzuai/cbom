#!/usr/bin/env bash
# Fails unless FOLDER has the programs that were reviewed, with the digests in
# `action/release.txt`, the two lists for each, `SHA256SUMS`, and nothing else.
#
#   release/check.sh FOLDER
set -euo pipefail
list=$(cd "$(dirname "$0")/.." && pwd)/action/release.txt
cd "$1"

version=$(head -n 1 "$list")
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "release.txt doesn't start with a version" >&2; exit 1; }
tail -n +2 "$list" | diff - SHA256SUMS
sha256sum --check --strict SHA256SUMS

wanted=SHA256SUMS
for system in {x86_64,aarch64}-{linux,macos,windows}; do
  name=oyzu-cbom-$version-$system
  case $system in *-windows) end=zip ;; *) end=tar.gz ;; esac
  wanted+=$'\n'$name.$end$'\n'$name.sbom.cdx.json$'\n'$name.cbom.cdx.json
done
diff <(LC_ALL=C sort <<<"$wanted") <(find . -mindepth 1 -printf '%P\n' | LC_ALL=C sort)
