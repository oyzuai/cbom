#!/usr/bin/env bash
# Read the published and compiler-produced examples described in the PR.
# Usage: tests/corpus/rules-real.sh ./target/debug/oyzu-cbom
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
out="$root/target/rules-proof"
program=$(realpath "$1")
mkdir -p "$out"
for artifact in \
  io/minio/minio/8.5.17/minio-8.5.17.jar \
  org/postgresql/postgresql/42.7.5/postgresql-42.7.5.jar \
  com/google/http-client/google-http-client/1.43.3/google-http-client-1.43.3.jar
do
  file="$out/${artifact##*/}"
  [ -s "$file" ] || curl --fail --location --silent --show-error \
    "https://repo.maven.apache.org/maven2/$artifact" -o "$file"
done
for input in "$root/tests/made/rules/DigiCertGlobalRootCA.der" \
  "$root/tests/corpus/built/arrays.jar" "$out/google-http-client-1.43.3.jar" \
  "$out/minio-8.5.17.jar" "$out/postgresql-42.7.5.jar"
do
  base=${input##*/}
  cbom="$out/$base.cdx.json"
  "$program" scan --output "$cbom" "$input"
  live=0 saved=0
  "$program" scan --rules broken-today --format json "$input" >"$out/$base.scan.json" || live=$?
  "$program" check "$cbom" --rules broken-today --format json >"$out/$base.check.json" || saved=$?
  printf '%s scan=%s check=%s\n' "$base" "$live" "$saved"
  [ "$live" = 0 ] || [ "$live" = 3 ]
  [ "$live" = "$saved" ]
  cmp "$out/$base.scan.json" "$out/$base.check.json"
done
