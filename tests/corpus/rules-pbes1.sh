#!/usr/bin/env bash
# Run with OpenSSL 3.5.4 and a built oyzu-cbom. The key is disposable test data.
# Usage: bash tests/corpus/rules-pbes1.sh ./target/debug/oyzu-cbom
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
program=$(realpath "$1")
out="$root/target/rules-pbes1"
mkdir -p "$out"
openssl version
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$out/key.pem"
openssl pkcs8 -topk8 -in "$out/key.pem" -v1 PBE-SHA1-3DES \
  -passout pass:fixture -out "$out/p8v1.pem"
rm "$out/key.pem"
"$program" scan --output "$out/p8v1.cdx.json" "$out/p8v1.pem"
live=0 saved=0
"$program" scan --rules broken-today --format json "$out/p8v1.pem" >"$out/live.json" || live=$?
"$program" check "$out/p8v1.cdx.json" --rules broken-today --format json >"$out/saved.json" || saved=$?
[ "$live" = 3 ] && [ "$saved" = 3 ]
cmp "$out/live.json" "$out/saved.json"
python3 - "$out/saved.json" <<'PY'
import json
import sys

with open(sys.argv[1]) as report:
    rules = {rule["id"]: rule for rule in json.load(report)["rules"]}
assert rules["3des"]["broken"] == 1, rules["3des"]
assert rules["sha1-signature"]["broken"] == 0, rules["sha1-signature"]
PY
