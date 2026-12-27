#!/usr/bin/env bash
# Run with OpenJDK 25.0.1, Rust 1.99.1, curl and Python 3.11 or later.
# Pass the scanner built at 9d508f0a and the scanner built with the source reader change.
set -euo pipefail
before=${1:?pass the baseline scanner}
after=${2:?pass the current scanner}
here=$(cd "$(dirname "$0")" && pwd)
work="$here/../../target/java-platform"
mkdir -p "$work/classes" "$work/inputs"

javac --release 17 -g:source,lines -d "$work/classes" "$here/src/java/pieces/pieces/Pieces.java"
jar --create --file "$work/inputs/pieces.jar" -C "$work/classes" .

central=https://repo.maven.apache.org/maven2
for artifact in commons-codec/commons-codec/1.17.2/commons-codec-1.17.2 \
  com/google/crypto/tink/tink/1.15.0/tink-1.15.0 \
  com/squareup/okhttp3/okhttp/4.12.0/okhttp-4.12.0; do
  for suffix in .jar -sources.jar; do
    curl --fail --silent --show-error --location \
      "$central/$artifact$suffix" -o "$work/inputs/${artifact##*/}$suffix"
  done
done

scan() {
  "$1" scan --format sarif --output "$2" \
    --source "$here/src/java/pieces" \
    --source "$work/inputs/commons-codec-1.17.2-sources.jar" \
    --source "$work/inputs/tink-1.15.0-sources.jar" \
    --source "$work/inputs/okhttp-4.12.0-sources.jar" \
    "$work/inputs/pieces.jar" "$work/inputs/commons-codec-1.17.2.jar" \
    "$work/inputs/tink-1.15.0.jar" "$work/inputs/okhttp-4.12.0.jar"
}
scan "$before" "$work/before.sarif"
scan "$after" "$work/after.sarif"

python3 - "$work/before.sarif" "$work/after.sarif" <<'PY'
import json
import sys

def findings(path):
    with open(path, encoding="utf-8") as stream:
        report = json.load(stream)
    return {
        (result["ruleId"], json.dumps(result["locations"], sort_keys=True))
        for run in report["runs"]
        for result in run["results"]
        if "evidence" in result.get("properties", {})
    }

before, after = map(findings, sys.argv[1:])
if not before:
    sys.exit("Baseline produced no findings")
if missing := before - after:
    sys.exit("Missing findings:\n" + "\n".join(f"{rule} {location}" for rule, location in sorted(missing)))
print(f"{len(before)} baseline findings, {len(after)} current findings")
PY
