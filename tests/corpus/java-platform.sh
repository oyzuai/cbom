#!/usr/bin/env bash
# Run with OpenJDK 25.0.1, Rust 1.99.1, curl and Python 3.11 or later.
# Pass the baseline scanner and the scanner built from the head under review.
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
    curl --fail --silent --show-error --location --retry 5 \
      "$central/$artifact$suffix" -o "$work/inputs/${artifact##*/}$suffix"
  done
done

# Each with its own source, since a scan takes one checkout.
scan() {
  "$1" scan --format sarif --output "$2-pieces.sarif" \
    --source "$here/src/java/pieces" "$work/inputs/pieces.jar"
  for name in commons-codec-1.17.2 tink-1.15.0 okhttp-4.12.0; do
    "$1" scan --format sarif --output "$2-$name.sarif" \
      --source "$work/inputs/$name-sources.jar" "$work/inputs/$name.jar"
  done
}
rm -f "$work"/before-*.sarif "$work"/after-*.sarif
scan "$before" "$work/before"
scan "$after" "$work/after"

python3 - "$work" <<'PY'
from collections import Counter
import json
import pathlib
import sys

def findings(when):
    reports = {
        path.name.removeprefix(when): json.loads(path.read_text(encoding="utf-8"))
        for path in pathlib.Path(sys.argv[1]).glob(f"{when}-*.sarif")
    }
    return Counter(
        (
            name,
            result["ruleId"],
            result["partialFingerprints"]["primaryLocationLineHash"].rpartition(":")[0],
            json.dumps(result["locations"], sort_keys=True),
        )
        for name, report in reports.items()
        for run in report["runs"]
        for result in run["results"]
        if "evidence" in result.get("properties", {})
    )

before, after = map(findings, ("before", "after"))
if not before:
    sys.exit("Baseline produced no findings")
if missing := before - after:
    sys.exit("Missing findings:\n" + "\n".join(
        f"{count} × {' '.join(key)}" for key, count in sorted(missing.items())
    ))
print(f"{before.total()} baseline findings, {after.total()} current findings")
PY
