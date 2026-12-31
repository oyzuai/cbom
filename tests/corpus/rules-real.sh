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
(
  cd "$out"
  sha256sum -c <<'SUMS'
9cd43ea8c79ca3c6ce81e7d4be81c5c8115febd2750f493f699fa41b92e209b3  minio-8.5.17.jar
69020b3bd20984543e817393f2e6c01a890ef2e37a77dd11d6d8508181d079ab  postgresql-42.7.5.jar
60aca7428c5a1ff3655b70541a98ff3d70dded48ac1324dae1af39f1b61914af  google-http-client-1.43.3.jar
SUMS
)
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
  case "$base" in arrays.jar) expected=0 ;; *) expected=3 ;; esac
  [ "$live" = "$expected" ]
  [ "$live" = "$saved" ]
  cmp "$out/$base.scan.json" "$out/$base.check.json"
  python3 - "$out/$base.check.json" "$base" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as file:
    report = json.load(file)
rows = {row["id"]: row for row in report["rules"]}
expected = {
    "DigiCertGlobalRootCA.der": [
        ("sha1-signature", "broken", 1), ("short-rsa", "broken", 0), ("short-rsa", "unknown", 1),
    ],
    "arrays.jar": [
        ("md5-signature", "unknown", 2), ("sha1-signature", "unknown", 2),
        ("des", "unknown", 1), ("short-rsa", "unknown", 3),
    ],
    "google-http-client-1.43.3.jar": [("sha1-signature", "broken", 1), ("certificate-check", "broken", 3)],
    "minio-8.5.17.jar": [("md5-signature", "unknown", 3), ("certificate-check", "broken", 2)],
    "postgresql-42.7.5.jar": [("md5-signature", "unknown", 6), ("certificate-check", "broken", 1)],
}
for rule, answer, count in expected[sys.argv[2]]:
    assert rows[rule][answer] == count, (sys.argv[2], rule, answer, rows[rule])
if sys.argv[2] == "arrays.jar":
    assert report["unread"] == 3, report
    for row in rows.values():
        assert sum(row[key] for key in ("broken", "kept", "unknown")) == 34, row
        if row["id"] not in {"md5-signature", "sha1-signature", "des", "short-rsa"}:
            assert row["unknown"] == 0, row
PY
done
