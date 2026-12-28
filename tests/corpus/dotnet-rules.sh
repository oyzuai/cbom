#!/bin/sh
# Compile two small assemblies with .NET SDK 8.0.408, then scan them without running them.
set -eu
cbom=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
src=$(cd "$(dirname "$0")/src/dotnet/rules" && pwd)
out=$(mkdir -p target/dotnet-rules && cd target/dotnet-rules && pwd)
printf '%s\n' '{"sdk":{"version":"8.0.408","rollForward":"disable"}}' > "$out/global.json"
cd "$out"
for sample in Sign Verify; do
    mkdir -p "$sample"
    cp "$src/Signature.csproj" "$src/$sample.cs" "$sample/"
    dotnet build "$sample/Signature.csproj" --nologo --configuration Release -p:Sample="$sample"
    rc=0
    "$cbom" scan "$sample/bin/Release/net8.0/$sample.dll" --rules nist-ir-8547 --format json > "$sample.json" || rc=$?
    python3 -I - "$sample.json" "$sample" "$rc" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as stream:
    report = json.load(stream)
row = next(row for row in report["rules"] if row["id"] == "sha1-generation")
if sys.argv[2] == "Sign":
    assert int(sys.argv[3]) == report["status"] == 3 and row["broken"] > 0, report
else:
    assert int(sys.argv[3]) == report["status"] == 0 and row["broken"] == row["unknown"] == 0, report
    assert row["kept"] > 0, report
print(sys.argv[2], "exit", report["status"], row)
PY
done
