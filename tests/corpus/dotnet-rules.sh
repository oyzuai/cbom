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
    dll="$sample/bin/Release/net8.0/$sample.dll"
    "$cbom" scan "$dll" --output "$sample.cdx.json"
    "$cbom" scan "$dll" --rules nist-ir-8547 --format json > "$sample.json" || rc=$?
    python3 -I - "$sample.json" "$sample.cdx.json" "$sample" "$rc" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as stream:
    report = json.load(stream)
with open(sys.argv[2], encoding="utf-8") as stream:
    bill = json.load(stream)
sample = sys.argv[3]
status = int(sys.argv[4])
digest = next(asset for asset in bill["components"] if asset["name"] == "SHA-1")
occurrences = digest["evidence"]["occurrences"]
uses = {
    facts["occurrence"]: set(facts["uses"])
    for entry in digest["properties"]
    if entry["name"] == "oyzu-cbom:occurrence-use"
    for facts in [json.loads(entry["value"])]
}
call = "RSA.TrySignData" if sample == "Sign" else "RSA.VerifyData"
direction = "sign" if sample == "Sign" else "verify"
at_call = [uses.get(index, set()) for index, place in enumerate(occurrences) if place["symbol"] == call]
assert at_call and all(direction in flags for flags in at_call), digest
row = next(row for row in report["rules"] if row["id"] == "sha1-generation")
if sample == "Sign":
    assert status == report["status"] == 3 and row["broken"] > 0, report
else:
    getters = sum(place["symbol"] in ("HashAlgorithmName.get_SHA1", "HashAlgorithmName.SHA1")
                  for place in occurrences)
    assert all("sign" not in flags for flags in at_call), digest
    assert status == report["status"] == 0 and row["broken"] == 0, report
    assert row["unknown"] <= getters, report
    assert row["kept"] > 0, report
print(sample, "exit", report["status"], row)
PY
done
