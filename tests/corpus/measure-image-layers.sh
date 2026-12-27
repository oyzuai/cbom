#!/usr/bin/env bash
# Run on a Linux x86-64 machine with four available cores, a Docker engine,
# Python 3, GNU time, and util-linux taskset. Build both readers with
# cargo +1.99.1 build --release --locked before calling this script.
set -euo pipefail

if [[ $# != 4 || ! $4 =~ ^[0-9]+,[0-9]+,[0-9]+,[0-9]+$ ]]; then
    echo "Usage: $0 BEFORE_READER AFTER_READER NEW_OUTPUT_FOLDER CPU1,CPU2,CPU3,CPU4" >&2
    exit 2
fi

before=$(realpath "$1")
after=$(realpath "$2")
output=$(realpath -m "$3")
cores=$4
IFS=, read -r -a pinned <<< "$cores"
if [[ $(printf '%s\n' "${pinned[@]}" | sort -u | wc -l) != 4 ]]; then
    echo "Select four distinct logical CPUs on four cores." >&2
    exit 2
fi
mkdir -m 700 -- "$output"

{
    docker version
    python3 --version
    taskset --version
    /usr/bin/time --version
    "$before" --version
    "$after" --version
    printf 'Rust toolchain for both builds: 1.99.1\n'
    printf 'Logical CPUs: %s\n' "$cores"
} >"$output/tools.txt"

tag="cbom-layer-measure-$$:top"
trap 'docker image rm "$tag" >/dev/null 2>&1 || true' EXIT
printf 'case\tphase\tseconds\tpeak_kib\n' >"$output/measurements.tsv"

scan() {
    local case_name=$1 phase=$2 bin=$3 image=$4
    shift 4
    taskset -c "$cores" /usr/bin/time -a -o "$output/measurements.tsv" \
        -f "${case_name}\t${phase}\t%e\t%M" \
        "$bin" scan --output "$output/$case_name/$phase.json" "$@" "$image" \
        2>"$output/$case_name/$phase.stderr"
}

compare() {
    python3 - "$1" "$2" "${3:-}" <<'PY'
import json
import sys
from pathlib import Path

def report(path):
    result = json.loads(Path(path).read_bytes())
    for root in (result, result.get("metadata", {})):
        if "properties" in root:
            previous = root["properties"]
            root["properties"] = [
                prop for prop in previous
                if prop["name"] not in {"oyzu-cbom:kept-layers", "oyzu-cbom:kept-ownership"}
            ]
            if previous and not root["properties"]:
                del root["properties"]
    return result

if sys.argv[3] == "hit":
    reused = json.loads(Path(sys.argv[2]).read_bytes()).get("properties", [])
    if not any(prop["name"] == "oyzu-cbom:kept-layers" and int(prop["value"]) > 0 for prop in reused):
        sys.exit(f"No cached layers were reported: {sys.argv[2]}")

if report(sys.argv[1]) != report(sys.argv[2]):
    sys.exit(f"Reports differ: {sys.argv[1]} and {sys.argv[2]}")
PY
}

measure() {
    local case_name=$1 ref=$2 folder="$output/$1"
    mkdir -p -- "$folder/base" "$folder/top"
    mkdir -m 700 -- "$folder/kept"
    docker pull --platform linux/amd64 "$ref"
    docker image inspect "$ref" >"$folder/image.json"
    docker image save -o "$folder/base/image.tar" "$ref"
    local image="$folder/base/image.tar"
    scan "$case_name" before "$before" "$image"
    scan "$case_name" no-folder "$after" "$image"
    cmp "$folder/before.json" "$folder/no-folder.json"
    scan "$case_name" empty-folder "$after" "$image" --kept "$folder/kept"
    scan "$case_name" full-folder "$after" "$image" --kept "$folder/kept"
    cmp "$folder/before.json" "$folder/empty-folder.json"
    compare "$folder/before.json" "$folder/full-folder.json" hit

    if [[ $case_name == aspnet ]]; then
        mkdir -- "$folder/context"
        printf 'A new file in the smallest layer.\n' >"$folder/context/marker.txt"
        printf 'FROM %s\nCOPY marker.txt /cbom-benchmark-marker.txt\n' "$ref" \
            >"$folder/context/Dockerfile"
        docker build --platform linux/amd64 --network none --tag "$tag" "$folder/context"
        docker image save -o "$folder/top/image.tar" "$tag"
        scan "$case_name" before-top "$before" "$folder/top/image.tar"
        scan "$case_name" kept-top "$after" "$folder/top/image.tar" --kept "$folder/kept"
        compare "$folder/before-top.json" "$folder/kept-top.json" hit
    fi

    python3 - "$folder/kept" <<'PY'
import sys
from pathlib import Path

entry = next(path for path in sorted(Path(sys.argv[1]).iterdir()) if path.is_file())
data = bytearray(entry.read_bytes())
data[-1] ^= 1
entry.write_bytes(data)
PY
    scan "$case_name" damaged-folder "$after" "$image" --kept "$folder/kept"
    compare "$folder/before.json" "$folder/damaged-folder.json"
}

measure aspnet mcr.microsoft.com/dotnet/aspnet:8.0
measure sdk mcr.microsoft.com/dotnet/sdk:8.0
measure java eclipse-temurin:21-jre
measure python python:3.13-slim
measure alpine alpine:3.22
