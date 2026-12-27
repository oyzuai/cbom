#!/usr/bin/env bash
# Replays the published packages and builds the Go directive fixture on Linux.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
scanner=$(realpath "${1:?pass the built CBOM scanner}")
base=${2:?pass the baseline commit to compare}
work=$(mktemp -d "$here/.replay-defaults.XXXXXXXX")
trap 'rm -rf "$work"' EXIT

bash "$here/library-defaults.sh" --packages "$scanner" > "$work/debian.json"
failed=0
if ! python3 - "$work/debian.json" <<'PY'
import json, sys
with open(sys.argv[1]) as file:
    contents = file.read()
bill = json.loads(contents[contents.index("{"):])
expected = {"OpenSSL": ("3.5.10", 8), "OpenSSH": ("10.0p2", 12)}
seen = {}
for component in bill["components"]:
    for prop in component.get("properties", []):
        if prop["name"] != "oyzu-cbom:offers-by-default":
            continue
        offer = json.loads(prop["value"])
        if offer["library"] in expected:
            seen[offer["library"]] = (offer["version"], len(offer["groups"]))
print("Debian offers:", seen)
if seen != expected:
    raise SystemExit("unexpected upstream defaults for the pinned Debian artifacts")
PY
then
  failed=1
fi

curl -fLsS --proto '=https' --proto-redir '=https' \
  https://dl.google.com/go/go1.27.5.linux-amd64.tar.gz -o "$work/go.tgz"
printf '%s  %s\n' 174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91 "$work/go.tgz" | sha256sum -c
tar -xzf "$work/go.tgz" -C "$work"
(
  cd "$here/src/go"
  export GOTOOLCHAIN=local GOPROXY=off GOCACHE="$work/go-cache" CGO_ENABLED=0
  for fixture in tls-debug tls-custom; do
    "$work/go/bin/go" build -trimpath -buildvcs=false -ldflags="-s -w" \
      -o "$work/go-$fixture" "./$fixture"
  done
)
"$work/go/bin/go" version -m "$work/go-tls-debug" | sed -n '/go1\.27\.5\|DefaultGODEBUG/p'
"$scanner" scan "$work/go-tls-debug" > "$work/go-debug.json"
if ! python3 - "$work/go-debug.json" <<'PY'
import json, sys
with open(sys.argv[1]) as file:
    bill = json.load(file)
offers = [json.loads(prop["value"]) for component in bill["components"]
          for prop in component.get("properties", [])
          if prop["name"] == "oyzu-cbom:offers-with-build-settings"]
offer, = offers
print("Compiler-built directive:", offer)
if (offer["settings"] != ["tlsmlkem=0"] or offer["x25519mlkem768"]
        or len(offer["groups"]) != 4):
    raise SystemExit("unexpected groups for //go:debug tlsmlkem=0")
PY
then
  failed=1
fi
"$scanner" scan "$work/go-tls-custom" > "$work/go-custom.json"
if ! python3 - "$work/go-custom.json" <<'PY'
import json, sys
with open(sys.argv[1]) as file:
    bill = json.load(file)
choices = [json.loads(prop["value"]) for component in bill["components"]
           for prop in component.get("properties", [])
           if prop["name"] == "oyzu-cbom:key-exchange-default"]
choice, = [entry for entry in choices if entry["library"] == "crypto/tls"]
print("Compiler-built group choice:", choice)
if choice["status"] != "set by the program, not followed" or "groups" in choice:
    raise SystemExit("unexpected default for a compiler-built CurvePreferences assignment")
PY
then
  failed=1
fi

git fetch --depth=1 origin "$base"
mkdir "$work/base"
git archive "$base" | tar -x -C "$work/base"
cargo build --locked --release -j 4 --manifest-path "$work/base/Cargo.toml" \
  --target-dir "$work/base-target"
python3 "$here/replay-go-defaults.py" "$work/programs" \
  --main "$work/base-target/release/oyzu-cbom" --head "$scanner"
exit "$failed"
