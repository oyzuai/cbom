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
  for fixture in tls-debug tls-custom tls-nil tls-minimum tls-argument; do
    GOOS=linux GOARCH=amd64 "$work/go/bin/go" build -trimpath -buildvcs=false -ldflags="-s -w" \
      -o "$work/go-$fixture" "./$fixture"
  done
  GOOS=linux GOARCH=arm64 "$work/go/bin/go" build -trimpath -buildvcs=false -ldflags="-s -w" \
    -o "$work/go-tls-argument-arm64" ./tls-argument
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
for fixture in custom nil minimum argument argument-arm64; do
  "$scanner" scan "$work/go-tls-$fixture" > "$work/go-$fixture.json"
done
if ! python3 - "$work" <<'PY'
import json, sys
from pathlib import Path
work = Path(sys.argv[1])
for fixture, setter in [("custom", "main.main"), ("nil", "main.transport"), ("minimum", None),
                        ("argument", "main.choose"), ("argument-arm64", "main.choose")]:
    bill = json.loads((work / f"go-{fixture}.json").read_text())
    offers = [json.loads(prop["value"]) for component in bill["components"]
              for prop in component.get("properties", [])
              if prop["name"] == "oyzu-cbom:offers-by-default"]
    offer, = [entry for entry in offers if entry["library"] == "crypto/tls"]
    print("Compiler-built group choice:", fixture, offer)
    if len(offer["groups"]) != 7 or (setter and setter not in offer.get("program-choices", [])):
        raise SystemExit(f"unexpected default with {fixture}: {offer}")
    if setter is None and (offer.get("program-choices") or offer["status"] != "offers by default"):
        raise SystemExit(f"a minimum protocol version is not a group choice: {offer}")
PY
then
  failed=1
fi

zstd -d -c "$here/built/rust-tls.zst" > "$work/rust-tls"
objcopy --strip-all "$work/rust-tls" "$work/rust-tls-stripped"
"$scanner" scan "$work/rust-tls-stripped" > "$work/rust-tls-stripped.json"
if ! python3 - "$work/rust-tls-stripped.json" <<'PY'
import json, sys
with open(sys.argv[1]) as file:
    bill = json.load(file)
offers = [json.loads(prop["value"]) for component in bill["components"]
          for prop in component.get("properties", [])
          if prop["name"] == "oyzu-cbom:offers-by-default"]
offer, = [entry for entry in offers if entry["library"] == "rustls"]
print("Stripped ring program:", offer)
if (offer["groups"] != ["P-384", "X25519", "P-256"] or offer["provider"] != "ring"
        or "couldn't be ruled out" not in offer["status"]):
    raise SystemExit(f"unexpected stripped ring default: {offer}")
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
