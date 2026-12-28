#!/usr/bin/env bash
# On Linux with the repository's Rust toolchain, curl, dpkg-deb and Python 3:
# bash tests/corpus/mail-proxy-real.sh [base-commit]
set -euo pipefail

root=$(git rev-parse --show-toplevel)
base=${1:-74e4ed832e9d6506db3a2f01be27276e46873611}
mkdir -p "$root/.oyzu"
work=$(mktemp -d "$root/.oyzu/mail-proxy-comparison.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP
mkdir "$work/base"
git -C "$root" archive "$base" | tar -x -C "$work/base"
export CARGO_TARGET_DIR="$work/target"
(cd "$work/base" && cargo build --locked -j 4 --bin oyzu-cbom)
cp "$CARGO_TARGET_DIR/debug/oyzu-cbom" "$work/before"
(cd "$root" && cargo build --locked -j 4 --bin oyzu-cbom)

curl -fsSL https://archive.ubuntu.com/ubuntu/pool/main/p/postfix/postfix_3.11.7-1ubuntu3_amd64.deb -o "$work/postfix.deb"
curl -fsSL https://codeload.github.com/mtrojnar/stunnel/tar.gz/refs/tags/stunnel-5.77 -o "$work/stunnel.tar.gz"
curl -fsSL https://codeload.github.com/caddyserver/caddy/tar.gz/refs/tags/v2.11.4 -o "$work/caddy.tar.gz"
curl -fsSL https://maven.minecraftforge.net/net/minecraftforge/forge/1.20.1-47.4.0/forge-1.20.1-47.4.0-installer.jar -o "$work/forge.jar"

python3 - "$work" "$CARGO_TARGET_DIR/debug/oyzu-cbom" <<'PY'
from collections import Counter
from io import BytesIO
import json
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import zipfile

work, after = map(Path, sys.argv[1:])
before = work / "before"


def save(folder, name, data):
    path = work / folder / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path


package = subprocess.check_output(["dpkg-deb", "--fsys-tarfile", work / "postfix.deb"])
with tarfile.open(fileobj=BytesIO(package)) as deb:
    default = deb.extractfile("./usr/share/postfix/main.cf.debian").read()
    tls = deb.extractfile("./usr/share/postfix/main.cf.tls").read()
    main = save("postfix", "main.cf", default + tls)
    inputs = [main, save("postfix", "main.cf.tls", tls)]
    for name in ["main.cf.proto", "master.cf.proto"]:
        inputs.append(save("postfix", name, deb.extractfile(f"./etc/postfix/{name}").read()))

with tarfile.open(work / "stunnel.tar.gz") as source:
    prefix = "stunnel-stunnel-5.77/tools/"
    for member, name in [("stunnel.conf", "stunnel.conf"), ("stunnel.conf-sample.in", "stunnel-sample.conf")]:
        inputs.append(save("stunnel", name, source.extractfile(prefix + member).read()))

with tarfile.open(work / "caddy.tar.gz") as source:
    for member in source:
        if "/caddytest/integration/caddyfile_adapt/" in member.name and member.name.endswith(".caddyfiletest"):
            content = re.split(rb"(?m)^----------\r?$", source.extractfile(member).read(), maxsplit=1)[0]
            inputs.append(save("caddy", Path(member.name).stem + ".caddyfile", content))

with zipfile.ZipFile(work / "forge.jar") as installer:
    for name in ["unix_args.txt", "win_args.txt", "user_jvm_args.txt"]:
        inputs.append(save("java", name, installer.read(f"data/{name}")))


def report(binary, path):
    scan = subprocess.run(
        [binary, "scan", "--format", "cyclonedx", path], check=True, capture_output=True
    )
    return read_report(json.loads(scan.stdout))


def read_report(bill):
    artifact = next(
        item for item in bill["components"]
        if item["type"] == "file" and item["bom-ref"].startswith("artifact:1:")
    )
    coverage = next(
        item["value"] for item in artifact["properties"] if item["name"] == "oyzu-cbom:coverage"
    )
    findings = set()
    occurrences = set()
    for item in bill.get("components", []):
        if item["type"] != "cryptographic-asset":
            continue
        name = item["name"]
        findings.add((name, "asset", item["cryptoProperties"]["assetType"]))
        for p in item.get("properties", []):
            if p["name"] in {"oyzu-cbom:version-allowed", "oyzu-cbom:group-allowed", "oyzu-cbom:certificate-check"}:
                findings.add((name, p["name"], p["value"]))
        for suite in item["cryptoProperties"].get("protocolProperties", {}).get("cipherSuites", []):
            if "name" in suite:
                findings.add((name, "suite", suite["name"]))
        for place in item.get("evidence", {}).get("occurrences", []):
            occurrences.add((name, place.get("line"), place.get("symbol"), place.get("additionalContext")))
    return coverage, findings, occurrences


def coverage_reduced(before, after):
    rank = {"not-covered": 0, "partial": 1, "covered": 2}
    return rank[after] < rank[before]


failures = []
totals = Counter()
for path in sorted(inputs):
    old_state, old_names, old_places = report(before, path)
    state, names, places = report(after, path)
    lost = len(old_names - names) + len(old_places - places)
    print(f"{path.relative_to(work)}: {len(old_names)} -> {len(names)} findings, {old_state} -> {state}, {lost} lost")
    totals[path.parent.name] += 1
    if lost or coverage_reduced(old_state, state):
        failures.append(path.relative_to(work))
    if path == main and (state != "covered" or ("TLS", "asset", "protocol") not in names):
        failures.append(path.relative_to(work))
print("Compared " + ", ".join(f"{count} {name}" for name, count in sorted(totals.items())))
if failures:
    sys.exit("Check the results for " + ", ".join(map(str, failures)))
PY
