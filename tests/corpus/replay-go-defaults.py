#!/usr/bin/env python3
"""Read five pinned Go release executables, then compare two CBOM readers."""

import argparse
import bz2
import hashlib
import json
import shutil
import subprocess
import tarfile
import urllib.request
import zipfile
from pathlib import Path

GITHUB = "https://github.com"
PACKAGES = (
    ("caddy", "Linux amd64", "caddyserver/caddy", "v2.11.9",
     "caddy_2.11.9_linux_amd64.tar.gz", "caddy",
     "5b8cb7faf8726a2028ad96a66e54e6e81e8f361bc6175e5d22bbd997cc5177fb"),
    ("gh", "Windows amd64", "cli/cli", "v2.108.0",
     "gh_2.108.0_windows_amd64.zip", "gh.exe",
     "fbf16c540c4c167fd0b55da15e52cd62ee47a36bdb54e3092583699eff301ef7"),
    ("rclone", "macOS arm64", "rclone/rclone", "v1.76.1",
     "rclone-v1.76.1-osx-arm64.zip", "rclone",
     "f8a11796fca19cf93e8f2ea9975c63ce976b48975af3f3ccf734441479eac292"),
    ("hugo", "Linux amd64", "gohugoio/hugo", "v0.173.2",
     "hugo_0.173.2_linux-amd64.tar.gz", "hugo",
     "39c0e752107a8c38249cc44d5202c702b449a691619f977c4d011bec052c8d02"),
    ("restic", "macOS amd64", "restic/restic", "v0.20.0",
     "restic_0.20.0_darwin_amd64.bz2", "restic",
     "21f0070ef2bc6f3da2e33c070628e3e026e5237ba5fcddb1f9e0e8cabdd809d5"),
)
MOST = 160 << 20


def copy(source, destination):
    with destination.open("wb") as out:
        shutil.copyfileobj(source, out)


def binaries(folder):
    for name, platform, repo, tag, archive, executable, expected in PACKAGES:
        address = f"{GITHUB}/{repo}/releases/download/{tag}/{archive}"
        packed = folder / archive
        if not packed.exists():
            request = urllib.request.Request(address, headers={"User-Agent": "cbom-replay"})
            with urllib.request.urlopen(request, timeout=60) as response:
                if int(response.headers["Content-Length"]) > MOST:
                    raise ValueError(f"oversized release asset: {archive}")
                copy(response, packed)
        with packed.open("rb") as source:
            if hashlib.file_digest(source, "sha256").hexdigest() != expected:
                raise ValueError(f"release digest changed: {archive}")
        target = folder / executable
        if archive.endswith(".zip"):
            with zipfile.ZipFile(packed) as bundle:
                member, = (item for item in bundle.infolist() if Path(item.filename).name == executable)
                if member.is_dir() or member.file_size > MOST:
                    raise ValueError(f"too large: {executable}")
                with bundle.open(member) as source:
                    copy(source, target)
        elif archive.endswith(".tar.gz"):
            with tarfile.open(packed, "r:gz") as bundle:
                member, = (item for item in bundle if Path(item.name).name == executable)
                if not member.isfile() or member.size > MOST:
                    raise ValueError(f"invalid executable: {executable}")
                with bundle.extractfile(member) as source:
                    copy(source, target)
        else:
            with bz2.open(packed, "rb") as source:
                data = source.read(MOST + 1)
                if len(data) > MOST:
                    raise ValueError(f"too large: {executable}")
                target.write_bytes(data)
        yield name, tag, platform, address, target


def report(scanner, path):
    bill = json.loads(subprocess.check_output([scanner, "scan", str(path)]))
    component = next((entry for entry in bill["components"]
                      if entry.get("name") == "TLS" and entry.get("type") == "cryptographic-asset"), None)
    if component is None:
        return "", "no TLS finding", 0
    protocol = component["cryptoProperties"]["protocolProperties"]
    sets = [group for suite in protocol.get("cipherSuites", []) for group in suite.get("tlsGroups", [])]
    for property_ in component.get("properties", []):
        if property_["name"] not in ("oyzu-cbom:offers-by-default", "oyzu-cbom:offers-with-build-settings",
                                     "oyzu-cbom:key-exchange-default"):
            continue
        detail = json.loads(property_["value"])
        if detail["library"] == "crypto/tls":
            version = detail.get("version", "")
            offer = ", ".join(detail.get("groups", []))
            return version, detail["status"] + (f" ({offer})" if offer else ""), len(detail.get("groups", []))
    return "", ", ".join(sets) or "no default groups", len(set(sets))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scratch", type=Path)
    parser.add_argument("--main", type=Path)
    parser.add_argument("--head", type=Path)
    args = parser.parse_args()
    if bool(args.main) != bool(args.head):
        parser.error("--main and --head go together")
    args.scratch.mkdir(exist_ok=True, parents=True)
    if args.head:
        print("| Published program | Platform | Inferred Go version | Main | Draft |")
        print("| --- | --- | --- | --- | --- |")
    group_counts = {}
    for name, tag, platform, address, path in binaries(args.scratch):
        if args.head:
            _, before, _ = report(args.main, path)
            version, after, group_counts[name] = report(args.head, path)
            print(f"| [{name} {tag}]({address}) | {platform} | {version} | {before} | {after} |")
        else:
            print(str(path))
    if args.head and group_counts != {"caddy": 0, "gh": 7, "rclone": 7, "hugo": 7, "restic": 7}:
        raise SystemExit(f"unexpected upstream Go group counts: {group_counts}")


if __name__ == "__main__":
    main()
