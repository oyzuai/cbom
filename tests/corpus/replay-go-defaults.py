#!/usr/bin/env python3
"""Compare CBOM readers on pinned releases. Open package members as data only."""

import argparse
import bz2
import hashlib
import json
import shutil
import subprocess
import tempfile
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
MOST = 400 << 20
CONDA = "https://conda.anaconda.org/conda-forge/linux-64/"
PUBLISHED = (
    ("Prometheus 2.34.0", "crypto/tls", CONDA + "prometheus-2.34.0-ha8f183a_0.tar.bz2",
     "8fa3d0b91d722c2e98ce9f74f497f9e5a7134f60cd9454766a84bd887b948954", ("prometheus",)),
    ("Task 3.55.0", "crypto/tls", CONDA + "go-task-3.55.0-hfc2019e_0.conda",
     "1ea83fc89839184365743d50a8292265508441d213f6098fe44eeb7bfb503dbd", ("task",)),
    ("cosign 3.1.4", "crypto/tls", CONDA + "cosign-3.1.4-ha1ccbab_0.conda",
     "cd673eee2e7274fb1fd14e88b804a7b9a60268c86224f00d22fdf1c90240740d", ("cosign",)),
    ("Traefik 3.8.3", "crypto/tls", CONDA + "traefik-3.8.3-h1266ff2_0.conda",
     "29442356faee037dee1f2d294949a30b283eef4044971fd3191c92e20022aa0d", ("traefik",)),
    ("Git LFS 3.8.1", "crypto/tls", CONDA + "git-lfs-3.8.1-h2c09266_0.conda",
     "0989aa942a936cc8e51febb2fcc9dbe7825c53b7b0304aa3976f1b95c29cae58", ("git-lfs",)),
    ("MinIO AIStor 2026-09-19", "crypto/tls",
     "https://dl.min.io/aistor/minio/release/linux-amd64/archive/minio.RELEASE.2026-09-19T17-05-25Z",
     "bc7c22c306f18af89726c44200f4f0bb35c93cab6a67ce5cb8ba76b322f18aca", ("minio",)),
    ("miniserve 0.35.0", "rustls", CONDA + "miniserve-0.35.0-hf19af3b_0.conda",
     "05039885b08a5a03ef9d7d71559cc2a997e7265128d637a14ee7296cac5a734c", ("miniserve",)),
    ("cargo-edit 0.13.13", "rustls", CONDA + "cargo-edit-0.13.13-hb17b654_0.conda",
     "284d83470eecdebb934ecfd4f4d14a55061779d7c35e40378ec36d48c7e780ba", ("cargo-upgrade",)),
    ("wasm-pack 0.15.2", "rustls", CONDA + "wasm-pack-0.15.2-hf19af3b_0.conda",
     "e54e6ebd2b037ba2290b5612592a81196c0af1b4951986313066cb44de3b8f8e", ("wasm-pack",)),
    ("Trunk 0.22.3", "rustls", CONDA + "trunk-0.22.3-hf19af3b_0.conda",
     "07d3f04aaac7fbcbcc2d900f6dc3e6fa7faf49ebc0a0a2eb5b03aa8cafe1e482", ("trunk",)),
    ("OpenSSH 9.6p1", "OpenSSH", CONDA + "openssh-9.6p1-h2d3b35a_0.conda",
     "9342d9284855dfb958890f0dbaea9fb263f5a467d48cf14ad46881d3911ae751", ("ssh",)),
    ("OpenSSL 3.5.10 (conda-forge)", "OpenSSL", CONDA + "openssl-3.5.10-h781a0a9_0.conda",
     "57e4df9df78560e0399ed0c43d13889f9f3196a7d34da00b804dd22477dbf735", ("libssl.so.3", "libcrypto.so.3")),
    ("OpenSSL 3.0.13 (Ubuntu)", "OpenSSL",
     "https://archive.ubuntu.com/ubuntu/pool/main/o/openssl/libssl3t64_3.0.13-0ubuntu3_amd64.deb",
     "6cde53feabd28f26586a4db2ffb9fc84e7b0598aee15b33bee907b6392a92d24", ("libssl.so.3", "libcrypto.so.3")),
    ("OpenJDK 11.0.1", "SunJSSE",
     GITHUB + "/AdoptOpenJDK/openjdk11-binaries/releases/download/jdk-11.0.1%2B13/OpenJDK11U-jdk_x64_linux_hotspot_11.0.1_13.tar.gz",
     "22bd2f1a2e0cb6e4075967bfeda4a960b0325879305aa739a0ba2d6e5cd4c3e2", ("release",)),
    ("OpenJDK 11.0.8", "SunJSSE",
     GITHUB + "/AdoptOpenJDK/openjdk11-binaries/releases/download/jdk-11.0.8%2B10/OpenJDK11U-jre_x64_linux_hotspot_11.0.8_10.tar.gz",
     "98615b1b369509965a612232622d39b5cefe117d6189179cbad4dcef2ee2f4e1", ("release",)),
    ("OpenJDK 11.0.9.1", "SunJSSE",
     GITHUB + "/AdoptOpenJDK/openjdk11-binaries/releases/download/jdk-11.0.9.1%2B1/OpenJDK11U-jre_x64_linux_hotspot_11.0.9.1_1.tar.gz",
     "73ce5ce03d2efb097b561ae894903cdab06b8d58fbc2697a5abe44ccd8ecc2e5", ("release",)),
    ("OpenJDK 12.0.2", "SunJSSE",
     GITHUB + "/AdoptOpenJDK/openjdk12-binaries/releases/download/jdk-12.0.2%2B10/OpenJDK12U-jre_x64_linux_hotspot_12.0.2_10.tar.gz",
     "1e43c4129272d49f7d3c25b6054d5f1140a7168864d9a9b965f9295adc62e44b", ("release",)),
    ("OpenJDK 13", "SunJSSE",
     GITHUB + "/AdoptOpenJDK/openjdk13-binaries/releases/download/jdk-13%2B33/OpenJDK13U-jre_x64_linux_hotspot_13_33.tar.gz",
     "73800a0d7c4e81df408a8518d282aa2c001ce4ee15541574c639dfc3564f708f", ("release",)),
    ("OpenJDK 13.0.1", "SunJSSE",
     GITHUB + "/AdoptOpenJDK/openjdk13-binaries/releases/download/jdk-13.0.1%2B9/OpenJDK13U-jre_x64_linux_hotspot_13.0.1_9.tar.gz",
     "5bd06d9df1f76d953658fbe36812809b43e2d9dd00093e023aded64846f7af5a", ("release",)),
    ("OpenJDK 11.0.15", "SunJSSE",
     GITHUB + "/adoptium/temurin11-binaries/releases/download/jdk-11.0.15%2B10/OpenJDK11U-jre_x64_linux_hotspot_11.0.15_10.tar.gz",
     "22831fd097dfb39e844cb34f42064ff26a0ada9cd13621d7b8bca8e9b9d3a5ee", ("release",)),
)


def copy(source, destination):
    with destination.open("wb") as out:
        remaining = MOST
        while data := source.read(min(1 << 20, remaining + 1)):
            remaining -= len(data)
            if remaining < 0:
                raise ValueError(f"oversized archive member: {destination.name}")
            out.write(data)


def fetch(address, packed, expected):
    if not packed.exists():
        request = urllib.request.Request(address, headers={"User-Agent": "cbom-replay"})
        with urllib.request.urlopen(request, timeout=90) as response:
            size = response.headers.get("Content-Length")
            if size is not None and int(size) > MOST:
                raise ValueError(f"oversized release asset: {packed.name}")
            copy(response, packed)
    with packed.open("rb") as source:
        if hashlib.file_digest(source, "sha256").hexdigest() != expected:
            raise ValueError(f"release digest changed: {packed.name}")


def binaries(folder):
    for name, platform, repo, tag, archive, executable, expected in PACKAGES:
        address = f"{GITHUB}/{repo}/releases/download/{tag}/{archive}"
        packed = folder / archive
        fetch(address, packed, expected)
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


def members(bundle, names, folder):
    wanted = set(names)
    for entry in bundle:
        leaf = Path(entry.name).name
        if leaf in wanted and entry.isfile():
            if entry.size > MOST:
                raise ValueError(f"oversized package member: {entry.name}")
            with bundle.extractfile(entry) as source:
                copy(source, folder / leaf)
            wanted.remove(leaf)
            if not wanted:
                return
    raise ValueError(f"missing package members: {', '.join(sorted(wanted))}")


def package_assets(scratch):
    for i, (label, library, address, expected, names) in enumerate(PUBLISHED):
        archive = scratch / address.rsplit("/", 1)[1]
        fetch(address, archive, expected)
        folder = scratch / f"package-{i}"
        folder.mkdir(exist_ok=True)
        if archive.suffix == ".conda":
            with zipfile.ZipFile(archive) as outer, tempfile.TemporaryFile(dir=scratch) as inner:
                package, = [name for name in outer.namelist() if name.startswith("pkg-") and name.endswith(".tar.zst")]
                if outer.getinfo(package).file_size > MOST:
                    raise ValueError(f"oversized conda package: {package}")
                with outer.open(package) as stream:
                    shutil.copyfileobj(stream, inner)
                inner.seek(0)
                with subprocess.Popen(["zstd", "-d", "-c"], stdin=inner, stdout=subprocess.PIPE) as data:
                    with tarfile.open(fileobj=data.stdout, mode="r|") as bundle:
                        members(bundle, names, folder)
                    # Consume the rest of this verified archive before closing the pipe.
                    while data.stdout.read(1 << 20):
                        pass
                    if data.wait():
                        raise ValueError(f"invalid conda data stream: {package}")
        elif archive.suffix == ".deb":
            with subprocess.Popen(["dpkg-deb", "--fsys-tarfile", archive], stdout=subprocess.PIPE) as data:
                with tarfile.open(fileobj=data.stdout, mode="r|") as bundle:
                    members(bundle, names, folder)
                while data.stdout.read(1 << 20):
                    pass
                if data.wait():
                    raise ValueError(f"invalid Debian package: {archive.name}")
        elif archive.name.startswith("minio.RELEASE."):
            shutil.copyfile(archive, folder / names[0])
        else:
            with tarfile.open(archive) as bundle:
                members(bundle, names, folder)
        if library == "SunJSSE":
            shutil.copyfile(Path(__file__).parent.parent / "made/Client.class", folder / "Client.class")
        path = folder if len(names) > 1 or library == "SunJSSE" else folder / names[0]
        yield label, "Linux amd64", library, address, path


def report(scanner, path, library):
    bill = json.loads(subprocess.check_output([scanner, "scan", str(path)]))
    protocol_name = "SSH" if library in ("OpenSSH", "golang.org/x/crypto") else "TLS"
    component = next((entry for entry in bill["components"]
                      if entry.get("name") == protocol_name and entry.get("type") == "cryptographic-asset"), None)
    if component is None:
        return "", f"no {protocol_name} finding", set()
    protocol = component["cryptoProperties"]["protocolProperties"]
    groups = {group for suite in protocol.get("cipherSuites", []) for group in suite.get("tlsGroups", [])}
    for property_ in component.get("properties", []):
        if property_["name"] not in ("oyzu-cbom:offers-by-default", "oyzu-cbom:offers-with-build-settings",
                                     "oyzu-cbom:key-exchange-default"):
            continue
        detail = json.loads(property_["value"])
        if detail["library"] != library:
            continue
        if library == "OpenSSL" and detail.get("groups"):
            if not detail.get("version-from", "").endswith("/libcrypto.so.3"):
                raise ValueError(f"OpenSSL version source is not the paired library: {detail}")
        offer = ", ".join(detail.get("groups", []))
        status = detail["status"] + (f" ({offer})" if offer else "")
        if detail.get("program-choices"):
            status += " · " + ", ".join(detail["program-choices"])
        if detail.get("possible-program-choices"):
            status += " · possible choices in " + ", ".join(detail["possible-program-choices"])
        if detail.get("program-choices-omitted"):
            status += f" · {detail['program-choices-omitted']} other choices omitted"
        return detail.get("version", ""), status, set(detail.get("groups", []))
    return "", ", ".join(sorted(groups)) or "no default groups", groups


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scratch", type=Path)
    parser.add_argument("--main", type=Path)
    parser.add_argument("--head", type=Path)
    args = parser.parse_args()
    if bool(args.main) != bool(args.head):
        parser.error("--main and --head go together")
    args.scratch.mkdir(exist_ok=True, parents=True)
    if not args.head:
        for _, _, _, _, path in binaries(args.scratch):
            print(path)
        return

    print("| Published artifact | Platform | Library | Version | Main | Draft |", flush=True)
    print("| --- | --- | --- | --- | --- | --- |", flush=True)
    losses = []
    verified = set()
    def compare(label, platform, library, address, path):
        _, before, previous = report(args.main, path, library)
        version, after, current = report(args.head, path, library)
        print(f"| [{label}]({address}) | {platform} | {library} | {version} | {before} | {after} |", flush=True)
        lost = previous - current
        if library == "SunJSSE" and label in (
            "OpenJDK 11.0.1", "OpenJDK 11.0.8", "OpenJDK 11.0.9.1", "OpenJDK 12.0.2"
        ):
            lost -= {"X25519", "X448"}
        if lost:
            losses.append(f"{label}: {', '.join(sorted(lost))}")
        if current and version:
            verified.add(label)

    for name, tag, platform, address, path in binaries(args.scratch):
        compare(f"{name} {tag}", platform, "crypto/tls", address, path)
        if name in ("gh", "rclone"):
            compare(f"{name} {tag} (SSH)", platform, "golang.org/x/crypto", address, path)
    for case in package_assets(args.scratch):
        compare(*case)
        if case[0].startswith("MinIO"):
            compare(case[0] + " (SSH)", case[1], "golang.org/x/crypto", case[3], case[4])
    required = {"Prometheus 2.34.0", "OpenSSL 3.5.10 (conda-forge)", "OpenSSL 3.0.13 (Ubuntu)",
                "OpenSSH 9.6p1", "gh v2.108.0 (SSH)", "rclone v1.76.1 (SSH)",
                "OpenJDK 11.0.1", "OpenJDK 11.0.8", "OpenJDK 11.0.9.1", "OpenJDK 11.0.15",
                "OpenJDK 12.0.2", "OpenJDK 13", "OpenJDK 13.0.1"}
    if losses or required - verified:
        raise SystemExit(f"Lost groups: {losses}. Required offers missing: {sorted(required - verified)}")


if __name__ == "__main__":
    main()
