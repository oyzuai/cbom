#!/usr/bin/env python3
"""release/bills.py FOLDER

Writes what is in each program that `release/build.sh` put into FOLDER, beside it: the
libraries that it was built from (NAME.sbom.cdx.json), and the cryptography that our own
tool finds in it (NAME.cbom.cdx.json). Their digests go into SHA256SUMS too. The same
commit gives the same files.
"""

import hashlib
import json
import os
import subprocess
import sys
import tomllib
import uuid
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
TARGETS = {"linux": "unknown-linux-musl", "macos": "apple-darwin", "windows": "pc-windows-gnullvm"}
# What the linker adds comes with this.
ZIG = "0.17.1"


def output(*command):
    return subprocess.run(command, check=True, stdout=subprocess.PIPE, text=True, cwd=HERE).stdout


def libraries(target):
    """What cargo builds into the program for this target, and what each of them uses."""
    about = json.loads(output("cargo", "metadata", "--locked", "--format-version", "1", "--filter-platform", target))
    packages = {of["id"]: of for of in about["packages"]}
    root = about["resolve"]["root"]
    labels = {f"{of['name']} v{of['version']}": of["id"] for of in packages.values()}
    if len(labels) != len(packages):
        raise ValueError("Multiple sources for the same Cargo name and version")

    # Metadata can include features the target never builds. Take both the
    # packages and their edges from the same normal tree as the notices.
    tree = output("cargo", "tree", "--locked", "-e", "normal", "--target", target, "--prefix", "depth", "-f", " {p}")
    rows = tree.splitlines()
    app = packages[root]
    if len(rows) < 2 or rows[0] != f"0 {app['name']} v{app['version']} ({HERE})":
        raise ValueError(f"Unexpected Cargo tree root for {target}")

    path = [root]
    found = {root: set()}
    for row in rows[1:]:
        depth, _, label = row.partition(" ")
        level = int(depth) if depth.isdecimal() else 0
        repeated = label.endswith(" (*)")
        child = labels.get(label.removesuffix(" (*)").removesuffix(" (proc-macro)"))
        if not 1 <= level <= len(path) or not child or child == root or (repeated and child not in found):
            raise ValueError(f"Unexpected Cargo tree entry for {target}: {row}")
        del path[level:]
        found[path[-1]].add(child)
        if not repeated:  # Cargo already printed the subtree for a row marked (*).
            found.setdefault(child, set())
            path.append(child)
    return root, packages, found


def sbom(archive, digest, target, date):
    root, packages, found = libraries(target)
    lock = tomllib.loads((HERE / "Cargo.lock").read_text())["package"]
    sums = {(of["name"], of["version"]): of.get("checksum") for of in lock}
    us = packages[root]
    refs = {of: f"pkg:cargo/{packages[of]['name']}@{packages[of]['version']}" for of in found}
    refs[root] = f"pkg:github/oyzuai/cbom@v{us['version']}"
    components = [
        {
            "type": "library",
            "bom-ref": refs[of],
            "name": packages[of]["name"],
            "version": packages[of]["version"],
            "hashes": [{"alg": "SHA-256", "content": sums[packages[of]["name"], packages[of]["version"]]}],
            "licenses": [{"expression": packages[of]["license"].replace("/", " OR ")}],
            "purl": refs[of],
        }
        for of in found
        if of != root
    ]
    rust = output("rustc", "--version").split()[1]
    added = [("rust-std", rust, "Rust's own library")]
    if "linux" in target:
        added.append(("musl", None, f"The C library, as it is in zig {ZIG}"))
    if "windows" in target:
        added.append(("mingw-w64", None, f"What starts a program on Windows, as it is in zig {ZIG}"))
    if "apple" not in target:
        added.append(("libunwind", None, f"As it is in zig {ZIG}"))
    for name, version, text in added:
        ref = f"pkg:generic/{name}" + (f"@{version}" if version else "")
        one = {"type": "library", "bom-ref": ref, "name": name, "version": version, "description": text, "purl": ref}
        components.append({key: value for key, value in one.items() if value})
    links = {refs[of]: sorted({refs[to] for to in found[of]}) for of in found}
    links[refs[root]] = sorted(links[refs[root]] + [of["bom-ref"] for of in components[-len(added) :]])
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "serialNumber": f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, f'{archive}:{digest}')}",
        "version": 1,
        "metadata": {
            "timestamp": date,
            "component": {
                "type": "application",
                "bom-ref": refs[root],
                "name": us["name"],
                "version": us["version"],
                "description": archive,
                "hashes": [{"alg": "SHA-256", "content": digest}],
                "licenses": [{"expression": us["license"]}],
                "purl": refs[root],
            },
        },
        "components": sorted(components, key=lambda of: of["bom-ref"]),
        "dependencies": [{"ref": ref, "dependsOn": to} for ref, to in sorted(links.items())],
    }


def main():
    folder = Path(sys.argv[1])
    programs = [line.split() for line in (folder / "SHA256SUMS").read_text().splitlines()]
    programs = [(digest, name) for digest, name in programs if not name.endswith(".json")]
    # The time that `build.sh` gives the programs.
    last = ("git", "log", "-1", "--format=%ct", "--", ".", ":!action/release.txt", ":!action/previous.txt")
    seconds = os.environ.get("SOURCE_DATE_EPOCH") or output(*last)
    date = datetime.fromtimestamp(int(seconds), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    # The one for this machine reads all of them.
    ours = next(name for _, name in programs if name.endswith("-x86_64-linux.tar.gz"))
    subprocess.run(["tar", "-xzf", ours], check=True, cwd=folder)
    tool = folder.resolve() / ours.removesuffix(".tar.gz") / "oyzu-cbom"
    sums = list(programs)
    for digest, name in programs:
        if hashlib.sha256((folder / name).read_bytes()).hexdigest() != digest:
            sys.exit(f"{name} isn't what SHA256SUMS says")
        plain = name.removesuffix(".zip").removesuffix(".tar.gz")
        chip, system = plain.split("-")[-2:]
        bill = sbom(name, digest, f"{chip}-{TARGETS[system]}", date)
        (folder / f"{plain}.sbom.cdx.json").write_text(json.dumps(bill, indent=2) + "\n")
        subprocess.run([tool, "scan", "--output", f"{plain}.cbom.cdx.json", name], check=True, cwd=folder)
        for of in (f"{plain}.sbom.cdx.json", f"{plain}.cbom.cdx.json"):
            sums.append((hashlib.sha256((folder / of).read_bytes()).hexdigest(), of))
    (folder / "SHA256SUMS").write_text("".join(f"{digest}  {name}\n" for digest, name in sums))
    subprocess.run(["rm", "-r", tool.parent], check=True)


if __name__ == "__main__":
    main()
