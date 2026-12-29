#!/usr/bin/env python3
"""release/notices.py [TARGET FOLDER]

Writes what the licences ask for of everything that is a part of the program for
TARGET: the libraries of `Cargo.lock` that are compiled in, Rust's own library, and
what the linker adds. All of it comes from what the build itself uses. Fails if a
library has no licence text, or a licence that nobody has looked at.

Without arguments it writes nothing, and only looks at the libraries of every target
that `build.sh` builds for. Each pull request is checked that way.
"""

import json
import re
import subprocess
import sys
from pathlib import Path

# Each of them allows any use as long as its text goes with the program.
# The exception of LLVM takes away some of what Apache-2.0 asks for, and adds nothing.
KNOWN = {
    "0BSD", "Apache-2.0", "BSD-2-Clause", "bzip2-1.0.6", "CC0-1.0", "LLVM-exception", "MIT", "MIT-0", "Unicode-3.0", "Unlicense",
    "Zlib",
}  # fmt: skip
TEXTS = ("LICEN", "COPYING", "COPYRIGHT", "NOTICE", "UNLICENSE")


# These archives omit their workspace MIT text. Ship the exact files from
# their published .cargo_vcs_info.json revisions. Review again on updates.
WORKSPACE_TEXT = {
    # https://github.com/Stranger6667/jsonschema/blob/fbaca1d845dd9a5e74c61c6c87546c6fbe01bc0b/LICENSE
    ("jsonschema-graph", "0.67.0"): "jsonschema-0.67.0.LICENSE",
    ("jsonschema-regex", "0.67.0"): "jsonschema-0.67.0.LICENSE",
    ("jsonschema-value", "0.67.0"): "jsonschema-0.67.0.LICENSE",
    # https://github.com/Nugine/simd/blob/d74c030d9dc4f3cae02146d1f497ff62726ef09a/LICENSE
    ("uuid-simd", "0.8.0"): "simd-0.8.0.LICENSE",
    ("vsimd", "0.8.0"): "simd-0.8.0.LICENSE",
}


def output(*command):
    return subprocess.run(command, check=True, stdout=subprocess.PIPE, text=True).stdout


def libraries(target):
    """The name, version, licence and folder of each."""
    folders = json.loads(output("cargo", "metadata", "--locked", "--format-version", "1"))["packages"]
    folders = {(of["name"], of["version"]): of for of in folders}
    tree = output("cargo", "tree", "--locked", "-e", "normal", "--prefix", "none", "--target", target, "-f", "{p}")
    for name, version in sorted({tuple(line.split()[:2]) for line in tree.splitlines() if line}):
        of = folders[name, version.removeprefix("v")]
        if of["source"]:
            yield name, of["version"], of["license"], Path(of["manifest_path"]).parent


def crates(target):
    texts, lines = {}, []
    for name, version, licence, folder in libraries(target):
        unknown = set(re.findall(r"[\w.-]+", licence or "none")) - KNOWN - {"AND", "OR", "WITH"}
        if unknown:
            sys.exit(f"{name} {version} is under {licence}, which nobody has looked at")
        files = [file for file in sorted(folder.iterdir()) if file.name.upper().startswith(TEXTS) and file.is_file()]
        if not files and licence == "MIT" and (name, version) in WORKSPACE_TEXT:
            files = [Path(__file__).with_name(WORKSPACE_TEXT[name, version])]
        if not files:
            sys.exit(f"{name} {version} has no text of its licence")
        lines.append(f"{name} {version}: {licence}")
        for file in files:
            text = file.read_text(encoding="utf-8").replace("\r\n", "\n").strip()
            texts.setdefault(text, []).append(f"{name} {version}")
    out = "Libraries that are a part of oyzu-cbom, and their licences.\n\n" + "\n".join(lines) + "\n"
    for text, of in texts.items():
        out += f"\n{'=' * 80}\n{', '.join(dict.fromkeys(of))}\n{'=' * 80}\n\n{text}\n"
    return out


def look():
    script = Path(__file__).with_name("build.sh").read_text(encoding="utf-8")
    targets = re.search(r"^all=\((.*?)^\)", script, re.DOTALL | re.MULTILINE).group(1).split()
    if not targets:
        sys.exit("build.sh names no targets")
    for target in targets:
        crates(target)
        print(f"{target}: every library has a known licence and its text")


def main():
    if len(sys.argv) == 1:
        look()
        return
    target, folder = sys.argv[1], Path(sys.argv[2])
    rust = Path(output("rustc", "--print", "sysroot").strip()) / "share/doc/rust"
    zig = Path(re.search(r'lib_dir\W+"([^"]+)"', output("zig", "env")).group(1))
    parts = {"rust-library.html": rust / "COPYRIGHT-library.html"}
    if "linux" in target:
        parts["musl.txt"] = zig / "libc/musl/COPYRIGHT"
    if "windows" in target:
        parts["mingw-w64.txt"] = zig / "libc/mingw/COPYING"
    if "apple" not in target:
        parts["libunwind.txt"] = zig / "libunwind/LICENSE.TXT"
    folder.mkdir()
    (folder / "THIRD-PARTY-LICENSES.txt").write_text(crates(target), encoding="utf-8")
    for name, file in parts.items():
        (folder / name).write_bytes(file.read_bytes())


if __name__ == "__main__":
    main()
