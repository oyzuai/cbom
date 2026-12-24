"""Writes packages of Alpine and Arch, which are tars: linux.py ROOT OUT."""

import gzip
import io
import sys
import tarfile
from pathlib import Path

SCRIPT = b"#!/bin/sh\nopenssl rand -hex 16 > /etc/app.key\n"


def add(archive: tarfile.TarFile, name: str, data: bytes) -> None:
    entry = tarfile.TarInfo(name)
    entry.size, entry.mode = len(data), 0o644
    archive.addfile(entry, io.BytesIO(data))


def tree(archive: tarfile.TarFile, root: Path) -> None:
    for path in sorted(root.rglob("*")):
        name = str(path.relative_to(root))
        if path.is_symlink():
            entry = tarfile.TarInfo(name)
            entry.type, entry.linkname = tarfile.SYMTYPE, str(path.readlink())
            archive.addfile(entry)
        elif path.is_file():
            add(archive, name, path.read_bytes())


def part(files: dict[str, bytes], root: Path | None = None) -> bytes:
    """One of the parts of an Alpine package. Only the last has the end of a tar."""
    out = io.BytesIO()
    archive = tarfile.open(fileobj=out, mode="w", format=tarfile.PAX_FORMAT)
    for name, data in files.items():
        add(archive, name, data)
    if root:
        tree(archive, root)
        archive.close()
    return gzip.compress(out.getvalue(), mtime=0)


def main(root: Path, out: Path) -> None:
    about = b"pkgname = planted\npkgver = 1.0-r0\narch = noarch\n"
    signature = bytes(range(256))
    alpine = [
        part({".SIGN.RSA.planted.rsa.pub": signature}),
        part({".PKGINFO": about, ".post-install": SCRIPT}),
        part({}, root),
    ]
    (out / "planted.apk").write_bytes(b"".join(alpine))
    install = b"post_install() {\n  openssl rand -hex 16 > /etc/app.key\n}\n"
    with tarfile.open(out / "planted.pkg.tar", "w") as archive:
        add(archive, ".PKGINFO", about)
        add(archive, ".INSTALL", install)
        tree(archive, root)


main(Path(sys.argv[1]), Path(sys.argv[2]))
