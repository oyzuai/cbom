#!/usr/bin/env python3
"""Pack the Rust source fixtures without building or running their code."""

from pathlib import Path
from zipfile import ZipFile, ZipInfo


corpus = Path(__file__).resolve().parent
for kind in ("planted", "clean"):
    source = corpus / "src" / "rust" / "library-tls" / f"{kind}.rs"
    with ZipFile(corpus / "built" / f"rust-library-tls-{kind}.zip", "w") as archive:
        entry = ZipInfo("src/lib.rs")
        entry.create_system = 0
        archive.writestr(entry, source.read_bytes().replace(b"\r\n", b"\n"))
