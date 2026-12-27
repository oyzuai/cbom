#!/usr/bin/env python3
"""Pack the original Go source fixtures without building or running them."""

import io
from pathlib import Path
import tarfile


HERE = Path(__file__).resolve().parent

for source, artifact in (("planted", "go-wrappers"), ("clean", "go-wrappers-clean")):
    data = (HERE / "src" / "go" / "wrappers" / f"{source}.go").read_bytes()
    with tarfile.open(HERE / "built" / f"{artifact}.tar", "w", format=tarfile.USTAR_FORMAT) as out:
        entry = tarfile.TarInfo(f"{source}.go")
        entry.size = len(data)
        out.addfile(entry, io.BytesIO(data))
