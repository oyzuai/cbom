#!/usr/bin/env python3
"""Pack the source examples without depending on file times or permissions."""

import io
import tarfile
from pathlib import Path

root = Path(__file__).resolve().parent
source = root / "src" / "system-crypto"
for archive, members in (
    ("system-crypto.tar", ("tomcrypt.c", "cryptopp.cpp", "botan.cpp", "nss.c")),
    ("system-crypto-clean.tar", ("clean.c",)),
):
    with tarfile.open(root / "built" / archive, "w") as out:
        for member in members:
            content = (source / member).read_text(encoding="utf-8").encode("utf-8")
            entry = tarfile.TarInfo(member)
            entry.size = len(content)
            out.addfile(entry, io.BytesIO(content))
