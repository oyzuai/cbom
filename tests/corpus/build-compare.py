#!/usr/bin/env python3
"""Package the comparison fixtures without running any member."""

from pathlib import Path
from zipfile import ZipFile, ZipInfo


built = Path(__file__).parent / "built"
clean = "printf '%s\\n' input.txt\n"


def pack(name, scripts):
    with ZipFile(built / name, "w") as archive:
        for path, body in scripts.items():
            archive.writestr(ZipInfo(path), "#!/bin/sh\n" + body)


pack("compare-1.0.zip", {
    "keep.sh": "sha256sum input.txt\n",
    "gone.sh": "sha1sum input.txt\n",
    "missing.sh": "sha512sum input.txt\n",
})
pack("compare-2.0.zip", {
    "keep.sh": "\nsha256sum input.txt\n",
    "gone.sh": clean,
    "extra.sh": "sha256sum input.txt\nsha384sum input.txt\n",
})
pack("compare-clean.zip", {"keep.sh": clean, "gone.sh": clean, "missing.sh": clean})
