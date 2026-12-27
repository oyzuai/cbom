#!/usr/bin/env python3
"""Pack the Java and Kotlin source fixtures. `build.sh` also compiles them."""

from pathlib import Path
from zipfile import ZipFile, ZipInfo


here = Path(__file__).resolve().parent
sources = here / "src/java/library-meanings"
for fixture, files in {
    "java-library-calls": ("Calls.java", "External.java"),
    "kotlin-library-calls": ("Calls.kt", "External.kt"),
    "java-library-clean": ("Clean.java", "CipherStore.kt"),
    "java-library-parameters": ("Parameters.java",),
}.items():
    with ZipFile(here / "built" / f"{fixture}.zip", "w") as archive:
        for file in files:
            entry = ZipInfo(file)
            # Python fills in the system that it runs on.
            entry.create_system = 0
            archive.writestr(entry, (sources / file).read_bytes().replace(b"\r\n", b"\n"))
