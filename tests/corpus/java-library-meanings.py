#!/usr/bin/env python3
"""Pack the Java and Kotlin source fixtures. `build.sh` compiles the Calls fixtures.

To inspect compiler-generated Parameters bytecode, use JDK 21.0.9 from the
repository root in a POSIX shell:

    corpus=tests/corpus
    classes=$corpus/.java-parameters-classes
    mkdir -p "$classes"
    javac -proc:none -g:source,lines --release 17 -implicit:none \\
        -sourcepath "$corpus/src/java/libraries" -d "$classes" \\
        "$corpus/src/java/library-meanings/Parameters.java"
    jar --create --date=2026-01-01T00:00:00Z --file "$classes/parameters.jar" -C "$classes" fixture
"""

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
