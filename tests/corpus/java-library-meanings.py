#!/usr/bin/env python3
"""Pack the Java and Kotlin source fixtures without running or compiling them.

Optional class files for bytecode comparison (JDK 21.0.9, Kotlin 2.1.0).
Use the provisioned tools and set LIBRARIES to the platform-separated paths to
com.github.mwiede:jsch:0.2.21, com.password4j:password4j:1.8.4,
org.jasypt:jasypt:1.9.3, and com.goterl:lazysodium-java:5.1.4 binaries.
From the repository root, in a POSIX shell:

    sources=tests/corpus/src/java/library-meanings
    classes=tests/corpus/.java-library-classes
    mkdir -p "$classes"
    javac -proc:none -g:source,lines --release 17 -cp "$LIBRARIES" \
        -d "$classes" "$sources/Calls.java"
    kotlinc -jvm-target 17 -classpath "$LIBRARIES" \
        -d "$classes" "$sources/Calls.kt"
    jar --create --date=2026-01-01T00:00:00Z --file "$classes/calls.jar" -C "$classes" fixture
"""

from pathlib import Path
from zipfile import ZipFile, ZipInfo


here = Path(__file__).resolve().parent
sources = here / "src/java/library-meanings"
for fixture, files in {
    "java-library-calls": ("Calls.java", "External.java"),
    "kotlin-library-calls": ("Calls.kt", "External.kt"),
    "java-library-clean": ("Clean.java", "CipherStore.kt"),
}.items():
    with ZipFile(here / "built" / f"{fixture}.zip", "w") as archive:
        for file in files:
            archive.writestr(ZipInfo(file), (sources / file).read_bytes().replace(b"\r\n", b"\n"))
