#!/usr/bin/env bash
# Rebuild the newer Java and Kotlin fixtures with OpenJDK 26+35 and Kotlin 2.4.0.
# On PATH: javac and jar from that JDK, kotlinc, curl, and Python 3.
# The packages are read as data. Only the caller fixtures are compiled.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
work=$(mkdir -p "$1" && cd "$1" && pwd)
src="$here/src/java/newer-algorithms"

curl -fsSL -o "$work/bc.jar" \
  https://repo.maven.apache.org/maven2/org/bouncycastle/bcprov-jdk18on/1.82/bcprov-jdk18on-1.82.jar
curl -fsSL -o "$work/bc-LICENSE.md" \
  https://raw.githubusercontent.com/bcgit/bc-java/r1rv82/LICENSE.md
curl -fsSL -o "$work/androidx.aar" \
  https://dl.google.com/dl/android/maven2/androidx/security/security-crypto/1.1.0/security-crypto-1.1.0.aar
python3 "$here/java-newer-algorithms.py" "$work"
python3 - "$work" <<'PY'
from pathlib import Path
from sys import argv
from zipfile import ZipFile

directory = Path(argv[1])
with ZipFile(directory / "androidx.aar") as aar:
    (directory / "androidx-classes.jar").write_bytes(aar.read("classes.jar"))
PY

javac -g:source,lines --release 26 -proc:none -cp "$work/bc.jar" \
  -d "$work/java-newer-classes" "$src/NewAlgorithms.java"
kotlinc -jvm-target 26 -classpath "$work/bc.jar:$work/androidx-classes.jar" \
  -d "$work/kotlin-newer-classes" "$src/NewAlgorithms.kt"
javac -g:source,lines --release 26 -proc:none -d "$work/clean-classes" "$src/Clean.java"
kotlinc -jvm-target 26 -d "$work/clean-classes" "$src/Clean.kt"

for fixture in java-newer kotlin-newer clean; do
  jar --create --date=2026-01-01T00:00:00Z --file "$work/$fixture.jar" \
    -C "$work/$fixture-classes" .
done
