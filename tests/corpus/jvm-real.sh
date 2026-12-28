#!/usr/bin/env bash
# Compile the small source files with the versions listed in src/jvm/README.md.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
src=$here/src/jvm
out=$here/built
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

pack() {
  python3 - "$1" "$2" <<'PY'
from pathlib import Path
from sys import argv
from zipfile import ZipFile, ZipInfo

root = Path(argv[1])
with ZipFile(argv[2], "w") as jar:
    for path in sorted(root.rglob("*.class")):
        entry = ZipInfo(path.relative_to(root).as_posix())
        entry.create_system = 3
        jar.writestr(entry, path.read_bytes())
PY
}

groovy() {
  local command=$1 prefix=$2 fixture=$3
  shift 3
  local classes=$work/$prefix-$fixture
  mkdir "$classes"
  "$command" "$@" -d "$classes" "$src/groovy/$fixture.groovy"
  pack "$classes" "$out/$prefix-$fixture.jar"
}

for fixture in get new ext gstr prop clean nested; do
  groovy "$GROOVY25_GROOVYC" groovy25 "$fixture"
  groovy "$GROOVY30_GROOVYC" groovy30 "$fixture"
  groovy "$GROOVY40_GROOVYC" groovy40 "$fixture"
done
groovy "$GROOVY25_GROOVYC" groovy25 url
groovy "$GROOVY30_GROOVYC" groovy30-indy get --indy
for fixture in digest dyn exec propuntyped ref url url2 with; do
  groovy "$GROOVY40_GROOVYC" groovy40 "$fixture"
done

mkdir "$work/noise"
for source in "$src"/groovy/noise/*.groovy; do
  fixture=$(basename "$source" .groovy)
  classes=$work/noise-$fixture
  mkdir "$classes"
  "$GROOVY40_GROOVYC" -d "$classes" "$source"
  pack "$classes" "$work/noise/$fixture.jar"
done
python3 - "$work/noise" "$out/groovy40-noise.zip" <<'PY'
from pathlib import Path
from sys import argv
from zipfile import ZipFile, ZipInfo

with ZipFile(argv[2], "w") as archive:
    for path in sorted(Path(argv[1]).glob("*.jar")):
        entry = ZipInfo(path.name)
        entry.create_system = 3
        archive.writestr(entry, path.read_bytes())
PY

for fixture in cbean cclean cfld cget cgetd cnewd csetp; do
  classes=$work/clojure-$fixture
  mkdir "$classes"
  (cd "$src/clojure" && clojure \
    -Sdeps '{:paths ["."] :deps {org.clojure/clojure {:mvn/version "1.12.0"}}}' \
    "-J-Dclojure.compile.path=$classes" -M -e "(compile '$fixture)")
  pack "$classes" "$out/clojure112-$fixture.jar"
done

for fixture in sclean sget sinterp slazy smap sstruct; do
  classes=$work/scala-$fixture
  mkdir "$classes"
  "$SCALA213_SCALAC" -d "$classes" "$src/scala/$fixture.scala"
  pack "$classes" "$out/scala213-$fixture.jar"
done
