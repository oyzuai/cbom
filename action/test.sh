#!/usr/bin/env bash
# Runs the action's script the way GitHub would, with a release that is made up.
#
#   action/test.sh PROGRAM
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
built=$here/../tests/corpus/built
program=$(realpath "$1")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"

digest() { if command -v sha256sum >/dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi; }

name=oyzu-cbom-9.9.9-x86_64-linux
mkdir -p releases/v9.9.9 "here/action" "$name"
cp "$program" "$name/oyzu-cbom"
tar -czf "releases/v9.9.9/$name.tar.gz" "$name"
{ echo 9.9.9 && (cd releases/v9.9.9 && digest "$name.tar.gz"); } >here/action/release.txt
cp "$built/planted.jar" "a b.jar"
cp "$built/clean.jar" .

# run EXPECTED-STATUS EXPECTED-TEXT NAME=VALUE...
run() {
  local status=0 want=$1 text=$2
  shift 2
  : >"$work/out" && : >"$work/summary"
  env HERE="$work/here" RUNNER_OS=Linux RUNNER_ARCH=X64 RELEASES="file://$work/releases" \
    GITHUB_OUTPUT="$work/out" GITHUB_STEP_SUMMARY="$work/summary" \
    OUTPUT=cbom.cdx.json SARIF=cbom.sarif "$@" bash "$here/scan.sh" >"$work/log" 2>&1 || status=$?
  if [ "$status" != "$want" ] || ! grep -qF -- "$text" "$work/log" "$work/out" "$work/summary"; then
    echo "FAILED: $* gives $status, and not $want with: $text" >&2
    (cd "$work" && cat log out summary) >&2
    exit 1
  fi
}

run 0 "complete=true" ARTIFACT="clean.jar"
grep -qx "algorithms=0" out
run 0 "sarif=lists/b.sarif" ARTIFACT=$'a b.jar\r\n\nclean.jar\n' SARIF=lists/b.sarif
grep -q '"name": "a b.jar"' cbom.cdx.json && grep -q '"startLine"' lists/b.sarif
run 0 "algorithms=" ARTIFACT="a b.jar" PROGRAM="$program" HERE=/nothing SOURCE="$built/../src/java/planted"
grep -q '"ships' cbom.sarif
# The checkout itself, whose files GitHub knows by where they are in it.
mkdir -p "repo/lib/ex" && cp "$built"/../src/java/planted/*/*.java repo/lib/ex
cd repo
run 0 "algorithms=" ARTIFACT=$'\n'
grep -q '"uri": "lib/ex/' cbom.sarif
! grep -q '"uri": "repo/' cbom.sarif
cd ..
run 0 "algorithms=" SOURCE=repo/lib
grep -q '"uri": "repo/lib/ex/' cbom.sarif
# Whatever a name says, it is only a name.
run 0 "cbom=-out/-a.json" ARTIFACT=clean.jar OUTPUT=-out/-a.json SARIF=-b.sarif
[ -s ./-out/-a.json ] && [ -s ./-b.sarif ]
run 1 'nothere' ARTIFACT='$(touch bad); nothere`touch bad`'
run 1 '--help' ARTIFACT='--help'
[ ! -e bad ]
run 1 "There is no oyzu-cbom for S390X" ARTIFACT=clean.jar RUNNER_ARCH=S390X
run 1 "has no release yet" ARTIFACT=clean.jar HERE=/nothing
echo x >>"releases/v9.9.9/$name.tar.gz"
run 1 "isn't the file that was released" ARTIFACT=clean.jar
echo 9.9.9 >here/action/release.txt
run 1 "isn't the file that was released" ARTIFACT=clean.jar
echo "The action does what it says."
