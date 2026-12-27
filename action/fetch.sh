#!/usr/bin/env bash
# Runs the action's script as after a release, with programs that aren't released yet.
#
#   action/fetch.sh FOLDER ARTIFACT
#
# FOLDER has what release/build.sh made. It is fetched from there, checked and opened
# in the way of the system that this runs on.
set -euo pipefail
[ $# -eq 2 ] || { sed -n '2,4s/^# \{0,1\}//p' "$0" >&2; exit 2; }
here=$(cd "$(dirname "$0")" && pwd)
folder=$(cd "$1" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

first=$(cd "$folder" && ls oyzu-cbom-*-x86_64-linux.tar.gz)
version=${first#oyzu-cbom-} version=${version%-x86_64-linux.tar.gz}
mkdir -p "$work/releases/v$version" "$work/here/action"
cp "$folder"/oyzu-cbom-* "$work/releases/v$version"
{ echo "$version" && cat "$folder/SHA256SUMS"; } >"$work/here/action/release.txt"

# curl on Windows doesn't know the folders of Git's shell.
place=$work
if command -v cygpath >/dev/null; then place=/$(cygpath -m "$work"); fi
: >"$work/out" && : >"$work/summary"
env -u PROGRAM HERE="$work/here" RELEASES="file://$place/releases" ARTIFACT="$2" \
  OUTPUT="$work/cbom.json" SARIF="$work/cbom.sarif" \
  GITHUB_OUTPUT="$work/out" GITHUB_STEP_SUMMARY="$work/summary" bash "$here/scan.sh"
grep -q '"cryptographic-asset"' "$work/cbom.json"
echo "The action fetches, checks and starts version $version here."
