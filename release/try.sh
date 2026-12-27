#!/usr/bin/env bash
# Tries a released program on the system that it is for.
#
#   release/try.sh FOLDER SYSTEM EXPECTED [PROGRAM]
#
# FOLDER has what release/build.sh made, and SYSTEM is the end of a name in it, such as
# aarch64-windows. The program reads every planted artifact, and has to say the very
# same as the one for Linux on x86-64 did, which is written to EXPECTED by the first
# run, where that isn't there yet. PROGRAM is the folder to leave the program in, for
# more tries.
set -euo pipefail
[ $# -ge 3 ] || { sed -n '2,4s/^# \{0,1\}//p' "$0" >&2; exit 2; }
here=$(cd "$(dirname "$0")/.." && pwd)
folder=$(cd "$1" && pwd) system=$2
mkdir -p "$3" && expected=$(cd "$3" && pwd)
leave=
[ $# -lt 4 ] || leave=$(cd "$4" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

digest() { if command -v sha256sum >/dev/null; then sha256sum "$@"; else shasum -a 256 "$@"; fi; }

archive=$(cd "$folder" && ls oyzu-cbom-*-"$system".*)
name=${archive%.tar.gz} name=${name%.zip}
wanted=$(grep -E "^[0-9a-f]{64} [ *]$archive\$" "$folder/SHA256SUMS" | cut -c 1-64)
[ "$(digest "$folder/$archive" | cut -c 1-64)" = "$wanted" ] || { echo "$archive isn't what was built" >&2; exit 1; }
case $archive in
  # The shell that comes with Git on Windows has no unzip. Windows has a tar that opens
  # these, and takes the C: of a path for another machine.
  *.zip)
    if command -v unzip >/dev/null; then
      unzip -q "$folder/$archive" -d "$work"
    else
      (cd "$work" && cp "$folder/$archive" . && "$SYSTEMROOT/System32/tar.exe" -xf "$archive")
    fi
    ;;
  *) tar -xzf "$folder/$archive" -C "$work" ;;
esac
program=$work/$name/oyzu-cbom
for file in LICENSE README.md COVERAGE.md licences; do
  [ -e "$work/$name/$file" ] || { echo "$archive has no $file" >&2; exit 1; }
done
"$program" --version

cd "$here/tests/corpus/built"
different=0 count=0
for artifact in *; do
  for format in cyclonedx sarif; do
    "$program" scan --format "$format" --output "$work/answer" "$artifact" 2>/dev/null
    count=$((count + 1))
    if [ ! -e "$expected/$artifact.$format" ]; then
      cp "$work/answer" "$expected/$artifact.$format"
    elif ! cmp -s "$work/answer" "$expected/$artifact.$format"; then
      echo "$artifact has another answer in $format:" >&2
      diff "$expected/$artifact.$format" "$work/answer" | head -n 10 >&2 || true
      different=$((different + 1))
    fi
  done
done
# The checkout by itself, whose folders each system writes in its own way.
"$program" scan --source ../src/java --output "$work/answer" 2>/dev/null
if [ ! -e "$expected/checkout" ]; then
  cp "$work/answer" "$expected/checkout"
elif ! cmp -s "$work/answer" "$expected/checkout"; then
  echo "The checkout has another answer:" >&2
  diff "$expected/checkout" "$work/answer" | head -n 10 >&2 || true
  different=$((different + 1))
fi
[ "$different" = 0 ] || { echo "$different of $((count + 1)) answers differ on $system." >&2; exit 1; }
[ -z "$leave" ] || cp "$program"* "$leave"
echo "All $((count + 1)) answers on $system are as they should be."
