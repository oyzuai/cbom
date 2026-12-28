#!/usr/bin/env bash
# What action.yml runs, on Linux, macOS and Windows. Everything it is given comes in
# variables, so that no name can become a part of the script.
set -euo pipefail

fail() { echo "::error::$1"; exit 1; }

# The release that `release.txt` names, if it is the very one: the version is on the
# first line, and then the digests that `release/build.sh` wrote.
released() {
  local list=$HERE/action/release.txt system chip end name url file
  [ -f "$list" ] || fail "oyzu-cbom has no release yet. Give the input program one that you built."
  case ${RUNNER_OS:?} in
    Linux) system=linux end=tar.gz ;;
    macOS) system=macos end=tar.gz ;;
    Windows) system=windows end=zip ;;
    *) fail "There is no oyzu-cbom for $RUNNER_OS." ;;
  esac
  case ${RUNNER_ARCH:?} in
    X64) chip=x86_64 ;;
    ARM64) chip=aarch64 ;;
    *) fail "There is no oyzu-cbom for $RUNNER_ARCH." ;;
  esac
  name=oyzu-cbom-$(head -n 1 "$list")-$chip-$system
  url=${RELEASES:-https://github.com/oyzuai/cbom/releases/download}/v$(head -n 1 "$list")/$name.$end
  file=$work/$name.$end
  curl --fail --silent --show-error --location --retry 3 --output "$file" "$url" ||
    fail "$url can't be fetched."
  # The one line for this file, and it must be there.
  (cd "$work" && grep -E "^[0-9a-f]{64} [ *]$name\.$end\$" "$list" | digest) ||
    fail "$name.$end isn't the file that was released."
  case $end in
    # The shell that comes with Git on Windows has no unzip. Windows has a tar that
    # opens these, and takes the C: of a path for another machine.
    zip) (cd "$work" && "${SYSTEMROOT:?}/System32/tar.exe" -xf "$name.$end") ;;
    *) tar -xzf "$file" -C "$work" ;;
  esac
  program=$work/$name/oyzu-cbom
}

digest() {
  if command -v sha256sum >/dev/null; then sha256sum --check --quiet --strict -; else shasum -a 256 --check --quiet --strict -; fi
}

different_outputs() {
  local output_path sarif_path
  [ "$OUTPUT" != "$SARIF" ] && ! [ "$OUTPUT" -ef "$SARIF" ] ||
    fail "output and sarif must name different files."
  mkdir -p -- "$(dirname -- "$OUTPUT")" "$(dirname -- "$SARIF")"
  output_path=$(cd -P -- "$(dirname -- "$OUTPUT")" && printf '%s/%s' "$PWD" "$(basename -- "$OUTPUT")")
  sarif_path=$(cd -P -- "$(dirname -- "$SARIF")" && printf '%s/%s' "$PWD" "$(basename -- "$SARIF")")
  if [ "${RUNNER_OS:-}" = Windows ]; then
    output_path=${output_path,,}
    sarif_path=${sarif_path,,}
  fi
  [ "$output_path" != "$sarif_path" ] || fail "output and sarif must name different files."
}

rules_version() {
  fail "rules requires an oyzu-cbom build newer than v0.2.0 that supports --rules. Set the program input to that build."
}

different_outputs
if [ -n "${RULES:-}" ] && [ -z "${PROGRAM:-}" ] &&
   [ "$(head -n 1 "$HERE/action/release.txt" 2>/dev/null || true)" = 0.2.0 ]; then
  rules_version
fi
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
program=${PROGRAM:-}
[ -n "$program" ] || released
if [ -n "${RULES:-}" ]; then
  help=$("$program" --help 2>/dev/null) || rules_version
  grep -qF -- '--rules RULES' <<<"$help" || rules_version
fi

artifacts=()
while IFS= read -r line; do
  line=${line%$'\r'}
  [ -z "$line" ] || artifacts+=("$line")
done <<<"${ARTIFACT:-}"
[ ${#artifacts[@]} -gt 0 ] || SOURCE=${SOURCE:-.}
source=()
[ -z "${SOURCE:-}" ] || source=(--source "$SOURCE")
date_args=()
if [ -n "${AS_OF:-}" ]; then
  [ -n "${RULES:-}" ] || fail "as-of requires rules."
  date_args=(--as-of "$AS_OF")
fi

# Written elsewhere first, so that neither is a part of what is read.
"$program" scan ${source[@]+"${source[@]}"} --output "$work/cbom" -- ${artifacts[@]+"${artifacts[@]}"}
gate=
if [ -n "${RULES:-}" ]; then
  gate=0
  "$program" scan ${source[@]+"${source[@]}"} --rules "$RULES" ${date_args[@]+"${date_args[@]}"} \
    --format sarif --output "$work/sarif" -- ${artifacts[@]+"${artifacts[@]}"} || gate=$?
fi
# If evaluation couldn't produce SARIF, keep the ordinary scan results available.
if [ ! -s "$work/sarif" ]; then
  "$program" scan ${source[@]+"${source[@]}"} --format sarif --output "$work/sarif" -- ${artifacts[@]+"${artifacts[@]}"} 2>/dev/null
fi
if [ -n "$gate" ]; then
  # Upload fixed report names, since upload-artifact treats its paths as globs.
  reports=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/oyzu-cbom-reports.XXXXXXXX")
  printf 'report-name=%s\n' "${reports##*/}" >>"$GITHUB_OUTPUT"
  cp -- "$work/cbom" "$reports/cbom.cdx.json"
  cp -- "$work/sarif" "$reports/cbom.sarif"
  if [ "${RUNNER_OS:-}" = Windows ]; then
    reports=$(cygpath -m "$reports")
  fi
  printf 'reports=%s\n' "$reports" >>"$GITHUB_OUTPUT"
  printf 'gate-status=%s\n' "$gate" >>"$GITHUB_OUTPUT"
fi
mv -- "$work/cbom" "$OUTPUT"
mv -- "$work/sarif" "$SARIF"

algorithms=$(grep -c '"type": "cryptographic-asset"' -- "$OUTPUT" || true)
complete=true
! grep -q '"aggregate": "\(incomplete\|unknown\)"' -- "$OUTPUT" || complete=false
{
  printf 'cbom=%s\n' "${OUTPUT//$'\n'/}"
  printf 'sarif=%s\n' "${SARIF//$'\n'/}"
  echo "algorithms=$algorithms"
  echo "complete=$complete"
} >>"$GITHUB_OUTPUT"
{
  echo "### Cryptography found: $algorithms"
  if [ $complete = false ]; then
    echo
    echo "Not everything could be read. The document says what wasn't, under \`oyzu-cbom:not-read\`."
  fi
} >>"$GITHUB_STEP_SUMMARY"
