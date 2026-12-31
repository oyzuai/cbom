#!/usr/bin/env bash
# What action.yml runs, on Linux, macOS and Windows. Everything it is given comes in
# variables, so that no name can become a part of the script.
set -euo pipefail

fail() { echo "::error::$1"; exit 1; }

# The release that `release.txt` names, if it is the very one: the version is on the
# first line, and then the digests that `release/build.sh` wrote.
released() {
  local list=$HERE/action/release.txt system chip end name url file
  local version current= code status
  local base=${RELEASES:-https://github.com/oyzuai/cbom/releases/download}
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
  for list in "$HERE/action/release.txt" "$HERE/action/previous.txt"; do
    version=$(head -n 1 "$list")
    [[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "Invalid release version in $list."
    if [ -n "$current" ]; then
      echo "::warning::v$current was not found. Trying v$version instead."
    fi
    name=oyzu-cbom-$version-$chip-$system
    url=$base/v$version/$name.$end
    file=$work/$name.$end
    if code=$(curl --fail --silent --show-error --location --retry 3 --output "$file" --write-out '%{http_code}' "$url"); then
      break
    else
      status=$?
    fi
    # Between the review of the digests and publication, GitHub returns 404.
    # Try only the one older list checked in beside this one.
    [ "$status" = 22 ] && [ "$code" = 404 ] && [ -z "$current" ] &&
      [ -f "$HERE/action/previous.txt" ] || fail "$url can't be fetched."
    # A published release can have a missing asset. Check its tag page
    # independently before using the previous list. A failed probe stops here.
    code=$(curl --silent --show-error --location --retry 3 --output /dev/null \
      --write-out '%{http_code}' "${base%/download}/tag/v$version") ||
      fail "$url can't be fetched. Could not check publication of v$version."
    [ "$code" = 404 ] || fail "$url can't be fetched."
    current=$version
  done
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
  local output_dir sarif_dir output_name sarif_name probe
  if [ -d "$OUTPUT" ] || [ -d "$SARIF" ]; then
    fail "output and sarif must name files."
  fi
  [ "$OUTPUT" != "$SARIF" ] && ! [ "$OUTPUT" -ef "$SARIF" ] ||
    fail "output and sarif must name different files."
  output_dir=$(dirname -- "$OUTPUT")
  sarif_dir=$(dirname -- "$SARIF")
  mkdir -p -- "$output_dir" "$sarif_dir"
  [ "$output_dir" -ef "$sarif_dir" ] || return 0
  output_name=$(basename -- "$OUTPUT")
  sarif_name=$(basename -- "$SARIF")
  [ "$output_name" != "$sarif_name" ] || fail "output and sarif must name different files."
  if (shopt -s nocasematch; [[ "$output_name" == "$sarif_name" ]]); then
    probe=$(cd -P -- "$output_dir" && mktemp "$PWD/.cbom-case.XXXXXXXX")
    if [ "$probe" -ef "${probe%/*}/.CBOM-CASE.${probe##*.}" ]; then
      rm -f -- "$probe"
      fail "output and sarif must name different files."
    fi
    rm -f -- "$probe"
  fi
}

rules_version() {
  fail "rules requires an oyzu-cbom build newer than v0.2.0 that supports --format reports. Set the program input to that build."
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
  grep -qF -- '--format reports' <<<"$help" || rules_version
  if [ "$RULES" = nist-ir-8547 ] && ! "$program" check --show nist-ir-8547 >/dev/null 2>&1; then
    fail "rules requires an oyzu-cbom build that supports nist-ir-8547. Set the program input to that build."
  fi
  if [ -n "${AS_OF:-}" ] && ! grep -qF -- '--as-of' <<<"$help"; then
    fail "as-of requires an oyzu-cbom build that supports --as-of. Set the program input to that build."
  fi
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
cbom=$work/cbom
sarif=$work/sarif
gate=
if [ -n "${RULES:-}" ]; then
  gate=0
  cbom=$work/reports/cbom.cdx.json
  sarif=$work/reports/cbom.sarif
  "$program" scan ${source[@]+"${source[@]}"} --rules "$RULES" ${date_args[@]+"${date_args[@]}"} \
    --format reports --output "$work/reports" -- ${artifacts[@]+"${artifacts[@]}"} || gate=$?
else
  "$program" scan ${source[@]+"${source[@]}"} --output "$cbom" -- ${artifacts[@]+"${artifacts[@]}"}
  "$program" scan ${source[@]+"${source[@]}"} --format sarif --output "$sarif" -- ${artifacts[@]+"${artifacts[@]}"} 2>/dev/null
fi
[ -f "$cbom" ] && [ -s "$cbom" ] && [ -f "$sarif" ] && [ -s "$sarif" ] ||
  fail "scan did not write both reports."
algorithms=$(grep -c '"type": "cryptographic-asset"' -- "$cbom") ||
  [ "$?" -eq 1 ] || fail "could not read the CBOM."
complete=true
if grep '"aggregate": "\(incomplete\|unknown\)"' -- "$cbom" >/dev/null; then
  complete=false
elif [ "$?" -ne 1 ]; then
  fail "could not read the CBOM."
fi
different_outputs
if [ -n "$gate" ]; then
  # Upload fixed report names, since upload-artifact treats its paths as globs.
  reports=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/oyzu-cbom-reports.XXXXXXXX")
  cp -- "$cbom" "$reports/cbom.cdx.json"
  cp -- "$sarif" "$reports/cbom.sarif"
  report_name=${reports##*/}
  if [ "${RUNNER_OS:-}" = Windows ]; then
    reports=$(cygpath -m "$reports")
  fi
fi
mv -- "$cbom" "$OUTPUT"
mv -- "$sarif" "$SARIF"
if [ -n "$gate" ]; then
  {
    printf 'report-name=%s\n' "$report_name"
    printf 'reports=%s\n' "$reports"
    printf 'gate-status=%s\n' "$gate"
  } >>"$GITHUB_OUTPUT"
fi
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
