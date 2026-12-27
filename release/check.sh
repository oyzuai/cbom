#!/usr/bin/env bash
# Fails unless FOLDER has exactly the files that were reviewed: the six programs and the
# two lists for each, with the digests in `action/release.txt`, and `SHA256SUMS`, which
# says the same. With BUNDLE, each of them has to be signed too, by this workflow for
# this commit of `main`.
#
#   release/check.sh FOLDER [BUNDLE]
set -euo pipefail
fail() { echo "$1" >&2; exit 1; }
list=$(cd "$(dirname "$0")/.." && pwd)/action/release.txt
[ $# -lt 2 ] || bundle=$(realpath "$2")
cd "$1"

version=$(head -n 1 "$list")
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "release.txt doesn't start with a version"
names=()
for system in {x86_64,aarch64}-{linux,macos,windows}; do
  case $system in *-windows) end=zip ;; *) end=tar.gz ;; esac
  for end in "$end" sbom.cdx.json cbom.cdx.json; do
    names+=("oyzu-cbom-$version-$system.$end")
  done
done
sorted() { LC_ALL=C sort -z | tr '\0\n' '\n?'; }

[ -z "$(find . -mindepth 1 ! -type f -print -quit)" ] || fail "There is something that isn't a file."
diff <(printf '%s\0' "${names[@]}" SHA256SUMS | sorted) <(find . -mindepth 1 -printf '%P\0' | sorted) ||
  fail "These aren't the files of a release."
tail -n +2 "$list" | diff - SHA256SUMS || fail "SHA256SUMS isn't what was reviewed."
diff <(printf '%s\0' "${names[@]}" | sorted) <(sed -E 's/^[0-9a-f]{64}  //' SHA256SUMS | tr '\n' '\0' | sorted) ||
  fail "The list doesn't have each file once."
sha256sum --check --strict SHA256SUMS

[ -n "${bundle:-}" ] || exit 0
for name in "${names[@]}" SHA256SUMS; do
  gh attestation verify "$name" --bundle "$bundle" --repo "$GH_REPO" \
    --signer-workflow "$GH_REPO/.github/workflows/release.yml" --source-ref refs/heads/main \
    --source-digest "$GITHUB_SHA" --deny-self-hosted-runners
done
