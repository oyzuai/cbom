#!/usr/bin/env bash
# Gives the list to GitHub's code scanning, and waits until it has taken it. It is done
# here, so that no other action gets a token that may write security results.
set -euo pipefail

fail() { echo "::error::$1"; exit 1; }

# What GitHub answers is only shown, on one line.
said() { tr -d '\r\n' <"$work/answer" | cut -c 1-500; }

# ask WHERE [OPTION...] says the status, or 000 if there was no answer.
ask() {
  local where=$1
  shift
  curl --silent --show-error --retry 3 --max-time 120 --header "@$work/headers" \
    --output "$work/answer" --write-out '%{http_code}' "$@" "$scanning$where" || true
}

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
: >"$work/answer"
scanning=${GITHUB_API_URL:?}/repos/${GITHUB_REPOSITORY:?}/code-scanning/sarifs
# In a file, since everyone on the machine can see what a program is started with.
cat >"$work/headers" <<END
Authorization: Bearer ${TOKEN:?}
Accept: application/vnd.github+json
X-GitHub-Api-Version: 2022-11-28
END

commit=${GITHUB_SHA:?} ref=${GITHUB_REF:?}
# A pull request is checked out merged, unless the workflow asks for its own last commit.
if [[ $ref == refs/pull/*/merge ]]; then
  head=$(git rev-parse HEAD 2>/dev/null) || head=$commit
  [ "$head" = "$commit" ] || commit=$head ref=${ref%/merge}/head
fi
{
  printf '{"commit_sha": "%s", "ref": "%s", "tool_name": "oyzu-cbom", "sarif": "' "$commit" "${ref//\"/\\\"}"
  gzip -c <"$SARIF" | base64 | tr -d '\r\n'
  printf '"}'
} >"$work/body"

status=$(ask "" --header "Content-Type: application/json" --data-binary "@$work/body")
case $status in
  202) ;;
  403) fail "Code scanning didn't take the list. The job needs the permission security-events: write, and code scanning has to be on: $(said)" ;;
  *) fail "Code scanning didn't take the list ($status): $(said)" ;;
esac
id=$(grep -o '"id": *"[0-9A-Za-z-]*"' "$work/answer" | head -n 1 | cut -d '"' -f 4) || true
[ -n "$id" ] || fail "Code scanning gave no number for the list: $(said)"

for wait in ${WAITS:-1 2 4 8 15 30 30 30}; do
  sleep "$wait"
  status=$(ask "/$id")
  if [ "$status" = 200 ] && grep -q '"processing_status": *"complete"' "$work/answer"; then
    echo "Code scanning has the list."
    exit 0
  elif [ "$status" = 200 ] && grep -q '"processing_status": *"failed"' "$work/answer"; then
    fail "Code scanning couldn't read the list: $(said)"
  fi
done
echo "::warning::Code scanning has the list and is still at it. It shows the finds later."
