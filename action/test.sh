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
mkdir -p releases/download/v9.9.9 "here/action" "$name"
cp "$program" "$name/oyzu-cbom"
tar -czf "releases/download/v9.9.9/$name.tar.gz" "$name"
{ echo 9.9.9 && (cd releases/download/v9.9.9 && digest "$name.tar.gz"); } >here/action/release.txt
cp "$built/planted.jar" "a b.jar"
cp "$built/clean.jar" .

# run EXPECTED-STATUS EXPECTED-TEXT NAME=VALUE...
run() {
  local status=0 want=$1 text=$2
  shift 2
  : >"$work/out" && : >"$work/summary"
  env HERE="$work/here" RUNNER_OS=Linux RUNNER_ARCH=X64 RELEASES="file://$work/releases/download" \
    RUNNER_TEMP="$work" \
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
run 1 'output and sarif must name different files' ARTIFACT=clean.jar SARIF=./cbom.cdx.json
mkdir case-check
: > case-check/Test
if [ case-check/Test -ef case-check/test ]; then
  run 1 'output and sarif must name different files' ARTIFACT=clean.jar \
    OUTPUT=case-check/Report.json SARIF=case-check/report.json
else
  run 0 'complete=true' ARTIFACT=clean.jar OUTPUT=case-check/Report.json SARIF=case-check/report.json
  grep -q '"bomFormat": "CycloneDX"' case-check/Report.json
  grep -q '"runs"' case-check/report.json
fi
mkdir output-directory
run 1 'must name files' ARTIFACT=clean.jar OUTPUT=output-directory
[ ! -s out ]
[ -z "$(ls -A output-directory)" ]
run 1 'must name files' ARTIFACT=clean.jar SARIF=output-directory
[ ! -s out ]
[ -z "$(ls -A output-directory)" ]
cat >old-program <<'END'
#!/usr/bin/env bash
[ "$1" = --help ] || exit 88
echo 'Usage: oyzu-cbom scan'
END
chmod +x old-program
run 1 'newer than v0.2.0' ARTIFACT=clean.jar RULES=broken-today PROGRAM=./old-program
cat >reports-only <<'END'
#!/usr/bin/env bash
[ "$1" = --help ] || exit 88
echo 'Usage: oyzu-cbom scan --format reports'
END
chmod +x reports-only
run 1 'supports --as-of' ARTIFACT=clean.jar RULES=broken-today AS_OF=today PROGRAM=./reports-only
# Rules change the status only after scan.sh has published both output paths.
cat >weak.py <<'END'
import hashlib
hashlib.md5(b'x')
END
rule_file='$(touch bad); rules.jsonl'
printf '%s\n' '{"id":"local","because":"No MD5 here","algorithm":"MD5"}' >"$rule_file"
run 0 'gate-status=3' ARTIFACT=weak.py RULES="$rule_file"
[ ! -e bad ] && [ -s cbom.cdx.json ] && [ -s cbom.sarif ]
grep -q '"level": "error"' cbom.sarif
reports=$(sed -n 's/^reports=//p' out)
cmp cbom.cdx.json "$reports/cbom.cdx.json"
cmp cbom.sarif "$reports/cbom.sarif"
printf '%s\n' '{"id":"dated","because":"Retire MD5","algorithm":"MD5","disallowed_from":"2036-01-01"}' >dated.jsonl
run 0 'gate-status=0' ARTIFACT=weak.py RULES=dated.jsonl AS_OF=2035-12-31
grep -q '"scheduled": 1' cbom.sarif
run 0 'gate-status=3' ARTIFACT=weak.py RULES=dated.jsonl AS_OF=2036-01-01
grep -q '"level": "error"' cbom.sarif
grep -q '"as_of": "2036-01-01"' cbom.sarif
grep -q '"as_of_source": "option"' cbom.sarif
run 0 'gate-status=1' ARTIFACT=weak.py RULES=dated.jsonl AS_OF=2036-02-30
[ -s cbom.cdx.json ] && [ -s cbom.sarif ]
grep -q '"executionSuccessful": false' cbom.sarif
run 1 'as-of requires rules.' ARTIFACT=weak.py AS_OF=today
run 0 'gate-status=1' ARTIFACT=weak.py RULES=missing.jsonl
grep -q '"level": "note"' cbom.sarif
reports=$(sed -n 's/^reports=//p' out)
grep -q '"executionSuccessful": false' "$reports/cbom.sarif"
grep -q 'Build rules could not be evaluated' "$reports/cbom.sarif"
run 1 "There is no oyzu-cbom for S390X" ARTIFACT=clean.jar RUNNER_ARCH=S390X
run 1 "has no release yet" ARTIFACT=clean.jar HERE=/nothing
# Both the asset and release page must be missing. Record every attempt.
previous=oyzu-cbom-9.9.8-x86_64-linux
mkdir -p mock releases/download/v9.9.8 "$previous"
cp "$program" "$previous/oyzu-cbom"
tar -czf "releases/download/v9.9.8/$previous.tar.gz" "$previous"
{ echo 9.9.8 && (cd releases/download/v9.9.8 && digest "$previous.tar.gz"); } >here/action/previous.txt
cat >mock/curl <<'END'
#!/usr/bin/env bash
set -eu
url=${!#}
echo "${url##*/}" >>attempts
case $url in
  */releases/tag/v9.9.9)
    case $RESPONSE in
      published) echo 200 ;;
      probe-offline) echo 000; exit 7 ;;
      probe-error) echo 500 ;;
      *) echo 404 ;;
    esac
    exit 0 ;;
  */releases/download/v9.9.9/*)
    case $RESPONSE in
      offline) echo 000; exit 7 ;;
      interrupted) echo 404; exit 18 ;;
      200) ;;
      both|published|probe-offline|probe-error|previous-offline) echo 404; exit 22 ;;
      *) echo "$RESPONSE"; exit 22 ;;
    esac ;;
  */releases/download/v9.9.8/*)
    case $RESPONSE in
      both) echo 404; exit 22 ;;
      previous-offline) echo 000; exit 7 ;;
    esac ;;
  *) exit 99 ;;
esac
exec "$REAL_CURL" "$@"
END
chmod +x mock/curl
fetch() {
  : >attempts
  run "$2" "$3" ARTIFACT=clean.jar REAL_CURL="$(command -v curl)" PATH="$work/mock:$PATH" RESPONSE="$1"
  printf '%s\n' "$name.tar.gz" "${@:4}" | diff - attempts
}
fetch 200 0 "complete=true"
fetch published 1 "can't be fetched" v9.9.9
fetch probe-offline 1 "can't be fetched" v9.9.9
fetch probe-error 1 "can't be fetched" v9.9.9
fetch 404 0 "9.9.9" v9.9.9 "$previous.tar.gz"
grep -qF '9.9.8' log
# A later run must still start with the current release.
fetch 200 0 "complete=true"
fetch offline 1 "can't be fetched"
fetch interrupted 1 "can't be fetched"
fetch previous-offline 1 "can't be fetched" v9.9.9 "$previous.tar.gz"
mv here/action/previous.txt previous.saved
fetch 404 1 "can't be fetched"
mv previous.saved here/action/previous.txt
fetch 403 1 "can't be fetched"
fetch 500 1 "can't be fetched"
fetch both 1 "can't be fetched" v9.9.9 "$previous.tar.gz"
echo x >>"releases/download/v9.9.8/$previous.tar.gz"
fetch 404 1 "isn't the file that was released" v9.9.9 "$previous.tar.gz"
echo x >>"releases/download/v9.9.9/$name.tar.gz"
fetch 200 1 "isn't the file that was released"
run 1 "isn't the file that was released" ARTIFACT=clean.jar
echo 9.9.9 >here/action/release.txt
run 1 "isn't the file that was released" ARTIFACT=clean.jar

# GitHub's side of code scanning, which says what is in the file `github`: the status of
# the upload, and then of each time that it is asked.
cat >server.py <<'END'
import base64, gzip, http.server, json, sys

class Server(http.server.BaseHTTPRequestHandler):
    def answer(self):
        size = int(self.headers.get("Content-Length") or 0)
        with open("asked", "a") as asked:
            print(self.command, self.path, self.headers["Authorization"], file=asked)
        if size:
            body = json.loads(self.rfile.read(size))
            body["sarif"] = json.loads(gzip.decompress(base64.b64decode(body["sarif"], validate=True)))
            json.dump(body, open("given", "w"))
        first, *rest = open("github").read().splitlines()
        open("github", "w").write("\n".join(rest))
        status, text = first.split(" ", 1)
        self.send_response(int(status))
        self.send_header("Content-Length", str(len(text)))
        self.end_headers()
        self.wfile.write(text.encode())

    do_GET = do_POST = answer

    def log_message(self, *_):
        pass

server = http.server.HTTPServer(("127.0.0.1", 0), Server)
open("port", "w").write(str(server.server_port))
server.serve_forever()
END
python3 -I server.py &
server=$!
trap 'kill $server; rm -rf "$work"' EXIT
for _ in $(seq 100); do [ -s port ] && break || sleep 0.1; done

# upload EXPECTED-STATUS EXPECTED-TEXT ANSWERS [NAME=VALUE...]
upload() {
  local status=0 want=$1 text=$2
  printf '%s\n' "$3" >github
  shift 3
  rm -f asked given
  env GITHUB_API_URL="http://127.0.0.1:$(cat port)" GITHUB_REPOSITORY=a/b TOKEN=t0ken WAITS="0 0" \
    GITHUB_SHA=1111 GITHUB_REF=refs/heads/main SARIF=lists/b.sarif "$@" \
    bash "$here/upload.sh" >log 2>&1 || status=$?
  if [ "$status" != "$want" ] || ! grep -qF -- "$text" log given; then
    echo "FAILED: an upload with $* gives $status, and not $want with: $text" >&2
    cat log >&2
    exit 1
  fi
  ! grep -q t0ken log || { echo "FAILED: the token is shown" >&2; exit 1; }
}

taken='202 {"id": "47177e22-5596", "url": "x"}'
pending='200 {"processing_status": "pending"}'
complete='200 {"processing_status": "complete"}'
upload 0 "has the list." "$taken"$'\n'"$pending"$'\n'"$complete"
grep -qx "POST /repos/a/b/code-scanning/sarifs Bearer t0ken" asked
grep -qx "GET /repos/a/b/code-scanning/sarifs/47177e22-5596 Bearer t0ken" asked
python3 -I - <<'END'
import json
given = json.load(open("given"))
assert given.pop("sarif") == json.load(open("lists/b.sarif"))
assert given == {"commit_sha": "1111", "ref": "refs/heads/main", "tool_name": "oyzu-cbom"}, given
END
upload 0 "still at it" "$taken"$'\n'"$pending"$'\n'"$pending"
upload 0 '"ref": "refs/heads/a\"b"' "$taken"$'\n'"$complete" GITHUB_REF='refs/heads/a"b'
upload 1 "couldn't read the list" "$taken"$'\n''200 {"processing_status": "failed", "errors": ["no"]}'
upload 1 "security-events: write" '403 {"message": "Resource not accessible by integration"}'
upload 1 "(413)" '413 {"message": "too large"}'
upload 1 "gave no number" '202 {}'
# A pull request as it is merged, and its own last commit.
git init -q own && git -C own -c user.name=a -c user.email=a@b commit -q --allow-empty -m a
own=$(git -C own rev-parse HEAD)
upload 0 '"ref": "refs/pull/7/head"' "$taken"$'\n'"$complete" GITHUB_REF=refs/pull/7/merge GIT_DIR=own/.git
grep -qF "\"commit_sha\": \"$own\"" given
upload 0 '"ref": "refs/pull/7/merge"' "$taken"$'\n'"$complete" GITHUB_REF=refs/pull/7/merge GITHUB_SHA="$own" GIT_DIR=own/.git
echo "The action does what it says."
