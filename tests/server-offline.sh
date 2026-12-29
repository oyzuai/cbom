#!/usr/bin/env bash
set -euo pipefail

binary=$(realpath "${1:?pass the built oyzu-cbom binary}")
cd "$(dirname "$0")/.."
scratch=$(mktemp -d)
peer_pid=
cleanup() {
    if [[ -n "$peer_pid" ]]; then
        kill "$peer_pid" 2>/dev/null || true
        wait "$peer_pid" 2>/dev/null || true
    fi
    rm -rf -- "$scratch"
}
trap cleanup EXIT

# A successful hosts-file lookup need not make a network syscall.
cat > "$scratch/lookup.c" <<'EOF'
#include <netdb.h>
#include <unistd.h>

int getaddrinfo(const char *host, const char *service, const struct addrinfo *hints,
                struct addrinfo **answer) {
    (void)host; (void)service; (void)hints; (void)answer;
    static const char message[] = "unexpected getaddrinfo\n";
    (void)write(STDERR_FILENO, message, sizeof(message) - 1);
    _exit(73);
}
EOF
cc -shared -fPIC -Werror -o "$scratch/lookup.so" "$scratch/lookup.c"
cat > "$scratch/lookup-control.c" <<'EOF'
#include <netdb.h>

int main(void) {
    struct addrinfo *answer;
    if (getaddrinfo("localhost", "443", 0, &answer) != 0) return 1;
    freeaddrinfo(answer);
    return 0;
}
EOF
cc -Werror -o "$scratch/lookup-control" "$scratch/lookup-control.c"

offline() {
    local expected=$1 status=0
    shift
    strace -qq -f -e trace=network -e inject=socket,connect,sendto,sendmsg,sendmmsg:error=EPERM \
        -o "$scratch/trace" \
        -E "LD_PRELOAD=$scratch/lookup.so" "$binary" "$@" \
        > "$scratch/out" 2> "$scratch/errors" || status=$?
    if [[ "$status" != "$expected" ]] || grep -Eq '[[:alnum:]_]+\(' "$scratch/trace"; then
        printf 'Offline check failed (%s): %s\n' "$status" "$*" >&2
        cat "$scratch/trace" "$scratch/errors" >&2
        return 1
    fi
}

# The same corpus, on the same machine, with no network interfaces available.
corpus=tests/corpus/built
offline 0 scan "$corpus"
cp "$scratch/out" "$scratch/baseline.json"
bash tests/server-netns.sh offline "$binary" scan "$corpus" > "$scratch/isolated.json"
cmp "$scratch/baseline.json" "$scratch/isolated.json"

sample="$corpus/planted.jar"
offline 0 scan --format cyclonedx -- "$sample"
cp "$scratch/out" "$scratch/new.json"
offline 0 scan --source tests/corpus/src
offline 0 scan --source tests/corpus/src --kept "$scratch/kept" -o "$scratch/report.json" "$sample"
for format in csv html markdown sarif text; do
    offline 0 scan "$sample" --format "$format"
done
offline 0 scan "$sample" --format reports --spec-version 1.6 --output "$scratch/reports"
for format in json markdown sarif text; do
    offline 0 scan --baseline "$scratch/baseline.json" --format "$format" "$sample"
    offline 0 diff "$scratch/baseline.json" "$scratch/new.json" --format "$format"
done
offline 0 diff "$scratch/baseline.json" "$scratch/new.json" --output "$scratch/diff.txt"
offline 0 scan --help
offline 0 diff --help
offline 0 --version
printf '%s\n' '{"id":"offline-md5","because":"Fixture rule","algorithm":"MD5","path":"other.jar"}' > "$scratch/rules.jsonl"
offline 0 check "$scratch/new.json" --rules "$scratch/rules.jsonl" --format json
grep -Fq '"offline-md5"' "$scratch/out"

# Prove that the lookup detector catches a libc lookup, even in isolation.
bash tests/server-netns.sh offline "$scratch/lookup-control"
status=0
bash tests/server-netns.sh offline /usr/bin/env "LD_PRELOAD=$scratch/lookup.so" \
    "$scratch/lookup-control" > "$scratch/control" 2> "$scratch/errors" || status=$?
[[ "$status" == 73 ]]
grep -Fx 'unexpected getaddrinfo' "$scratch/errors"

# The only server the trace connects to is this process's owned loopback peer.
python3 - "$scratch/port" <<'PY' &
import pathlib
import socket
import sys

with socket.socket() as listener:
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(8)
    pathlib.Path(sys.argv[1]).write_text(str(listener.getsockname()[1]))
    with listener.accept()[0] as conn:
        conn.settimeout(2)
        with conn.makefile("rb") as read:
            header = read.read(5)
            read.read(int.from_bytes(header[3:], "big"))
        conn.sendall(bytes([21, 3, 3, 0, 2, 2, 70]))
PY
peer_pid=$!
for _ in {1..200}; do
    [[ -s "$scratch/port" ]] && break
    sleep 0.02
done
port=$(cat "$scratch/port")
timeout 12s strace -qq -f -e trace=network -o "$scratch/control.trace" \
    "$binary" server --allow-private --max-offers 1 "127.0.0.1:$port" > "$scratch/control"
wait "$peer_pid"
peer_pid=
grep -Eq 'connect\(.*127\.0\.0\.1' "$scratch/control.trace"
grep -Fq 'refused' "$scratch/control"
printf 'Offline commands made no network calls and matched the isolated scan. Both live controls were detected.\n'
