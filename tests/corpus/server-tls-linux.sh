#!/usr/bin/env bash
# Linux, using OpenSSL 3.x, nginx 1.24+ and Go 1.26+ from the local toolchain.
set -euo pipefail

if (( EUID == 0 )); then
    printf 'Run this script as your usual user.\n' >&2
    exit 1
fi

if [[ ${1:-} != --inside ]]; then
    binary=$(realpath "${1:?pass the built oyzu-cbom binary}")
    exec bash "$(dirname "$0")/../server-netns.sh" loopback \
        /bin/bash "$(realpath "$0")" --inside "$binary"
fi
binary=$2
[[ $(ip -o link show | wc -l) == 1 ]]
openssl version
nginx -v
env GOENV=off GOTOOLCHAIN=local go version
scratch=$(mktemp -d)
child=
cleanup() {
    if [[ -n "$child" ]]; then
        kill "$child" 2>/dev/null || true
        wait "$child" 2>/dev/null || true
    fi
    rm -rf -- "$scratch"
}
trap cleanup EXIT
cd "$scratch"

openssl req -x509 -newkey rsa:2048 -sha256 -nodes -days 2 -subj '/CN=local TLS fixture' \
    -keyout key.pem -out cert.pem 2> keygen.log
fingerprint=$(openssl x509 -in cert.pem -outform der | sha256sum | cut -d' ' -f1)

port() {
    python3 - <<'PY'
import socket
with socket.socket() as listener:
    listener.bind(("127.0.0.1", 0))
    print(listener.getsockname()[1])
PY
}

wait_for_peer() {
    python3 - "$1" <<'PY'
import socket
import sys
import time

end = time.monotonic() + 4
while time.monotonic() < end:
    try:
        with socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=0.2):
            break
    except OSError:
        time.sleep(0.03)
else:
    raise SystemExit("loopback peer did not start")
PY
}

stop_peer() {
    kill "$child"
    wait "$child" 2>/dev/null || true
    child=
}

compare() {
    local fixture=$1 endpoint=$2 version=$3 offer=$4
    shift 4
    wait_for_peer "${endpoint##*:}"
    timeout 25s "$binary" server --allow-private --format cyclonedx "$endpoint" > bill.json
    timeout 8s openssl s_client -connect "$endpoint" -noservername -brief "$@" \
        < /dev/null > client.log 2>&1
    python3 - "$fixture" "$version" "$offer" "$fingerprint" <<'PY'
import json
import pathlib
import re
import sys

fixture, version, offer, fingerprint = sys.argv[1:]
client_version = {"TLS 1.0": "TLSv1", "TLS 1.1": "TLSv1.1",
                  "TLS 1.2": "TLSv1.2", "TLS 1.3": "TLSv1.3"}[version]
log = pathlib.Path("client.log").read_text()
assert f"Protocol version: {client_version}\n" in log, log
openssl_suite = re.search(r"^Ciphersuite: (\S+)$", log, re.M)[1]
suite = {
    "AES128-SHA": "TLS_RSA_WITH_AES_128_CBC_SHA",
    "ECDHE-RSA-AES128-SHA": "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
    "ECDHE-RSA-AES128-GCM-SHA256": "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
}.get(openssl_suite, openssl_suite)
bill = json.loads(pathlib.Path("bill.json").read_text())
observations = [json.loads(item["value"])
                for asset in bill["components"] if asset["name"] == "TLS"
                for item in asset["properties"] if item["name"] == "oyzu-cbom:server-observation"]
assert any(observed["version"] == version and observed["suite"] == suite
           and observed["offer"] == int(offer)
           and (version != "TLS 1.3" or observed.get("group") == "X25519")
           for observed in observations), observations
certs = [asset for asset in bill["components"]
         if asset["cryptoProperties"]["assetType"] == "certificate"]
if version == "TLS 1.3":
    assert not certs, certs
elif version == "TLS 1.2":
    assert any(c["cryptoProperties"]["certificateProperties"]["fingerprint"]["content"]
               == fingerprint for c in certs), certs
print(f"{fixture}: {version}, {suite}")
PY
}

openssl_peer() {
    local fixture=$1 version=$2 offer=$3 protocol=$4 cipher=$5
    local listen
    listen=$(port)
    openssl s_server -accept "127.0.0.1:$listen" -cert cert.pem -key key.pem -www \
        "$protocol" -cipher "$cipher" > server.log 2>&1 &
    child=$!
    compare "$fixture" "127.0.0.1:$listen" "$version" "$offer" "$protocol" \
        -cipher "$cipher"
    stop_peer
}

openssl_peer 'OpenSSL TLS 1.0' 'TLS 1.0' 7 -tls1 'AES128-SHA:@SECLEVEL=0'
openssl_peer 'OpenSSL TLS 1.1' 'TLS 1.1' 6 -tls1_1 'AES128-SHA:@SECLEVEL=0'
openssl_peer 'OpenSSL TLS 1.2 CBC' 'TLS 1.2' 5 -tls1_2 'ECDHE-RSA-AES128-SHA:@SECLEVEL=0'
openssl_peer 'OpenSSL TLS 1.2 GCM' 'TLS 1.2' 1 -tls1_2 'ECDHE-RSA-AES128-GCM-SHA256'

listen=$(port)
openssl s_server -accept "127.0.0.1:$listen" -cert cert.pem -key key.pem -www \
    -tls1_3 -groups X25519 -ciphersuites TLS_AES_128_GCM_SHA256 > server.log 2>&1 &
child=$!
# s_client completes a handshake to check the fixture configuration. The
# probe has an empty key share and reports parameters from the retry.
compare 'OpenSSL TLS 1.3' "127.0.0.1:$listen" 'TLS 1.3' 2 \
    -tls1_3 -groups X25519 -ciphersuites TLS_AES_128_GCM_SHA256
stop_peer

listen=$(port)
cat > nginx.conf <<EOF
daemon off;
pid $scratch/nginx.pid;
error_log $scratch/nginx.log;
events {}
http {
    access_log off;
    client_body_temp_path $scratch/client-body;
    proxy_temp_path $scratch/proxy;
    fastcgi_temp_path $scratch/fastcgi;
    uwsgi_temp_path $scratch/uwsgi;
    scgi_temp_path $scratch/scgi;
    ssl_certificate $scratch/cert.pem;
    ssl_certificate_key $scratch/key.pem;
    ssl_protocols TLSv1.2;
    ssl_ecdh_curve X25519;
    ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256;
    server {
        listen 127.0.0.1:$listen ssl;
        return 204;
    }
}
EOF
nginx -p "$scratch/" -c "$scratch/nginx.conf" -e stderr > server.log 2>&1 &
child=$!
compare nginx "127.0.0.1:$listen" 'TLS 1.2' 1 -tls1_2 -cipher ECDHE-RSA-AES128-GCM-SHA256
stop_peer

cat > peer.go <<'EOF'
package main

import (
    "crypto/tls"
    "log"
    "net/http"
    "os"
)

func main() {
    server := &http.Server{
        Addr: os.Args[1],
        TLSConfig: &tls.Config{
            MinVersion: tls.VersionTLS12,
            MaxVersion: tls.VersionTLS12,
            CurvePreferences: []tls.CurveID{tls.X25519},
            CipherSuites: []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256},
        },
    }
    log.Fatal(server.ListenAndServeTLS("cert.pem", "key.pem"))
}
EOF
env GOENV=off GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off GO111MODULE=off CGO_ENABLED=0 \
    GOCACHE="$scratch/go-cache" go build -o peer peer.go
listen=$(port)
./peer "127.0.0.1:$listen" > server.log 2>&1 &
child=$!
compare Go "127.0.0.1:$listen" 'TLS 1.2' 1 -tls1_2 -cipher ECDHE-RSA-AES128-GCM-SHA256
stop_peer
