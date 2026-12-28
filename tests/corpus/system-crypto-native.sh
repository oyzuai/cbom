#!/bin/sh
# Ubuntu 24.04 amd64, GCC/G++ 13.3.0, with pkg-config.
# Use the Noble development packages for LibTomCrypt 1.18.2,
# Crypto++ 8.9.0, Botan 2.19.3 and NSS 3.98.
# The output is for inspection only. Do not execute or load these libraries.
set -eu
cd "$(dirname "$0")"
src=src/system-crypto
out=../../target/system-crypto-fixtures
built=built
mkdir -p "$out"
export LC_ALL=C

gcc-13 -O0 -fPIC -shared -Wl,-z,defs "$src/tomcrypt.c" -ltomcrypt -o "$out/tomcrypt.so"
gcc-13 -O0 -fno-pie -no-pie "$src/tomcrypt.c" -x c - -ltomcrypt -o "$out/tomcrypt-copy" <<'C'
int digest(const unsigned char *, unsigned long, unsigned char *, unsigned long *);
int main(void) {
    unsigned char out[32];
    unsigned long len = sizeof out;
    return digest((const unsigned char *)"", 0, out, &len);
}
C
g++-13 -O0 -fPIC -shared -Wl,-z,defs "$src/cryptopp.cpp" -lcryptopp -o "$out/cryptopp.so"
g++-13 -O0 -fPIC -shared -Wl,-z,defs $(pkg-config --cflags botan-2) "$src/botan.cpp" $(pkg-config --libs botan-2) -o "$out/botan.so"
gcc-13 -O0 -fPIC -shared -Wl,-z,defs $(pkg-config --cflags nss) "$src/nss.c" $(pkg-config --libs nss) -o "$out/nss.so"
gcc-13 -O0 -fPIC -shared -Wl,-z,defs "$src/clean.c" -o "$out/clean.so"

for artifact in "$out"/*.so "$out/tomcrypt-copy"; do
    readelf -dW -sW -rW "$artifact"
done

# These go into the tests as they are, with their names and their dependencies.
for name in tomcrypt.so tomcrypt-copy cryptopp.so botan.so nss.so clean.so; do
    zstd -q -f -19 "$out/$name" -o "$built/system-$name.zst"
done
