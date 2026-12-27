#!/bin/sh
# Ubuntu 24.04 amd64, GCC/G++ 13.2.0, with pkg-config.
# Use the Noble development packages for LibTomCrypt 1.18.2,
# Crypto++ 8.9.0, Botan 2.19.3 and NSS 3.98.
# The output is for inspection only. Do not execute or load these libraries.
set -eu
cd "$(dirname "$0")"
src=src/system-crypto
out=../../target/system-crypto-fixtures
mkdir -p "$out"
export LC_ALL=C

gcc-13 -O0 -fPIC -shared -Wl,-z,defs "$src/tomcrypt.c" -ltomcrypt -o "$out/tomcrypt.so"
g++-13 -O0 -fPIC -shared -Wl,-z,defs "$src/cryptopp.cpp" -lcryptopp -o "$out/cryptopp.so"
g++-13 -O0 -fPIC -shared -Wl,-z,defs $(pkg-config --cflags botan-2) "$src/botan.cpp" $(pkg-config --libs botan-2) -o "$out/botan.so"
gcc-13 -O0 -fPIC -shared -Wl,-z,defs $(pkg-config --cflags nss) "$src/nss.c" $(pkg-config --libs nss) -o "$out/nss.so"
gcc-13 -O0 -fPIC -shared -Wl,-z,defs "$src/clean.c" -o "$out/clean.so"

for artifact in "$out"/*.so; do
    readelf -dW -sW "$artifact"
done
