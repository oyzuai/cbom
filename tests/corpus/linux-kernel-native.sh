#!/bin/sh
# GCC 14.2.0 with glibc 2.41 and Linux UAPI headers, on x86_64 Linux.
# The programs are only built and scanned. Do not execute them.
# From the repository root:
#   sh tests/corpus/linux-kernel-native.sh target/linux-kernel
#   cargo build --locked
#   for file in target/linux-kernel/kernel-*; do target/debug/oyzu-cbom scan "$file"; done
# The two planted programs should each name AES-CBC from sockaddr_alg data.
# The two ordinary socket programs should have no cryptographic findings.
set -eu
mkdir -p "${1:?pass a scratch output directory}"
out=$(cd "$1" && pwd)
cd "$(dirname "$0")"
gcc -O0 -fno-lto -o "$out/kernel-dynamic" src/linux-kernel/cipher.c
gcc -O0 -fno-lto -static -o "$out/kernel-static" src/linux-kernel/cipher.c
gcc -O0 -fno-lto -o "$out/kernel-clean-dynamic" src/linux-kernel/clean/connect.c
gcc -O0 -fno-lto -static -o "$out/kernel-clean-static" src/linux-kernel/clean/connect.c
