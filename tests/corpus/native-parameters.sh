#!/bin/sh
# Linux x86-64 fixture with imports and argument values only. Never executed.
set -eu
cd "$(dirname "$0")"
out="$PWD/built/native-parameters.so.zst"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
for lib in oqs wolfssl crypto ssl; do
    cc -nostdlib -shared -x c /dev/null -o "lib$lib.so"
done
cat >calls.c <<'C'
extern void OQS_KEM_new(const char *);
extern void OQS_SIG_ml_dsa_65_new(void);
extern void wc_MlKemKey_Init(void *, int, void *, int);
extern void EVP_SIGNATURE_fetch(void *, const char *, const char *);
extern void SSL_CTX_ctrl(void *, int, long, const char *);
void demo(void) {
    OQS_KEM_new("ML-KEM-768");
    OQS_SIG_ml_dsa_65_new();
    wc_MlKemKey_Init(0, 0, 0, 0);
    EVP_SIGNATURE_fetch(0, "SLH-DSA-SHA2-128s", 0);
    SSL_CTX_ctrl(0, 92, 0, "X25519MLKEM768");
}
C
cc -nostdlib -shared -fPIC -O1 calls.c -L. -Wl,--no-as-needed -loqs -lwolfssl -lcrypto -lssl -o demo.so
zstd -qf demo.so -o "$out"
