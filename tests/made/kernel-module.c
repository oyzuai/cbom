// A relocatable test object only. No kernel source or module entry points.
// gcc -O2 -fno-pic -mcmodel=kernel -fno-asynchronous-unwind-tables -c tests/made/kernel-module.c -o tests/corpus/built/kernel-module.ko
extern void *crypto_alloc_skcipher(const char *, unsigned, unsigned);
extern void *crypto_alloc_shash(const char *, unsigned, unsigned);

void *cipher(void) { return crypto_alloc_skcipher("cbc(aes)", 0, 0); }
void *volatile result;
void *digest(void) { return result = crypto_alloc_shash("hmac(sha256)", 0, 0); }
const char unrelated[] = "gcm(aes)";
