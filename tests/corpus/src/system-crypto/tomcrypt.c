#include <tomcrypt.h>

int digest(const unsigned char *in, unsigned long len, unsigned char *out,
           unsigned long *out_len) {
    int index = register_hash(&sha256_desc);
    return hash_memory(index, in, len, out, out_len);
}
