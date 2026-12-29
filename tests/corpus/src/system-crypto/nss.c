#include <nss/pk11pub.h>

SECStatus encrypt(PK11SymKey *key, SECItem *iv, unsigned char *out,
                  unsigned int *out_len, unsigned int capacity,
                  const unsigned char *in, unsigned int len) {
    return PK11_Encrypt(key, CKM_AES_CBC, iv, out, out_len, capacity, in, len);
}
