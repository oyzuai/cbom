#include <openssl/evp.h>
int mac(unsigned char *k, int n, EVP_MD_CTX *c, unsigned char *o, size_t *l) {
  EVP_PKEY *p = EVP_PKEY_new_mac_key(EVP_PKEY_HMAC, NULL, k, n);
  EVP_DigestSignInit(c, NULL, EVP_sha1(), NULL, p);
  return EVP_DigestSignFinal(c, o, l);
}
