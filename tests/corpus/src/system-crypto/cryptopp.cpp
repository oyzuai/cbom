#include <cryptopp/sha.h>

void digest(const unsigned char *in, unsigned long len, unsigned char *out) {
    CryptoPP::SHA512 hash;
    hash.CalculateDigest(out, in, len);
}
