// Cryptography in a native program, which is not read yet: MD5 from OpenSSL.
#include <openssl/evp.h>

int main(void) {
	unsigned char out[EVP_MAX_MD_SIZE];
	unsigned int length;
	return EVP_Digest("x", 1, out, &length, EVP_md5(), 0) != 1;
}
