// A program with one use of OpenSSL.
#include <openssl/evp.h>

int main(int count, char **arguments) {
	unsigned char out[EVP_MAX_MD_SIZE];
	unsigned int length = 0;
	EVP_Digest(arguments[0], 1, out, &length, EVP_sha512(), 0);
	return out[0] == count;
}
