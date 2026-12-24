// Apple's CommonCrypto. The compiler here has no headers for it.
#include <stddef.h>

unsigned char *CC_SHA256(const void *data, unsigned int length, unsigned char *out);
unsigned char *CC_MD5(const void *data, unsigned int length, unsigned char *out);
void CCHmac(unsigned int algorithm, const void *key, size_t size, const void *data, size_t length, void *out);

int main(int count, char **arguments) {
	unsigned char out[64];
	CC_SHA256(arguments[0], 1, out);
	CC_MD5(arguments[0], 1, out);
	CCHmac(4, out, 32, arguments[0], 1, out);
	return out[0] == count;
}
