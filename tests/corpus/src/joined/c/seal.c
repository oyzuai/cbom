#include "shipped.h"

int seal(const char *text, unsigned char *out) {
	int length = 0;
	EVP_CIPHER_CTX *cipher = EVP_CIPHER_CTX_new();
	EVP_EncryptInit_ex(cipher, EVP_aes_256_gcm(), 0, out, out); // ships: yes
	EVP_EncryptUpdate(cipher, out, &length, (const unsigned char *)text, 1);
	EVP_CIPHER_CTX_free(cipher);
	return length;
}

// Nothing calls this any more, so the linker leaves it out.
int old_password(const char *text, unsigned char *out) {
	unsigned int length = 0;
	return EVP_Digest(text, 1, out, &length, EVP_md5(), 0); // ships: unknown
}
