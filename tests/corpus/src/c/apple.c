// Apple's CommonCrypto, and what CryptoKit makes of a shared secret, by the names
// that Swift has for it. The compiler here has no headers for either.
#include <stddef.h>

unsigned char *CC_SHA256(const void *data, unsigned int length, unsigned char *out);
unsigned char *CC_MD5(const void *data, unsigned int length, unsigned char *out);
void CCHmac(unsigned int algorithm, const void *key, size_t size, const void *data, size_t length, void *out);
int CCCrypt(unsigned op, unsigned algorithm, unsigned options, const void *key, size_t size, const void *iv,
            const void *in, size_t length, void *out, size_t room, size_t *moved);
int CCCryptorCreateWithMode(unsigned op, unsigned mode, unsigned algorithm, unsigned padding, const void *iv,
                            const void *key, size_t size, const void *tweak, size_t more, int rounds,
                            unsigned options, void **made);
void hkdf(void) __asm("_$s9CryptoKit12SharedSecretV23hkdfDerivedSymmetricKey5using4salt10sharedInfo15outputByteCountAA0cD0Vxm_q_q0_SitAA12HashFunctionRzAA12DataProtocolR_r1_lF");
void x963(void) __asm("_$s9CryptoKit12SharedSecretV23x963DerivedSymmetricKey5using10sharedInfo15outputByteCountAA0cD0Vxm_q_SitAA12HashFunctionRzAA12DataProtocolR_r0_lF");

int main(int count, char **arguments) {
	unsigned char out[64];
	CC_SHA256(arguments[0], 1, out);
	CC_MD5(arguments[0], 1, out);
	CCHmac(4, out, 32, arguments[0], 1, out);
	size_t moved;
	void *made;
	// Each block by itself.
	CCCrypt(0, 0, 3, arguments[0], 16, 0, arguments[0], 16, out, sizeof out, &moved);
	// Blowfish in counter mode.
	CCCryptorCreateWithMode(0, 4, 6, 0, out, arguments[0], 16, 0, 0, 0, 0, &made);
	hkdf();
	x963();
	return out[0] == count;
}
