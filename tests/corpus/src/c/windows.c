// Both interfaces that Windows has: names in the newer one, numbers in the older.
#include <windows.h>
#include <bcrypt.h>
#include <wincrypt.h>

int main(void) {
	BCRYPT_ALG_HANDLE cipher = 0, signs = 0;
	HCRYPTPROV provider = 0;
	HCRYPTHASH hash = 0;
	BCryptOpenAlgorithmProvider(&cipher, BCRYPT_AES_ALGORITHM, 0, 0);
	BCryptOpenAlgorithmProvider(&signs, BCRYPT_ECDSA_P256_ALGORITHM, 0, 0);
	CryptAcquireContextA(&provider, 0, 0, PROV_RSA_AES, CRYPT_VERIFYCONTEXT);
	CryptCreateHash(provider, CALG_MD5, 0, 0, &hash);
	return cipher == 0 || signs == 0;
}
