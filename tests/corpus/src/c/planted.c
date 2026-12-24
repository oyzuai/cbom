// Cryptography that a program asks OpenSSL 3 for, by function, by name and by
// number.
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rsa.h>
#include <openssl/ssl.h>

int main(int count, char **arguments) {
	unsigned char key[32] = {0}, out[EVP_MAX_MD_SIZE];
	unsigned int length = 0;
	const unsigned char *text = (const unsigned char *)arguments[0];

	EVP_Digest(text, 1, out, &length, EVP_md5(), 0);
	EVP_Digest(text, 1, out, &length, EVP_get_digestbyname("sha384"), 0);
	HMAC(EVP_sha256(), key, 32, text, 1, out, &length);
	PKCS5_PBKDF2_HMAC("x", 1, key, 16, 1000, EVP_sha256(), 32, key);

	EVP_CIPHER_CTX *cipher = EVP_CIPHER_CTX_new();
	EVP_EncryptInit_ex(cipher, EVP_aes_256_gcm(), 0, key, key);
	EVP_CIPHER *fetched = EVP_CIPHER_fetch(0, "AES-128-CBC", 0);
	EVP_DecryptInit_ex(cipher, fetched, 0, key, key);

	EVP_PKEY *pair = 0;
	EVP_PKEY_CTX *made = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, 0);
	EVP_PKEY_keygen_init(made);
	EVP_PKEY_CTX_set_rsa_keygen_bits(made, 3072);
	EVP_PKEY_keygen(made, &pair);
	pair = EVP_EC_gen("P-384");
	pair = EVP_PKEY_Q_keygen(0, 0, "X25519");

	SSL_CTX *tls = SSL_CTX_new(TLS_client_method());
	SSL_CTX_set_min_proto_version(tls, TLS1_2_VERSION);
	return pair == 0 || tls == 0 || count > 9;
}
