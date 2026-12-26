// The Security framework and CommonCrypto in Objective-C. The compiler here has
// no headers for them.
typedef const void *Any;
extern Any kSecKeyAlgorithmRSAEncryptionOAEPSHA256;
extern Any kSecKeyAlgorithmECDSASignatureMessageX962SHA512;
Any SecKeyCreateEncryptedData(Any key, Any algorithm, Any data, Any *error);
Any SecKeyCreateSignature(Any key, Any algorithm, Any data, Any *error);
int CCCrypt(unsigned op, unsigned algorithm, unsigned options, Any key, unsigned long size, Any iv,
            Any in, unsigned long length, void *out, unsigned long room, unsigned long *moved);
unsigned char *CC_SHA1(Any data, unsigned length, unsigned char *out);
void sec_protocol_options_set_min_tls_protocol_version(Any options, unsigned short version);

__attribute__((objc_root_class)) @interface Store
+ (void)wrap:(Any)key;
+ (void)sign:(Any)key;
+ (int)old:(Any)key;
+ (void)connect:(Any)options;
@end

@implementation Store
+ (void)wrap:(Any)key {
	SecKeyCreateEncryptedData(key, kSecKeyAlgorithmRSAEncryptionOAEPSHA256, key, 0);
}
+ (void)sign:(Any)key {
	SecKeyCreateSignature(key, kSecKeyAlgorithmECDSASignatureMessageX962SHA512, key, 0);
}
+ (int)old:(Any)key {
	unsigned char out[64];
	unsigned long moved;
	CC_SHA1(key, 1, out);
	// 3DES
	return CCCrypt(0, 2, 1, key, 24, 0, key, 8, out, sizeof out, &moved);
}
+ (void)connect:(Any)options {
	// TLS 1.2
	sec_protocol_options_set_min_tls_protocol_version(options, 0x0303);
}
@end
