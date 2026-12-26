// What Swift's compiler makes of a few functions that use CryptoKit: calls by
// Swift's names. The compiler here has none of Apple's libraries, so the names
// are written out, as they are in programs that Swift itself compiled. In Swift:
//
//     class Keys {
//         private func ready() {}
//         func seal() { ready(); AES.GCM.seal(...); ChaChaPoly.seal(...) }
//         func sign() { P384.Signing.PrivateKey().signature(...); Curve25519.Signing... }
//         func agree() { Curve25519.KeyAgreement.PrivateKey().sharedSecret...; HKDF<SHA512> }
//         func digest() { Insecure.MD5(); SHA256(); HMAC<SHA256> }
//     }

#define SWIFT(ours, theirs) void ours(void) __asm("_$s" theirs)

SWIFT(gcm, "9CryptoKit3AESO3GCMO4seal_5using5nonce14authenticatingAE9SealedBoxVx_AA12SymmetricKeyVAE5NonceVSgq_tK10Foundation12DataProtocolRzAqRR_r0_lFZ");
SWIFT(chacha, "9CryptoKit03ChaC4PolyO4seal_5using5nonce14authenticatingAC9SealedBoxVx_AA12SymmetricKeyVAC5NonceVSgq_tK10Foundation12DataProtocolRzAoPR_r0_lFZ");
SWIFT(ecdsa, "9CryptoKit4P384O7SigningO10PrivateKeyV9signature3forAE14ECDSASignatureVx_tKAA6DigestRzlF");
SWIFT(ed25519, "9CryptoKit10Curve25519O7SigningO10PrivateKeyV9signature3for10Foundation4DataVx_tKAJ0J8ProtocolRzlF");
SWIFT(x25519, "9CryptoKit10Curve25519O12KeyAgreementO07PrivateD0V016sharedSecretFromdE04withAA06SharedH0VAE06PublicD0V_tKF");
SWIFT(hkdf, "9CryptoKit4HKDFV9deriveKey05inputE8Material4salt4info15outputByteCountAA09SymmetricE0VAJ_qd__qd_0_Sit10Foundation12DataProtocolRd__AkLRd_0_r0_lFZ");
SWIFT(sha512, "9CryptoKit6SHA512VMa");
SWIFT(md5, "9CryptoKit8InsecureO3MD5V8finalizeAC0D6DigestVyF");
SWIFT(sha256, "9CryptoKit6SHA256V8finalizeAA0C6DigestVyF");
SWIFT(hmac, "9CryptoKit4HMACV8finalizeAA24HashedAuthenticationCodeVyxGyF");

#define KEEP __attribute__((noinline, used))
SWIFT(seal, "5Vault4KeysC4sealyyF");
SWIFT(sign, "5Vault4KeysC4signyyF");
SWIFT(agree, "5Vault4KeysC5agreeyyF");
SWIFT(digest, "5Vault4KeysC6digestyyF");

// A private one, whose name the linker keeps too.
static KEEP void ready(void) __asm("_$s5Vault4KeysC5ready33_0123456789ABCDEF0123456789ABCDEFLLyyF");
static KEEP void ready(void) { __asm volatile(""); }

KEEP void seal(void) { ready(); gcm(); chacha(); }
KEEP void sign(void) { ecdsa(); ed25519(); }
KEEP void agree(void) { x25519(); sha512(); hkdf(); }
KEEP void digest(void) { md5(); sha256(); hmac(); }

int main(void) {
	seal();
	sign();
	agree();
	digest();
	return 0;
}
