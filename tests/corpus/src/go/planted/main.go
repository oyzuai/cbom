// Every kind of cryptography the Go reader should find, each used once. The
// list of what is planted here is in tests/corpus/cases.json.
package main

import (
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/md5"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/rc4"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha3"
	"fmt"
	"os"
	"strconv"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/scrypt"
)

func ciphers(key []byte) {
	block, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(block)
	triple, _ := des.NewTripleDESCipher(key[:24])
	cbc := cipher.NewCBCEncrypter(triple, key[:8])
	stream, _ := rc4.NewCipher(key)
	chacha, _ := chacha20poly1305.New(key)
	fmt.Println(gcm.NonceSize(), cbc.BlockSize(), chacha.NonceSize())
	stream.XORKeyStream(key, key)
}

func digests(key []byte) {
	fmt.Println(md5.Sum(key), sha1.Sum(key), sha256.Sum256(key), sha3.Sum256(key))
	fmt.Println(hmac.New(sha256.New, key).Size())
}

func signatures(digest []byte) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	one, _ := rsa.SignPSS(rand.Reader, key, crypto.SHA256, digest, nil)
	two, _ := rsa.EncryptOAEP(sha256.New(), rand.Reader, &key.PublicKey, digest, nil)
	curve, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	three, _ := ecdsa.SignASN1(rand.Reader, curve, digest)
	_, edwards, _ := ed25519.GenerateKey(rand.Reader)
	lattice, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	fmt.Println(len(one), len(two), len(three), len(ed25519.Sign(edwards, digest)), lattice)
}

func agreements() {
	key, _ := ecdh.X25519().GenerateKey(rand.Reader)
	shared, _ := key.ECDH(key.PublicKey())
	kem, _ := mlkem.GenerateKey768()
	fmt.Println(len(shared), len(kem.Bytes()))
}

func passwords(password []byte) {
	one, _ := pbkdf2.Key(sha256.New, string(password), password, 600000, 32)
	two, _ := hkdf.Key(sha256.New, password, password, "", 32)
	three, _ := scrypt.Key(password, password, 1<<15, 8, 1, 32)
	four := argon2.IDKey(password, password, 1, 64*1024, 4, 32)
	five, _ := bcrypt.GenerateFromPassword(password, 12)
	fmt.Println(one, two, three, four, five)
}

// The size of this key is only known when it runs.
func chosen() {
	bits, _ := strconv.Atoi(os.Args[1])
	key, _ := rsa.GenerateKey(rand.Reader, bits)
	fmt.Println(key.Size())
}

func main() {
	key := make([]byte, 32)
	ciphers(key)
	digests(key)
	signatures(key)
	agreements()
	passwords(key)
	chosen()
}
