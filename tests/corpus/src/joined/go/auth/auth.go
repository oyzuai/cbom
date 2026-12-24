package auth

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	mac "crypto/hmac"
	"crypto/sha512"
)

// Sign has its hash in the same line.
func Sign(text, key []byte) []byte {
	signer := mac.New(sha512.New, key) // ships: yes
	signer.Write(text)
	return signer.Sum(nil)
}

type Box struct{ block cipher.Block }

func NewBox(key []byte) *Box {
	block, _ := aes.NewCipher(key) // ships: yes
	return &Box{block}
}

// Seal can't be told its cipher from this function alone.
func (box *Box) Seal(text []byte) []byte {
	out := make([]byte, len(text))
	cipher.NewCTR(box.block, make([]byte, 16)).XORKeyStream(out, text) // ships: yes
	return out
}

// Old is called by nothing, so the linker drops it.
func Old(key []byte) cipher.BlockMode {
	block, _ := des.NewCipher(key)            // ships: not-found
	return cipher.NewCBCEncrypter(block, key) // ships: not-found
}
