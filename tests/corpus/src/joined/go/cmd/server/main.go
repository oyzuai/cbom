// A program whose source is read as well. What each use has behind it is the
// answer that the join has to give for its line.
package main

import (
	"crypto/md5" // not a use
	"crypto/rand"
	"crypto/rsa"
	"fmt"

	"example.com/shop/auth"
)

const keySize = 3072

func main() {
	key, _ := rsa.GenerateKey(rand.Reader, keySize)                  // ships: yes
	fmt.Println(auth.Sign([]byte("a"), key.D.Bytes()), md5.Sum(nil)) // ships: yes
	fmt.Println(auth.NewBox([]byte("0123456789abcdef")).Seal([]byte("b")))
}
