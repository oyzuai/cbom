// Writes a new OpenSSH private key, because not every machine has ssh-keygen.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"log"
	"os"

	"golang.org/x/crypto/ssh"
)

func main() {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(key, "")
	if err != nil {
		log.Fatal(err)
	}
	if err := pem.Encode(os.Stdout, block); err != nil {
		log.Fatal(err)
	}
}
