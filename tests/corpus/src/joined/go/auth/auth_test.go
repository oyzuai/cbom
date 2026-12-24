package auth

import (
	"crypto/ed25519"
	"testing"
)

func TestSign(t *testing.T) {
	public, _, _ := ed25519.GenerateKey(nil) // ships: not-found
	if len(Sign(public, public)) == 0 {
		t.Fatal("nothing was signed")
	}
}
