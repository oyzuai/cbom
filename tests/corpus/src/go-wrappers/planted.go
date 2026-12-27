package planted

import (
	"crypto"
	"crypto/hmac"
	"crypto/sha256"
	_ "crypto/sha512"
	"hash"
)

const archiveDigest crypto.Hash = crypto.SHA384

func stamp(key []byte, factory func() hash.Hash) hash.Hash {
	return hmac.New(factory, key)
}

func seal(key []byte, id crypto.Hash) hash.Hash {
	return stamp(key, id.New)
}

func StampRecord(key []byte) hash.Hash {
	factory := sha256.New
	return stamp(key, factory)
}

func StampArchive(key []byte) hash.Hash {
	return seal(key, archiveDigest)
}
