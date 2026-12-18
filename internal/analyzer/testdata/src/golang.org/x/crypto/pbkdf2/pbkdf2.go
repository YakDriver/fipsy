// Package pbkdf2 is a stub for analyzer tests. Key forwards to
// crypto/pbkdf2, as from golang.org/x/crypto v0.51.0.
package pbkdf2

import (
	"crypto/pbkdf2"
	"hash"
)

func Key(password, salt []byte, iter, keyLen int, h func() hash.Hash) []byte {
	k, err := pbkdf2.Key(h, string(password), salt, iter, keyLen)
	if err != nil {
		panic(err)
	}
	return k
}
