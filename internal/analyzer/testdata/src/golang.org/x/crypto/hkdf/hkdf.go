// Package hkdf is a stub for analyzer tests. Extract forwards to
// crypto/hkdf, as from golang.org/x/crypto v0.51.0, and Expand, in another
// file, implements HKDF itself.
package hkdf

import (
	"crypto/hkdf"
	"hash"
	"io"
)

func New(hash func() hash.Hash, secret, salt, info []byte) io.Reader { return nil }

// Extract is the file's last declaration, so the walk goes from it to
// kdf.go.
func Extract(hash func() hash.Hash, secret, salt []byte) []byte {
	prk, err := hkdf.Extract(hash, secret, salt)
	if err != nil {
		panic(err)
	}
	return prk
}
