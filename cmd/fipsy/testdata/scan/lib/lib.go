// Package lib is not a program. It uses MD5 and a crypto.Hash fipsy can't
// resolve.
package lib

import (
	"crypto"
	"crypto/md5"
	"crypto/sha256"
)

// Sum returns an MD5 and a SHA-256 checksum.
func Sum(b []byte) ([16]byte, [32]byte) {
	return md5.Sum(b), sha256.Sum256(b)
}

// Digest hashes b with h.
func Digest(h crypto.Hash, b []byte) []byte {
	d := h.New()
	d.Write(b)
	return d.Sum(nil)
}
