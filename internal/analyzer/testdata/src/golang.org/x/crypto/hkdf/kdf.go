package hkdf

import (
	"crypto/hmac"
	"hash"
	"io"
)

// Expand is in a file after hkdf.go, whose positions can come before or
// after Extract's.
func Expand(hash func() hash.Hash, pseudorandomKey, info []byte) io.Reader {
	hmac.New(hash, pseudorandomKey) // want `crypto/hmac.New with hash: hash, key: pseudorandomKey \(unknown\)`
	return nil
}
