// Package hkdf is a stub for analyzer tests. Extract forwards to
// crypto/hkdf, as from golang.org/x/crypto v0.51.0, and Expand implements
// HKDF itself.
package hkdf

import (
	"crypto/hkdf"
	"crypto/hmac"
	"hash"
	"io"
)

func Extract(hash func() hash.Hash, secret, salt []byte) []byte {
	prk, err := hkdf.Extract(hash, secret, salt)
	if err != nil {
		panic(err)
	}
	return prk
}

func Expand(hash func() hash.Hash, pseudorandomKey, info []byte) io.Reader {
	hmac.New(hash, pseudorandomKey) // want `crypto/hmac.New with hash: hash, key: pseudorandomKey \(unknown\)`
	return nil
}

func New(hash func() hash.Hash, secret, salt, info []byte) io.Reader { return nil }
