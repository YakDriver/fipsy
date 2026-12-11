// Package hkdf is a stub for analyzer tests.
package hkdf

import (
	"hash"
	"io"
)

func Extract(hash func() hash.Hash, secret, salt []byte) []byte { return nil }

func Expand(hash func() hash.Hash, pseudorandomKey, info []byte) io.Reader { return nil }

func New(hash func() hash.Hash, secret, salt, info []byte) io.Reader { return nil }
