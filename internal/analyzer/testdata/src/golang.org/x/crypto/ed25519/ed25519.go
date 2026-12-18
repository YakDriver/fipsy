// Package ed25519 is a stub for analyzer tests. It forwards to
// crypto/ed25519, as from golang.org/x/crypto commit ea8f1a30c443.
package ed25519

import (
	"crypto/ed25519"
	"io"
)

func Sign() {}

func Verify() {}

func GenerateKey(rand io.Reader) ([]byte, []byte, error) { return ed25519.GenerateKey(rand) }
