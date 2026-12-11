// Package randunknown generates keys in a package that no scanned program
// links, so fipsy can't tell whether cryptocustomrand=1 applies.
package randunknown

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
)

func generate() {
	rsa.GenerateKey(rand.Reader, 2048)
	rsa.GenerateKey(bytes.NewReader(nil), 2048)              // want `crypto/rsa.GenerateKey with random: bytes.NewReader\(nil\) \(unknown\): .*whether cryptocustomrand=1 makes Go use it`
	ecdsa.GenerateKey(elliptic.P256(), bytes.NewReader(nil)) // want `crypto/ecdsa.GenerateKey with random: bytes.NewReader\(nil\) \(unknown\)`
}
