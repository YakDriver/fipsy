// Package approvedcustomrand generates keys in a program with
// cryptocustomrand=1, so Go reads the caller's random source, and
// crypto/rand.Reader is whatever the program left in it. The fixture puts
// every class in fail_on, so each use gets a diagnostic.
package approvedcustomrand

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
)

func keygen(seed []byte) {
	rsa.GenerateKey(rand.Reader, 2048)              // want `crypto/rsa.GenerateKey \(unassessed\)`
	ecdsa.GenerateKey(elliptic.P256(), rand.Reader) // want `crypto/ecdsa.GenerateKey \(unassessed\)` `crypto/elliptic.P256 \(unassessed\)`
	ed25519.GenerateKey(nil)                        // want `crypto/ed25519.GenerateKey \(unassessed\)`
	rsa.GenerateKey(bytes.NewReader(seed), 2048)    // want `crypto/rsa.GenerateKey with random: bytes.NewReader\(seed\) \(not-allowed\)`
}
