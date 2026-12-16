// Package approvedreader is in programs that all keep crypto/rand.Reader,
// with cryptocustomrand off. A use that reads it gets the module's DRBG.
// The fixture puts every class in fail_on, so each use gets a diagnostic.
package approvedreader

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"io"
)

func keys(msg []byte, r io.Reader) {
	// Ed25519 reads its source whatever cryptocustomrand is.
	ed25519.GenerateKey(rand.Reader)                         // want `crypto/ed25519.GenerateKey \(approved\): EdDSA key generation`
	ed25519.GenerateKey(nil)                                 // want `crypto/ed25519.GenerateKey \(approved\)`
	ed25519.GenerateKey(r)                                   // want `crypto/ed25519.GenerateKey with random: r \(unknown\)`
	ed25519.GenerateKey(bytes.NewReader(msg))                // want `crypto/ed25519.GenerateKey with random: bytes.NewReader\(msg\) \(not-allowed\)`
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader) // want `crypto/ecdsa.GenerateKey \(approved\)` `crypto/elliptic.P256 \(unassessed\)`
	sum := sha256.Sum256(msg)                                // want `crypto/sha256.Sum256 \(approved\)`
	// crypto/rand.Reader isn't nil, so the signature isn't deterministic.
	ek.Sign(rand.Reader, sum[:], nil) // want `\(\*crypto/ecdsa.PrivateKey\).Sign \(approved\)`
}
