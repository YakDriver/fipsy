// Package approvedreadercustom is in programs that all keep
// crypto/rand.Reader, with cryptocustomrand=1, so Go reads the caller's
// source. crypto/rand.Reader is the module's DRBG, and any other source
// isn't. The fixture puts every class in fail_on, so each use gets a
// diagnostic.
package approvedreadercustom

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
)

func keys(msg []byte) {
	rsa.GenerateKey(rand.Reader, 2048)                       // want `crypto/rsa.GenerateKey \(approved\)`
	ek, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader) // want `crypto/ecdsa.GenerateKey \(approved\)` `crypto/elliptic.P384 \(unassessed\)`
	sum := sha256.Sum256(msg)                                // want `crypto/sha256.Sum256 \(approved\)`
	ecdsa.SignASN1(rand.Reader, ek, sum[:])                  // want `crypto/ecdsa.SignASN1 \(approved\)`
	// nil means crypto/rand.Reader for Ed25519.
	ed25519.GenerateKey(nil)                        // want `crypto/ed25519.GenerateKey \(approved\)`
	priv, _ := ecdh.P256().GenerateKey(rand.Reader) // want `\(crypto/ecdh.Curve\).GenerateKey \(approved\)` `crypto/ecdh.P256 \(unassessed\)`
	priv.ECDH(priv.PublicKey())                     // want `\(\*crypto/ecdh.PrivateKey\).ECDH \(approved\)` `\(\*crypto/ecdh.PrivateKey\).PublicKey \(unassessed\)`
	// Any other source isn't the DRBG, and nil isn't a source for RSA.
	rsa.GenerateKey(bytes.NewReader(msg), 2048) // want `crypto/rsa.GenerateKey with random: bytes.NewReader\(msg\) \(not-allowed\)`
	rsa.GenerateKey(nil, 2048)                  // want `crypto/rsa.GenerateKey with random: nil \(not-allowed\)`
}
