// Package pubkeysha3 names SHA-3 for public-key operations in a build with
// golang.org/x/crypto/sha3 before v0.44.0, which registers its own SHA-3.
package pubkeysha3

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"io"
)

func sha3(digest, msg []byte, r io.Reader) {
	priv, _ := rsa.GenerateKey(rand.Reader, 2048)
	// PKCS #1 v1.5 uses only the hash's name and the caller's digest.
	rsa.SignPKCS1v15(nil, priv, crypto.SHA3_256, digest)
	// PSS and OAEP run the hash.
	rsa.SignPSS(rand.Reader, priv, crypto.SHA3_256, digest, nil)                                           // want `crypto/rsa.SignPSS with hash: crypto.SHA3_256 \(unknown\): \(crypto.Hash\).New returns the implementation registered last`
	rsa.EncryptOAEPWithOptions(rand.Reader, &priv.PublicKey, msg, &rsa.OAEPOptions{Hash: crypto.SHA3_384}) // want `crypto/rsa.EncryptOAEPWithOptions with hash: crypto.SHA3_384 \(unknown\)`

	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	// A deterministic signature runs the hash. A random one doesn't.
	ek.Sign(nil, digest, crypto.SHA3_256) // want `\(\*crypto/ecdsa.PrivateKey\).Sign with hash: crypto.SHA3_256 \(unknown\)`
	ek.Sign(rand.Reader, digest, crypto.SHA3_256)
	// A reader that may be nil may make a deterministic signature.
	var none io.Reader
	ek.Sign(none, digest, crypto.SHA3_256) // want `Sign with hash: crypto.SHA3_256 \(unknown\)`
	ek.Sign(r, digest, crypto.SHA3_256)    // want `Sign with hash: crypto.SHA3_256 \(unknown\)`
}
