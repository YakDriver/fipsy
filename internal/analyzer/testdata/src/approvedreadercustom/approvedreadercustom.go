// Package approvedreadercustom is in programs that all keep
// crypto/rand.Reader, with cryptocustomrand=1, so Go reads the caller's
// source. crypto/rand.Reader is the module's DRBG, and any other source
// isn't. The fixture puts every class in fail_on, so each use gets a
// diagnostic.
package approvedreadercustom

import (
	"bytes"
	"crypto"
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

// A signature needs its key's generation to read the DRBG too (Table 8),
// even when the signature's own source is crypto/rand.Reader and its hash's
// registration is kept.
func signingKey(msg []byte) {
	good, _ := rsa.GenerateKey(rand.Reader, 2048)                                             // want `crypto/rsa.GenerateKey \(approved\)`
	bad, _ := rsa.GenerateKey(bytes.NewReader(msg), 2048)                                     // want `crypto/rsa.GenerateKey with random: bytes.NewReader\(msg\) \(not-allowed\)`
	digest := sha256.Sum256(msg)                                                              // want `crypto/sha256.Sum256 \(approved\)`
	rsa.SignPSS(rand.Reader, good, crypto.SHA256, digest[:], &rsa.PSSOptions{SaltLength: 32}) // want `crypto/rsa.SignPSS \(approved\)`
	rsa.SignPSS(rand.Reader, bad, crypto.SHA256, digest[:], &rsa.PSSOptions{SaltLength: 32})  // want `crypto/rsa.SignPSS \(unassessed\)`
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), bytes.NewReader(msg))                         // want `crypto/ecdsa.GenerateKey with random: bytes.NewReader\(msg\) \(not-allowed\)` `crypto/elliptic.P256 \(unassessed\)`
	sum := sha256.Sum256(msg)                                                                 // want `crypto/sha256.Sum256 \(approved\)`
	ecdsa.SignASN1(rand.Reader, ek, sum[:])                                                   // want `crypto/ecdsa.SignASN1 \(unassessed\)`
	ek.Sign(rand.Reader, sum[:], crypto.SHA256)                                               // want `\(\*crypto/ecdsa.PrivateKey\).Sign \(unassessed\)`
}
