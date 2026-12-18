// Package approvedcustomrand generates keys in a program with
// cryptocustomrand=1, so Go reads the caller's random source, and
// crypto/rand.Reader is whatever the program left in it. The fixture puts
// every class in fail_on, so each use gets a diagnostic.
package approvedcustomrand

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

func keygen(seed []byte) {
	rsa.GenerateKey(rand.Reader, 2048)              // want `crypto/rsa.GenerateKey \(unassessed\)`
	ecdsa.GenerateKey(elliptic.P256(), rand.Reader) // want `crypto/ecdsa.GenerateKey \(unassessed\)` `crypto/elliptic.P256 \(unassessed\)`
	ed25519.GenerateKey(nil)                        // want `crypto/ed25519.GenerateKey \(unassessed\)`
	rsa.GenerateKey(bytes.NewReader(seed), 2048)    // want `crypto/rsa.GenerateKey with random: bytes.NewReader\(seed\) \(not-allowed\)`
}

// Signing reads the caller's source, but verifying reads none.
func signatures(msg, sig []byte) {
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader) // want `crypto/ecdsa.GenerateKey \(unassessed\)` `crypto/elliptic.P256 \(unassessed\)`
	sum := sha256.Sum256(msg)                                // want `crypto/sha256.Sum256 \(approved\)`
	ecdsa.SignASN1(rand.Reader, ek, sum[:])                  // want `crypto/ecdsa.SignASN1 \(unassessed\)`
	ecdsa.VerifyASN1(&ek.PublicKey, sum[:], sig)             // want `crypto/ecdsa.VerifyASN1 \(approved\)`
}

// With cryptocustomrand=1, ECDH key generation reads the caller's source,
// and so does the shared secret from its key.
func agreement(peer *ecdh.PublicKey) {
	priv, _ := ecdh.P256().GenerateKey(rand.Reader) // want `crypto/ecdh.P256 \(unassessed\)`
	priv.ECDH(peer)                                 // want `\(\*crypto/ecdh.PrivateKey\).ECDH \(unassessed\)`
}

// A key from a key generation whose random source isn't the module's DRBG
// can't sign in approved mode (Table 8), with any options. Verifying reads
// only the public key, whose size or curve is traced.
func keyRandom(seed, msg, sig []byte) {
	rk, _ := rsa.GenerateKey(bytes.NewReader(seed), 2048)         // want `crypto/rsa.GenerateKey with random: bytes.NewReader\(seed\) \(not-allowed\)`
	sum := sha256.Sum256(msg)                                     // want `crypto/sha256.Sum256 \(approved\)`
	rsa.SignPKCS1v15(nil, rk, crypto.SHA256, sum[:])              // want `crypto/rsa.SignPKCS1v15 \(unassessed\)`
	rk.Sign(nil, sum[:], crypto.SHA256)                           // want `\(\*crypto/rsa.PrivateKey\).Sign \(unassessed\)`
	rsa.VerifyPKCS1v15(&rk.PublicKey, crypto.SHA256, sum[:], sig) // want `crypto/rsa.VerifyPKCS1v15 \(approved\)`

	ek, _ := ecdsa.GenerateKey(elliptic.P256(), bytes.NewReader(seed)) // want `crypto/ecdsa.GenerateKey with random: bytes.NewReader\(seed\) \(not-allowed\)` `crypto/elliptic.P256 \(unassessed\)`
	ek.Sign(nil, sum[:], crypto.SHA256)                                // want `\(\*crypto/ecdsa.PrivateKey\).Sign \(unassessed\)`
	ecdsa.VerifyASN1(&ek.PublicKey, sum[:], sig)                       // want `crypto/ecdsa.VerifyASN1 \(approved\)`
}
