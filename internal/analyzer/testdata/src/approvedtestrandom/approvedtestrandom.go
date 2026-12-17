// Package approvedtestrandom imports testing/cryptotest, whose
// SetGlobalRandom replaces the randomness of every crypto API, the module's
// DRBG included, for the rest of a test. Services that rely on the DRBG
// aren't approved. The fixture puts every class in fail_on, so each use gets
// a diagnostic.
package approvedtestrandom

import (
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"testing"
	"testing/cryptotest"
)

func TestKeys(t *testing.T) {
	cryptotest.SetGlobalRandom(t, 1)
	rsa.GenerateKey(rand.Reader, 2048)                       // want `crypto/rsa.GenerateKey \(unassessed\)`
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader) // want `crypto/ecdsa.GenerateKey \(unassessed\)` `crypto/elliptic.P256 \(unassessed\)`
	ed25519.GenerateKey(nil)                                 // want `crypto/ed25519.GenerateKey \(unassessed\)`
	priv, _ := ecdh.P256().GenerateKey(rand.Reader)          // want `crypto/ecdh.P256 \(unassessed\)`
	priv.ECDH(priv.PublicKey())                              // want `\(\*crypto/ecdh.PrivateKey\).ECDH \(unassessed\)` `\(\*crypto/ecdh.PrivateKey\).PublicKey \(unassessed\)`
	dk, _ := mlkem.GenerateKey768()                          // want `crypto/mlkem.GenerateKey768 \(unassessed\)`
	ek768 := dk.EncapsulationKey()                           // want `\(\*crypto/mlkem.DecapsulationKey768\).EncapsulationKey \(unassessed\)`
	ek768.Encapsulate()                                      // want `\(\*crypto/mlkem.EncapsulationKey768\).Encapsulate \(unassessed\)`
	block, _ := aes.NewCipher(make([]byte, 16))              // want `crypto/aes.NewCipher \(unassessed\)`
	cipher.NewGCMWithRandomNonce(block)                      // want `crypto/cipher.NewGCMWithRandomNonce \(unassessed\)`
	sum := sha256.Sum256(nil)                                // want `crypto/sha256.Sum256 \(approved\)`
	ecdsa.SignASN1(rand.Reader, ek, sum[:])                  // want `crypto/ecdsa.SignASN1 \(unassessed\)`
	// PKCS #1 v1.5 uses no randomness, but its key's generation did.
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)      // want `crypto/rsa.GenerateKey \(unassessed\)`
	rsa.SignPKCS1v15(nil, rk, crypto.SHA256, sum[:]) // want `crypto/rsa.SignPKCS1v15 \(unassessed\)`
	// Services that use no randomness stay approved.
	ecdsa.VerifyASN1(&ek.PublicKey, sum[:], nil) // want `crypto/ecdsa.VerifyASN1 \(approved\)`
	dk.Decapsulate(nil)                          // want `\(\*crypto/mlkem.DecapsulationKey768\).Decapsulate \(approved\)`
}
