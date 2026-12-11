// Package forwards uses x/crypto wrappers at a version where some forward to
// the standard library.
package forwards

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"

	"golang.org/x/crypto/ed25519"
	"golang.org/x/crypto/hkdf"
	"golang.org/x/crypto/pbkdf2"
	"golang.org/x/crypto/sha3"
)

func forwarding(password []byte) {
	secret := make([]byte, 32)
	hkdf.Extract(sha256.New, secret, nil)
	pbkdf2.Key(password, make([]byte, 16), 4096, 32, sha256.New)
	sha3.New256()
	// A call through an interface doesn't count: NewCShake128 chose the
	// algorithm.
	sha3.NewCShake128(nil, nil).Read(nil)
}

// Forwarding functions get the standard library's argument rules.
func forwardingArguments(password, secret []byte) {
	hkdf.Extract(sha256.New, make([]byte, 10), nil)             // want `hkdf.Extract with secret: 10 bytes \(not-allowed\)`
	pbkdf2.Key(password, make([]byte, 8), 4096, 32, sha256.New) // want `pbkdf2.Key with salt: 8 bytes \(not-allowed\)`
	hkdf.Extract(sha256.New, secret, nil)                       // want `hkdf.Extract with secret: secret \(unknown\)`
	ed25519.GenerateKey(rand.Reader)
	ed25519.GenerateKey(bytes.NewReader(secret)) // want `x/crypto/ed25519.GenerateKey with random: bytes.NewReader\(secret\) \(not-allowed\)`
}

func notForwarding(key []byte) {
	hkdf.Expand(sha256.New, key, nil)   // want `hkdf.Expand \(outside-module\): HKDF`
	hkdf.New(sha256.New, key, nil, nil) // want `hkdf.New \(outside-module\): HKDF`
	sha3.NewLegacyKeccak256()           // want `sha3.NewLegacyKeccak256 \(outside-module\): SHA-3 or Keccak`
}
