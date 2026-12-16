// Package approvedforwards uses x/crypto functions that forward to approved
// services at the version the fixture's config gives. The fixture puts every
// class in fail_on, so each use gets a diagnostic.
package approvedforwards

import (
	"crypto/rand"
	"crypto/sha256"

	"golang.org/x/crypto/ed25519"
	"golang.org/x/crypto/hkdf"
	"golang.org/x/crypto/pbkdf2"
	"golang.org/x/crypto/sha3"
)

func forwarding(password []byte) {
	hkdf.Extract(sha256.New, make([]byte, 32), nil)              // want `golang.org/x/crypto/hkdf.Extract \(approved\): HKDF .* golang.org/x/crypto forwards` `crypto/sha256.New \(approved\)`
	pbkdf2.Key(password, make([]byte, 16), 4096, 32, sha256.New) // want `golang.org/x/crypto/pbkdf2.Key \(approved\): PBKDF2 .* golang.org/x/crypto forwards` `crypto/sha256.New \(approved\)`
	hkdf.Expand(sha256.New, make([]byte, 32), nil)               // want `golang.org/x/crypto/hkdf.Expand \(outside-module\)` `crypto/sha256.New \(approved\)`
}

func keys() {
	ed25519.GenerateKey(nil)         // want `golang.org/x/crypto/ed25519.GenerateKey \(approved\): EdDSA key generation .* golang.org/x/crypto forwards`
	ed25519.GenerateKey(rand.Reader) // want `golang.org/x/crypto/ed25519.GenerateKey \(unassessed\)`
}

func signatures() {
	ed25519.Sign()   // want `golang.org/x/crypto/ed25519.Sign \(approved\): EdDSA signature generation and verification .* golang.org/x/crypto forwards`
	ed25519.Verify() // want `golang.org/x/crypto/ed25519.Verify \(approved\)`
}

func xofs(b []byte) {
	sha3.ShakeSum256(make([]byte, 64), b) // want `golang.org/x/crypto/sha3.ShakeSum256 \(approved\): SHAKE128 and SHAKE256 .* golang.org/x/crypto forwards`
	sha3.ShakeSum128(make([]byte, 1), b)  // want `golang.org/x/crypto/sha3.ShakeSum128 \(unassessed\)`
}
