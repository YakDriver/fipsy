// Package noforwards uses x/crypto wrappers with no known version, so none
// counts as forwarding.
package noforwards

import (
	"crypto/sha256"
	"golang.org/x/crypto/ed25519"
	"golang.org/x/crypto/hkdf"
	"golang.org/x/crypto/pbkdf2"
	"golang.org/x/crypto/sha3"
)

func unknownVersion(key []byte) {
	hkdf.Extract(sha256.New, key, nil)         // want `hkdf.Extract \(outside-module\)`
	pbkdf2.Key(key, key, 4096, 32, sha256.New) // want `pbkdf2.Key \(outside-module\)`
	sha3.New256()                              // want `sha3.New256 \(outside-module\)`
	sha3.NewCShake128(nil, nil)                // want `sha3.NewCShake128 \(outside-module\)`
	ed25519.Sign()                             // want `x/crypto/ed25519.Sign \(outside-module\): Ed25519 implemented outside the module`
}
