// Package forwards uses x/crypto wrappers at a version where some forward to
// the standard library.
package forwards

import (
	"golang.org/x/crypto/hkdf"
	"golang.org/x/crypto/pbkdf2"
	"golang.org/x/crypto/sha3"
)

func forwarding() {
	hkdf.Extract()
	pbkdf2.Key()
	sha3.New256()
	// A call through an interface doesn't count: NewCShake128 chose the
	// algorithm.
	sha3.NewCShake128(nil, nil).Read(nil)
}

func notForwarding() {
	hkdf.Expand()             // want `hkdf.Expand \(outside-module\): HKDF`
	hkdf.New()                // want `hkdf.New \(outside-module\): HKDF`
	sha3.NewLegacyKeccak256() // want `sha3.NewLegacyKeccak256 \(outside-module\): SHA-3 or Keccak`
}
