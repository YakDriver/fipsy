// Package sha3registered calls (crypto.Hash).New for SHA-3 in a build with
// golang.org/x/crypto/sha3 v0.43.0, whose init registers its own SHA-3.
package sha3registered

import "crypto"

func registered() {
	crypto.SHA3_256.New() // want `with crypto.SHA3_256 \(unknown\): \(crypto.Hash\).New returns the implementation registered last`
	crypto.SHA256.New()
}
