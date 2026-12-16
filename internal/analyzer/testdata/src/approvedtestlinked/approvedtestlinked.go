// Package approvedtestlinked doesn't import testing/cryptotest, but the
// fixture's config puts it in a program that links it, as a test binary
// does when its test calls SetGlobalRandom. The fixture puts every class in
// fail_on, so each use gets a diagnostic.
package approvedtestlinked

import (
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/sha256"
)

func Keys(seed []byte) {
	rsa.GenerateKey(nil, 2048)                 // want `crypto/rsa.GenerateKey \(unassessed\)`
	k, _ := mldsa.GenerateKey(mldsa.MLDSA65()) // want `crypto/mldsa.GenerateKey \(unassessed\)` `crypto/mldsa.MLDSA65 \(unassessed\)`
	k.Sign(nil, seed, nil)                     // want `\(\*crypto/mldsa.PrivateKey\).Sign \(unassessed\)`
	// A deterministic signature uses no randomness.
	k.SignDeterministic(seed, nil) // want `\(\*crypto/mldsa.PrivateKey\).SignDeterministic \(approved\)`
	sha256.Sum256(seed)            // want `crypto/sha256.Sum256 \(approved\)`
}
