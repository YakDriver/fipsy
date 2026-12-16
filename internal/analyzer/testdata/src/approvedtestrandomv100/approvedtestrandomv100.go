// Package approvedtestrandomv100 imports testing/cryptotest with module
// v1.0.0, where SetGlobalRandom panics before it changes any randomness, so
// services that rely on the DRBG stay approved. The fixture puts every class
// in fail_on, so each use gets a diagnostic.
package approvedtestrandomv100

import (
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"testing"
	"testing/cryptotest"
)

func TestKeys(t *testing.T) {
	cryptotest.SetGlobalRandom(t, 1)
	rsa.GenerateKey(rand.Reader, 2048) // want `crypto/rsa.GenerateKey \(approved\)`
	mlkem.GenerateKey768()             // want `crypto/mlkem.GenerateKey768 \(approved\)`
}
