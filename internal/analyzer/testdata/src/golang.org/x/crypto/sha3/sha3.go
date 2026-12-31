// Package sha3 is a stub for analyzer tests. The SHA-3 and SHAKE functions
// forward to crypto/sha3, as from golang.org/x/crypto v0.44.0.
package sha3

import "crypto/sha3"

func New256() { sha3.New256() }

func NewLegacyKeccak256() {}

// ShakeHash is an interface, as in x/crypto.
type ShakeHash interface {
	Read([]byte) (int, error)
}

func NewCShake128(n, s []byte) ShakeHash { return sha3.NewCSHAKE128(n, s) }

func ShakeSum128(hash, data []byte) { copy(hash, sha3.SumSHAKE128(data, len(hash))) }

func ShakeSum256(hash, data []byte) { copy(hash, sha3.SumSHAKE256(data, len(hash))) }

// shake256 calls the package's own approved service, which stays a use
// whether or not the target's module is known.
func shake256(hash, data []byte) { ShakeSum256(hash, data) } // want `golang.org/x/crypto/sha3.ShakeSum256 \((approved|unassessed)\)`
