// Package sha3 is a stub for analyzer tests.
package sha3

func New256() {}

func NewLegacyKeccak256() {}

// ShakeHash is an interface, as in x/crypto.
type ShakeHash interface {
	Read([]byte) (int, error)
}

func NewCShake128(n, s []byte) ShakeHash { return nil }

func ShakeSum128(hash, data []byte) {}

func ShakeSum256(hash, data []byte) {}
