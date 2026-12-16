// Package ssh is a stub for analyzer tests.
package ssh

// PublicKey is an SSH public key.
type PublicKey interface{ Type() string }

// NewPublicKey keeps key, which CryptoPublicKey returns, so the caller can
// change it later.
func NewPublicKey(key any) (PublicKey, error) { return nil, nil }
