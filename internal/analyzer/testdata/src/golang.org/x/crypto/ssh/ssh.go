// Package ssh is a stub for analyzer tests.
package ssh

import (
	"crypto/md5"
	"crypto/subtle"

	"golang.org/x/crypto/cryptobyte"
)

// PublicKey is an SSH public key.
type PublicKey interface{ Type() string }

// NewPublicKey keeps key, which CryptoPublicKey returns, so the caller can
// change it later.
func NewPublicKey(key any) (PublicKey, error) { return nil, nil }

// Marshal is a helper that no rule covers.
func Marshal(msg any) []byte { return nil }

func fingerprint(key PublicKey) bool {
	// The package's own helper isn't a use, called or not.
	b := Marshal(key)
	marshal := Marshal
	_ = marshal
	// A reference to another package is a use, whether or not a rule
	// covers it, and that package is in golang.org/x/crypto too.
	var s cryptobyte.String
	s.ReadASN1(nil, 0)                                // want `\(\*golang.org/x/crypto/cryptobyte.String\).ReadASN1 \(unassessed\)`
	sum := md5.Sum(b)                                 // want `crypto/md5.Sum \(outside-module\)`
	return subtle.ConstantTimeCompare(sum[:], b) == 1 // want `crypto/subtle.ConstantTimeCompare \(unassessed\)`
}
