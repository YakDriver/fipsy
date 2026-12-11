// Package kdfsv100 checks PBKDF2 against module v1.0.0, whose Security
// Policy (5247) has no rules for the iteration count or the key length.
package kdfsv100

import (
	"crypto/pbkdf2"
	"crypto/sha256"
)

func v100(password string) {
	pbkdf2.Key(sha256.New, password, make([]byte, 16), 1, 10)
	pbkdf2.Key(sha256.New, password, make([]byte, 8), 1, 10) // want `with salt: 8 bytes \(not-allowed\)`
}
