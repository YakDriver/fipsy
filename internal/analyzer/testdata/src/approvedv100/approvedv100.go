// Package approvedv100 uses PBKDF2 with module v1.0.0, whose Security
// Policy sets no iteration count or key length. Below 5581's minimums, a use
// is no finding, but it isn't approved. The fixture puts every class in
// fail_on, so each use gets a diagnostic.
package approvedv100

import (
	"crypto/pbkdf2"
	"crypto/sha256"
)

func pbkdf2s(n int) {
	pbkdf2.Key(sha256.New, "password", make([]byte, 16), 1000, 32) // want `crypto/pbkdf2.Key \(approved\)` `crypto/sha256.New \(approved\)`
	pbkdf2.Key(sha256.New, "password", make([]byte, 16), 1, 32)    // want `crypto/pbkdf2.Key \(unassessed\)` `crypto/sha256.New \(approved\)`
	pbkdf2.Key(sha256.New, "password", make([]byte, 16), 1000, 10) // want `crypto/pbkdf2.Key \(unassessed\)` `crypto/sha256.New \(approved\)`
	pbkdf2.Key(sha256.New, "password", make([]byte, 16), n, 32)    // want `crypto/pbkdf2.Key \(unassessed\)` `crypto/sha256.New \(approved\)`
}
