// Package panics has a use that fips140=only rejects with a panic.
package panics

import (
	"crypto/hmac"
	"crypto/sha1"
)

// Panics makes an HMAC with SHA-1.
func Panics() []byte {
	m := hmac.New(sha1.New, []byte("0123456789abcdef"))
	return m.Sum(nil)
}
