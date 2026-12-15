// Package dep is a dependency with an MD5 use that main reaches, a SHA-1
// use that nothing reaches, and a SHA-1 use that runs only outside FIPS
// 140-3 mode.
package dep

import (
	"crypto/fips140"
	"crypto/md5"
	"crypto/sha1"
)

// Checksum is reachable from main.
func Checksum(b []byte) [16]byte { return md5.Sum(b) }

// Fingerprint is unreachable.
func Fingerprint(b []byte) [20]byte { return sha1.Sum(b) }

// Legacy uses SHA-1 only outside FIPS 140-3 mode.
func Legacy(b []byte) {
	if fips140.Enabled() {
		return
	}
	sha1.New().Write(b)
}
