// Package dep is a dependency with an MD5 use that main reaches and a SHA-1
// use that nothing reaches.
package dep

import (
	"crypto/md5"
	"crypto/sha1"
)

// Checksum is reachable from main.
func Checksum(b []byte) [16]byte { return md5.Sum(b) }

// Fingerprint is unreachable.
func Fingerprint(b []byte) [20]byte { return sha1.Sum(b) }
