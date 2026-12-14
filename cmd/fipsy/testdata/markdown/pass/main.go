// Command pass uses approved services, an unassessed one, an MD5 that a
// comment waives, and a SHA-1 that a waiver block waives, so its scan
// passes.
package main

import (
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha3"
)

func main() {
	hmac.New(sha256.New, make([]byte, 32))
	sha3.SumSHAKE128(nil, 32)
	md5.Sum(nil) //fipsy:waive non-security a cache key, not a security use
	sha1.Sum(nil)
}
