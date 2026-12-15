// Command fail has a finding of each kind: an unknown HMAC key, MD5 that an
// expired waiver block matches, a waived SHA-1 whose reason has Markdown and
// HTML in it, a waiver comment and a waiver block that match no use. It has
// approved and unassessed uses too, and a dependency with a reachable, an
// unreachable, and a guarded use.
package main

import (
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha3"
	"os"

	"example.com/dep"
)

func main() {
	key := []byte(os.Getenv("KEY"))
	hmac.New(sha256.New, key)
	md5.Sum(nil)
	sha1.Sum(nil) //fipsy:waive protocol the *peer* needs SHA-1 | <b>see</b> [ticket](https://example.com) `x`
	//fipsy:waive non-security nothing to waive here
	_ = len(key)
	sha256.Sum256(nil)
	sha3.SumSHAKE128(nil, 32)
	dep.Checksum(key)
	dep.Legacy(key)
}
