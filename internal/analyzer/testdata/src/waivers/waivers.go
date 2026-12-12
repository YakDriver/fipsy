// Package waivers waives uses with //fipsy:waive comments, and has waivers
// that fipsy rejects.
package waivers

import (
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
)

// Waived uses get no diagnostic. The analyzer's result still has them.
func waived(b []byte) {
	md5.Sum(b) //fipsy:waive non-security Content-MD5 header that the API requires
	//fipsy:waive protocol RFC 6455 WebSocket handshake
	sha1.Sum(b)
	// A waiver covers every use on its line.
	hmac.New(sha1.New, b) //fipsy:waive legacy verifying signatures made before the migration
	//fipsy:waive accepted-risk tracked in SEC-123
	md5.New().Sum(nil)
}

// A waiver applies to one line only.
func notWaived(b []byte) {
	//fipsy:waive non-security cache key
	md5.Sum(b)
	sha1.Sum(b) // want `crypto/sha1.Sum \(outside-module\)`
}

// Waiver comments that can't be read are in TestParseWaiver: a // want
// comment after one would read as its text.
func problems(b []byte) {
	//fipsy:waive cosmetic reasons // want `"cosmetic" isn't a waiver category`
	md5.Sum(b) // want `crypto/md5.Sum \(outside-module\)`
	//fipsy:waive non-security nothing here to waive // want `The waiver matches no use`
	sha256.Sum256(b)

	//fipsy:waive non-security a blank line ends it // want `The waiver matches no use`

	md5.Sum(b) // want `crypto/md5.Sum \(outside-module\)`
	// Not the directive: a space after //, or a longer word.
	// fipsy:waive non-security spaced
	md5.Sum(b) // want `crypto/md5.Sum \(outside-module\)`
	//fipsy:waiver non-security longer
	md5.Sum(b) // want `crypto/md5.Sum \(outside-module\)`
}
