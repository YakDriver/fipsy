// Package unassessed uses cryptography that no rule flags, with
// unassessed in fail_on, so each use gets a diagnostic.
package unassessed

import (
	"crypto"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/md5"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/x509"

	"golang.org/x/crypto/sha3"
)

func uses(b []byte, aead cipher.AEAD) {
	sha256.Sum256(b)      // want `crypto/sha256.Sum256 \(unassessed\): No rule flags this use, but fipsy has no basis`
	crypto.SHA256.New()   // want `\(crypto.Hash\).New with crypto.SHA256 \(unassessed\)`
	newHash := sha256.New // want `crypto/sha256.New \(unassessed\)`
	_ = newHash
	// The HMAC checks pass, and nothing says HMAC-SHA-256 is approved yet.
	hmac.New(sha256.New, make([]byte, 32)) // want `crypto/hmac.New \(unassessed\)` `crypto/sha256.New \(unassessed\)`
	x509.ParseCertificate(b)               // want `crypto/x509.ParseCertificate \(unassessed\)`
	// x/crypto/sha3 forwards to crypto/sha3 at this version.
	sha3.New256() // want `x/crypto/sha3.New256 \(unassessed\)`
	// mldsa-unavailable covers only v1.0.0 and v1.0.1.
	mldsa.GenerateKey(mldsa.MLDSA65()) // want `crypto/mldsa.GenerateKey \(unassessed\)` `crypto/mldsa.MLDSA65 \(unassessed\)`
	// A use that a rule covers isn't unassessed too.
	md5.Sum(b) // want `crypto/md5.Sum \(outside-module\)`
	// A call through an interface that no rule flags isn't a use.
	_ = aead.Overhead()
	// A waiver can waive an unassessed use.
	//fipsy:waive non-security a cache key
	sha256.Sum256(b)
}
