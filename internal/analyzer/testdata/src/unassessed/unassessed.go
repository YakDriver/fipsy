// Package unassessed uses cryptography that no rule flags and that isn't an
// approved service, with unassessed in fail_on, so each use gets a
// diagnostic.
package unassessed

import (
	"crypto"
	"crypto/cipher"
	"crypto/fips140"
	"crypto/hmac"
	"crypto/md5"
	"crypto/mldsa"
	"crypto/sha3"
	"crypto/x509"

	xsha3 "golang.org/x/crypto/sha3"
)

func uses(b []byte, aead cipher.AEAD) {
	// An output shorter than CAVP tested breaks no rule.
	sha3.SumSHAKE128(b, 1)     // want `crypto/sha3.SumSHAKE128 \(unassessed\): No rule flags this use, but fipsy has no basis`
	crypto.SHA256.New()        // want `\(crypto.Hash\).New with crypto.SHA256 \(unassessed\)`
	newXOF := sha3.SumSHAKE256 // want `crypto/sha3.SumSHAKE256 \(unassessed\)`
	_ = newXOF
	x509.ParseCertificate(b) // want `crypto/x509.ParseCertificate \(unassessed\)`
	hmac.Equal(b, b)         // want `crypto/hmac.Equal \(unassessed\)`
	// x/crypto/sha3 forwards to crypto/sha3 at this version.
	xsha3.New256() // want `x/crypto/sha3.New256 \(unassessed\)`
	// mldsa-unavailable covers only v1.0.0 and v1.0.1, and a zero parameter
	// set isn't one ML-DSA key generation covers.
	mldsa.GenerateKey(mldsa.Parameters{}) // want `crypto/mldsa.GenerateKey \(unassessed\)`
	// A use that a rule covers isn't unassessed too.
	md5.Sum(b) // want `crypto/md5.Sum \(outside-module\)`
	// crypto/fips140's mode isn't cryptography, but running code without
	// its enforcement is a use.
	_ = fips140.Enabled() && fips140.Enforced() && fips140.Version() != ""
	fips140.WithoutEnforcement(func() {}) // want `crypto/fips140.WithoutEnforcement \(unassessed\)`
	// A call through an interface that no rule flags isn't a use.
	_ = aead.Overhead()
	// A waiver can waive an unassessed use.
	//fipsy:waive non-security a cache key
	sha3.SumSHAKE128(b, 1)
}
