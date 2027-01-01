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
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net"

	xsha3 "golang.org/x/crypto/sha3"
)

func uses(b []byte, aead cipher.AEAD, conn net.Conn, block *pem.Block) {
	// An output shorter than CAVP tested breaks no rule.
	sha3.SumSHAKE128(b, 1)     // want `crypto/sha3.SumSHAKE128 \(unassessed\): No rule flags this use, but fipsy has no basis`
	crypto.SHA256.New()        // want `\(crypto.Hash\).New with crypto.SHA256 \(unassessed\)`
	newXOF := sha3.SumSHAKE256 // want `crypto/sha3.SumSHAKE256 \(unassessed\)`
	_ = newXOF
	x509.ParseCertificate(b) // want `crypto/x509.ParseCertificate \(unassessed\)`
	hmac.Equal(b, b)         // want `crypto/hmac.Equal \(unassessed\)`
	// TLS isn't an approved service, for a reason of its own.
	c := tls.Client(conn, &tls.Config{}) // want `crypto/tls.Client \(unassessed\): crypto/tls isn't part of the module, and TLS isn't one of its approved services`
	c.Handshake()                        // want `\(\*crypto/tls.Conn\).Handshake \(unassessed\): crypto/tls isn't part of the module`
	dial := tls.Dial                     // want `crypto/tls.Dial \(unassessed\): crypto/tls isn't part of the module`
	_ = dial
	// Legacy PEM encryption derives its key with MD5.
	x509.DecryptPEMBlock(block, b)  // want `crypto/x509.DecryptPEMBlock \(outside-module\): Legacy PEM encryption \(RFC 1423\) derives its key from the password with MD5`
	x509.IsEncryptedPEMBlock(block) // want `crypto/x509.IsEncryptedPEMBlock \(unassessed\)`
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
