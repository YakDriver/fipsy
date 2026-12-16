// Package approvedhash is in programs that keep the standard library's
// registration for SHA-256, SHA3-256, and SHA-512, but not for SHA-384:
// one of them registers its own. (crypto.Hash).New returns the module's
// SHA-2 or SHA-3 only for a hash the programs keep.
// The fixture puts every class in fail_on, so each use gets a diagnostic.
package approvedhash

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
)

func digests(h crypto.Hash) {
	crypto.SHA256.New()          // want `\(crypto.Hash\).New with crypto.SHA256 \(approved\): SHA-2 or SHA-3 from \(crypto.Hash\).New`
	crypto.SHA3_256.New()        // want `\(crypto.Hash\).New with crypto.SHA3_256 \(approved\)`
	newHash := crypto.SHA512.New // want `\(crypto.Hash\).New with crypto.SHA512 \(approved\)`
	_ = newHash
	crypto.SHA384.New() // want `\(crypto.Hash\).New with crypto.SHA384 \(unassessed\)`
	crypto.MD5.New()    // want `\(crypto.Hash\).New with crypto.MD5 \(outside-module\)`
	h.New()             // want `\(crypto.Hash\).New with h \(unknown\)`
}

func constructors() {
	hmac.New(crypto.SHA256.New, make([]byte, 32))                         // want `crypto/hmac.New \(approved\): HMAC ` `\(crypto.Hash\).New with crypto.SHA256 \(approved\)`
	hkdf.Key(crypto.SHA3_256.New, make([]byte, 16), nil, "", 32)          // want `crypto/hkdf.Key \(approved\): HKDF ` `\(crypto.Hash\).New with crypto.SHA3_256 \(approved\)`
	pbkdf2.Key(crypto.SHA512.New, "password", make([]byte, 16), 1000, 32) // want `crypto/pbkdf2.Key \(approved\): PBKDF2 ` `\(crypto.Hash\).New with crypto.SHA512 \(approved\)`
	// Another implementation may be registered for SHA-384.
	hmac.New(crypto.SHA384.New, make([]byte, 32)) // want `crypto/hmac.New \(unassessed\)` `\(crypto.Hash\).New with crypto.SHA384 \(unassessed\)`
}

func signatures(msg []byte) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader) // want `crypto/ecdsa.GenerateKey \(approved\)` `crypto/elliptic.P256 \(unassessed\)`
	h := crypto.SHA256.New()                                // want `\(crypto.Hash\).New with crypto.SHA256 \(approved\)`
	h.Write(msg)
	// The digest is from the module's SHA-256.
	ecdsa.SignASN1(rand.Reader, k, h.Sum(nil)) // want `crypto/ecdsa.SignASN1 \(approved\)`
	h384 := crypto.SHA384.New()                // want `\(crypto.Hash\).New with crypto.SHA384 \(unassessed\)`
	h384.Write(msg)
	ecdsa.SignASN1(rand.Reader, k, h384.Sum(nil)) // want `crypto/ecdsa.SignASN1 \(unassessed\)`
}
