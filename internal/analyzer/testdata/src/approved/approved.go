// Package approved uses approved services: SHA-2 and SHA-3 digests, and HMAC.
// The fixture puts every class in fail_on, so each use gets a diagnostic.
package approved

import (
	"crypto"
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"hash"
	"hash/fnv"
)

func digests(b []byte) {
	sha256.Sum256(b)     // want `crypto/sha256.Sum256 \(approved\): SHA-2 `
	sha256.New224()      // want `crypto/sha256.New224 \(approved\): SHA-2 `
	sha512.Sum512_256(b) // want `crypto/sha512.Sum512_256 \(approved\): SHA-2 `
	h := sha3.New256()   // want `crypto/sha3.New256 \(approved\): SHA-3 `
	h.Write(b)           // want `\(\*crypto/sha3.SHA3\).Write \(approved\): SHA-3 `
	h.Sum(nil)           // want `\(\*crypto/sha3.SHA3\).Sum \(approved\): SHA-3 `
	// Marshaling a hash's state isn't the Message Digest service.
	h.MarshalBinary() // want `\(\*crypto/sha3.SHA3\).MarshalBinary \(unassessed\)`
	// SHAKE is the Extendable Output service, not in the table yet.
	sha3.SumSHAKE256(b, 64) // want `crypto/sha3.SumSHAKE256 \(unassessed\)`
	// A digest function has no deciding argument, so its value is approved.
	newHash := sha512.New // want `crypto/sha512.New \(approved\): SHA-2 `
	_ = newHash
	// (crypto.Hash).New returns the implementation registered last.
	crypto.SHA256.New() // want `\(crypto.Hash\).New with crypto.SHA256 \(unassessed\)`
}

func macs(key []byte) {
	hmac.New(sha256.New, make([]byte, 32))            // want `crypto/hmac.New \(approved\): HMAC ` `crypto/sha256.New \(approved\)`
	hmac.New(sha512.New384, []byte("a key of 14 by")) // want `crypto/hmac.New \(approved\)` `crypto/sha512.New384 \(approved\)`
	// A check that doesn't pass isn't approved.
	hmac.New(sha256.New, key)              // want `crypto/hmac.New with key: key \(unknown\)` `crypto/sha256.New \(approved\)`
	hmac.New(sha256.New, make([]byte, 10)) // want `crypto/hmac.New with key: 10 bytes \(not-allowed\)` `crypto/sha256.New \(approved\)`
	// The hash's own finding covers the HMAC, which isn't approved.
	hmac.New(md5.New, make([]byte, 32)) // want `crypto/hmac.New \(unassessed\)` `crypto/md5.New \(outside-module\)`
	// The hash comes from the registry, which fipsy can't vouch for.
	hmac.New(crypto.SHA256.New, make([]byte, 32)) // want `crypto/hmac.New \(unassessed\)` `\(crypto.Hash\).New with crypto.SHA256 \(unassessed\)`
	newMAC := hmac.New                            // want `crypto/hmac.New with arguments: function value \(unknown\)`
	_ = newMAC
}

// key's pointer method can shorten it, so a call of one takes the key's
// address, and its length isn't known.
type key []byte

func (k *key) shorten() { *k = (*k)[:10] }

// newHash's pointer method can replace the constructor.
type newHash func() hash.Hash

func (h *newHash) swap() { *h = fnv.New128 }

func methods() {
	k := key(make([]byte, 32))
	k.shorten()
	hmac.New(sha256.New, k)    // want `crypto/hmac.New with key: k \(unknown\)` `crypto/sha256.New \(approved\)`
	var h newHash = sha256.New // want `crypto/sha256.New \(approved\)`
	h.swap()
	hmac.New(h, make([]byte, 32)) // want `crypto/hmac.New with hash: h \(unknown\)`
	k2 := key(make([]byte, 32))
	shorten := k2.shorten
	shorten()
	hmac.New(sha256.New, k2) // want `crypto/hmac.New with key: k2 \(unknown\)` `crypto/sha256.New \(approved\)`
}
