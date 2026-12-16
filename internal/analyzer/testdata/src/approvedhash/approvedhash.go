// Package approvedhash is in programs that keep crypto/rand.Reader and the
// standard library's registration for SHA-256, SHA3-256, and SHA-512, but
// not for SHA-384: one of them registers its own. (crypto.Hash).New returns
// the module's SHA-2 or SHA-3 only for a hash the programs keep.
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
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"io"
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

func pss(msg, sig []byte, r io.Reader, opts *rsa.PSSOptions) {
	priv, _ := rsa.GenerateKey(rand.Reader, 2048) // want `crypto/rsa.GenerateKey \(approved\)`
	digest := sha256.Sum256(msg)                  // want `crypto/sha256.Sum256 \(approved\)`
	// A salt as long as the hash, the only length CAVP tested.
	rsa.SignPSS(rand.Reader, priv, crypto.SHA256, digest[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}) // want `crypto/rsa.SignPSS \(approved\): RSA signature generation and verification`
	rsa.SignPSS(rand.Reader, priv, crypto.SHA256, digest[:], &rsa.PSSOptions{SaltLength: 32})                          // want `crypto/rsa.SignPSS \(approved\)`
	rsa.VerifyPSS(&priv.PublicKey, crypto.SHA256, digest[:], sig, &rsa.PSSOptions{SaltLength: 32})                     // want `crypto/rsa.VerifyPSS \(approved\)`
	priv.Sign(rand.Reader, digest[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA256})   // want `\(\*crypto/rsa.PrivateKey\).Sign \(approved\)`
	// An automatic salt length, also nil options, depends on FIPS 140-3
	// mode when signing, and accepts any salt when verifying.
	rsa.SignPSS(rand.Reader, priv, crypto.SHA256, digest[:], nil)                    // want `crypto/rsa.SignPSS \(unassessed\)`
	rsa.SignPSS(rand.Reader, priv, crypto.SHA256, digest[:], &rsa.PSSOptions{})      // want `crypto/rsa.SignPSS \(unassessed\)`
	rsa.VerifyPSS(&priv.PublicKey, crypto.SHA256, digest[:], sig, &rsa.PSSOptions{}) // want `crypto/rsa.VerifyPSS with salt length: automatic \(unknown\)`
	// A shorter salt is allowed, but CAVP didn't test it.
	rsa.SignPSS(rand.Reader, priv, crypto.SHA256, digest[:], &rsa.PSSOptions{SaltLength: 20}) // want `crypto/rsa.SignPSS \(unassessed\)`
	// SHA-384 may be another implementation, and CAVP didn't test SHA-3
	// with PSS. opts.Hash overrides the hash.
	d384 := sha512.Sum384(msg)                                                                                   // want `crypto/sha512.Sum384 \(approved\)`
	rsa.SignPSS(rand.Reader, priv, crypto.SHA384, d384[:], &rsa.PSSOptions{SaltLength: 48})                      // want `crypto/rsa.SignPSS \(unassessed\)`
	rsa.SignPSS(rand.Reader, priv, crypto.SHA256, d384[:], &rsa.PSSOptions{SaltLength: 48, Hash: crypto.SHA384}) // want `crypto/rsa.SignPSS \(unassessed\)`
	d3 := sha3.Sum256(msg)                                                                                       // want `crypto/sha3.Sum256 \(approved\)`
	rsa.SignPSS(rand.Reader, priv, crypto.SHA3_256, d3[:], &rsa.PSSOptions{SaltLength: 32})                      // want `crypto/rsa.SignPSS \(unassessed\)`
	// The salt comes from the caller's source, and options fipsy can't
	// read may set anything.
	rsa.SignPSS(r, priv, crypto.SHA256, digest[:], &rsa.PSSOptions{SaltLength: 32}) // want `crypto/rsa.SignPSS with random: r \(unknown\)`
	rsa.SignPSS(rand.Reader, priv, crypto.SHA256, digest[:], opts)                  // want `crypto/rsa.SignPSS with opts: opts \(unknown\)`
	// A key fipsy can't trace.
	other := &rsa.PrivateKey{}
	rsa.SignPSS(rand.Reader, other, crypto.SHA256, digest[:], &rsa.PSSOptions{SaltLength: 32}) // want `crypto/rsa.SignPSS with key: other \(unknown\)`
}

func deterministic(msg []byte, h crypto.Hash) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader) // want `crypto/ecdsa.GenerateKey \(approved\)` `crypto/elliptic.P256 \(unassessed\)`
	sum := sha256.Sum256(msg)                               // want `crypto/sha256.Sum256 \(approved\)`
	d3 := sha3.Sum256(msg)                                  // want `crypto/sha3.Sum256 \(approved\)`
	// A nil source signs deterministically, with the options' hash.
	k.Sign(nil, sum[:], crypto.SHA256)  // want `\(\*crypto/ecdsa.PrivateKey\).Sign \(approved\): ECDSA signature generation and verification`
	k.Sign(nil, d3[:], crypto.SHA3_256) // want `\(\*crypto/ecdsa.PrivateKey\).Sign \(approved\)`
	d384 := sha512.Sum384(msg)          // want `crypto/sha512.Sum384 \(approved\)`
	h512 := crypto.SHA512.New()         // want `\(crypto.Hash\).New with crypto.SHA512 \(approved\)`
	h512.Write(msg)
	k.Sign(nil, h512.Sum(nil), crypto.SHA512) // want `\(\*crypto/ecdsa.PrivateKey\).Sign \(approved\)`
	k.Sign(nil, d384[:], crypto.SHA384)       // want `\(\*crypto/ecdsa.PrivateKey\).Sign \(unassessed\)`
	// The options have to name the hash that made the digest, even one of
	// the same length.
	k.Sign(nil, d3[:], crypto.SHA256)   // want `\(\*crypto/ecdsa.PrivateKey\).Sign \(unassessed\)`
	d512 := sha512.Sum512(msg)          // want `crypto/sha512.Sum512 \(approved\)`
	k.Sign(nil, d512[:], crypto.SHA256) // want `\(\*crypto/ecdsa.PrivateKey\).Sign \(unassessed\)`
	k.Sign(nil, sum[:], h)              // want `\(\*crypto/ecdsa.PrivateKey\).Sign with hash: h \(unknown\)`
	// A digest fipsy can't trace.
	k.Sign(nil, msg, crypto.SHA256) // want `\(\*crypto/ecdsa.PrivateKey\).Sign \(unassessed\)`
	// A hash that's replaced, or that something else could replace, may
	// not be the one its constructor made.
	replaced := sha3.New256()         // want `crypto/sha3.New256 \(approved\)`
	*replaced = *sha3.New512()        // want `crypto/sha3.New512 \(approved\)`
	replaced.Write(msg)               // want `\(\*crypto/sha3.SHA3\).Write \(approved\)`
	d := replaced.Sum(nil)            // want `\(\*crypto/sha3.SHA3\).Sum \(approved\)`
	k.Sign(nil, d, crypto.SHA3_256)   // want `\(\*crypto/ecdsa.PrivateKey\).Sign \(unassessed\)`
	ecdsa.SignASN1(rand.Reader, k, d) // want `crypto/ecdsa.SignASN1 \(unassessed\)`
	passed := sha3.New256()           // want `crypto/sha3.New256 \(approved\)`
	replace(passed)
	k.Sign(nil, passed.Sum(nil), crypto.SHA3_256) // want `\(\*crypto/ecdsa.PrivateKey\).Sign \(unassessed\)` `\(\*crypto/sha3.SHA3\).Sum \(approved\)`
	kept := sha3.New256()                         // want `crypto/sha3.New256 \(approved\)`
	kept.Write(msg)                               // want `\(\*crypto/sha3.SHA3\).Write \(approved\)`
	k.Sign(nil, kept.Sum(nil), crypto.SHA3_256)   // want `\(\*crypto/ecdsa.PrivateKey\).Sign \(approved\)` `\(\*crypto/sha3.SHA3\).Sum \(approved\)`
}

func replace(h *sha3.SHA3) {
	*h = *sha3.New512() // want `crypto/sha3.New512 \(approved\)`
}
