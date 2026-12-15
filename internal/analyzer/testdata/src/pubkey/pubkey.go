// Package pubkey calls RSA, ECDSA, Ed25519, and ECDH with known and unknown
// arguments, in a program without cryptocustomrand=1.
package pubkey

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"io"
)

const bits = 3072

func approved(digest, msg []byte) {
	priv, _ := rsa.GenerateKey(rand.Reader, 2048)
	rsa.GenerateKey(rand.Reader, bits)
	rsa.GenerateMultiPrimeKey(rand.Reader, 2, 4096)
	rsa.SignPKCS1v15(nil, priv, crypto.SHA256, digest)
	rsa.VerifyPKCS1v15(&priv.PublicKey, crypto.SHA384, digest, msg)
	rsa.SignPSS(rand.Reader, priv, crypto.SHA256, digest, nil)
	rsa.SignPSS(rand.Reader, priv, crypto.SHA256, digest, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
	rsa.SignPSS(rand.Reader, priv, crypto.SHA256, digest, &rsa.PSSOptions{SaltLength: 32})
	opts := &rsa.PSSOptions{SaltLength: 48, Hash: crypto.SHA384}
	rsa.SignPSS(rand.Reader, priv, crypto.SHA256, digest, opts)
	rsa.VerifyPSS(&priv.PublicKey, crypto.SHA512, digest, msg, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
	rsa.VerifyPSS(&priv.PublicKey, crypto.SHA512, digest, msg, &rsa.PSSOptions{SaltLength: 64})
	rsa.EncryptOAEP(sha256.New(), rand.Reader, &priv.PublicKey, msg, nil)
	h := crypto.SHA256.New()
	rsa.DecryptOAEP(h, nil, priv, msg, nil)
	rsa.EncryptOAEPWithOptions(rand.Reader, &priv.PublicKey, msg, &rsa.OAEPOptions{Hash: crypto.SHA256, MGFHash: crypto.SHA512})
	priv.Sign(rand.Reader, digest, crypto.SHA256)
	priv.Sign(rand.Reader, digest, &rsa.PSSOptions{Hash: crypto.SHA256})
	priv.Decrypt(nil, msg, &rsa.OAEPOptions{Hash: crypto.SHA256})
	pub := priv.Public().(*rsa.PublicKey)
	rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest, msg)
	exprPub := (*rsa.PrivateKey).Public(priv).(*rsa.PublicKey)
	rsa.VerifyPKCS1v15(exprPub, crypto.SHA256, digest, msg)

	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ecdsa.SignASN1(rand.Reader, ek, digest)
	ek.Sign(rand.Reader, digest, crypto.SHA256)
	ek.Sign(nil, digest, crypto.SHA384)
	ek.Sign(rand.Reader, digest, nil)

	_, edk, _ := ed25519.GenerateKey(rand.Reader)
	ed25519.GenerateKey(nil)
	edk.Sign(nil, msg, crypto.Hash(0))
	edk.Sign(nil, digest, &ed25519.Options{Hash: crypto.SHA512, Context: "ph"})
	edk.Sign(nil, msg, &ed25519.Options{})
	ed25519.VerifyWithOptions(nil, msg, digest, &ed25519.Options{Context: ""})

	ecdh.P256().GenerateKey(rand.Reader)
}

// Without cryptocustomrand=1, Go ignores the reader for key generation and
// ECDSA signing.
func ignoredReader(r io.Reader, digest []byte) {
	rsa.GenerateKey(bytes.NewReader(nil), 2048)
	k, _ := ecdsa.GenerateKey(elliptic.P384(), r)
	ecdsa.SignASN1(r, k, digest)
	ecdh.P384().GenerateKey(r)
}

func notAllowed(digest, msg []byte, r io.Reader) {
	priv, _ := rsa.GenerateKey(rand.Reader, 2048)
	pub := &priv.PublicKey
	rsa.GenerateKey(rand.Reader, 1024)                                                                             // want `crypto/rsa.GenerateKey with bits: 1024 \(not-allowed\): RSA keys shorter than 2048 bits or with an odd bit length`
	rsa.GenerateKey(rand.Reader, 2049)                                                                             // want `with bits: 2049 \(not-allowed\)`
	rsa.GenerateMultiPrimeKey(rand.Reader, 3, 3072)                                                                // want `crypto/rsa.GenerateMultiPrimeKey with primes: 3 \(outside-module\): RSA keys with other than two primes`
	rsa.SignPKCS1v15(nil, priv, crypto.SHA1, digest)                                                               // want `crypto/rsa.SignPKCS1v15 with hash: crypto.SHA1 \(not-allowed\): RSA signatures and OAEP with a hash other than SHA-2 or SHA-3`
	rsa.SignPKCS1v15(nil, priv, crypto.Hash(0), digest)                                                            // want `with hash: crypto.Hash\(0\) \(not-allowed\)`
	rsa.VerifyPKCS1v15(pub, crypto.MD5, digest, msg)                                                               // want `crypto/rsa.VerifyPKCS1v15 with hash: crypto.MD5 \(not-allowed\)`
	rsa.SignPSS(rand.Reader, priv, crypto.SHA256, digest, &rsa.PSSOptions{SaltLength: 64})                         // want `crypto/rsa.SignPSS with salt length: 64 \(not-allowed\): RSA-PSS salts longer than the hash output`
	rsa.SignPSS(rand.Reader, priv, crypto.SHA256, digest, &rsa.PSSOptions{Hash: crypto.SHA1})                      // want `with opts.Hash: crypto.SHA1 \(not-allowed\)`
	rsa.SignPSS(r, priv, crypto.SHA256, digest, nil)                                                               // want `crypto/rsa.SignPSS with random: r \(unknown\): Keys and signatures need randomness`
	rsa.SignPSS(bytes.NewReader(nil), priv, crypto.SHA256, digest, nil)                                            // want `with random: bytes.NewReader\(nil\) \(not-allowed\): Keys and signatures need randomness from the module's DRBG`
	rsa.VerifyPSS(pub, crypto.SHA256, digest, msg, &rsa.PSSOptions{SaltLength: 33})                                // want `crypto/rsa.VerifyPSS with salt length: 33 \(not-allowed\)`
	rsa.EncryptOAEP(sha256.New(), nil, pub, msg, nil)                                                              // want `crypto/rsa.EncryptOAEP with random: nil \(not-allowed\)`
	rsa.EncryptOAEPWithOptions(rand.Reader, pub, msg, &rsa.OAEPOptions{Hash: crypto.SHA256, MGFHash: crypto.SHA1}) // want `with MGF hash: crypto.SHA1 \(not-allowed\)`
	rsa.EncryptOAEPWithOptions(rand.Reader, pub, msg, &rsa.OAEPOptions{})                                          // want `with hash: crypto.Hash\(0\) \(not-allowed\)`
	rsa.EncryptPKCS1v15(rand.Reader, pub, msg)                                                                     // want `crypto/rsa.EncryptPKCS1v15 \(not-allowed\): PKCS #1 v1.5 encryption isn't an approved scheme`
	rsa.DecryptPKCS1v15(nil, priv, msg)                                                                            // want `crypto/rsa.DecryptPKCS1v15 \(not-allowed\)`
	rsa.DecryptPKCS1v15SessionKey(nil, priv, msg, nil)                                                             // want `crypto/rsa.DecryptPKCS1v15SessionKey \(not-allowed\)`
	priv.Decrypt(nil, msg, nil)                                                                                    // want `\(\*crypto/rsa.PrivateKey\).Decrypt with opts: nil \(not-allowed\): PKCS #1 v1.5`
	priv.Decrypt(nil, msg, &rsa.PKCS1v15DecryptOptions{})                                                          // want `Decrypt with opts: &rsa.PKCS1v15DecryptOptions{} \(not-allowed\)`
	priv.Sign(nil, digest, crypto.SHA1)                                                                            // want `\(\*crypto/rsa.PrivateKey\).Sign with hash: crypto.SHA1 \(not-allowed\)`
	priv.Sign(bytes.NewReader(nil), digest, &rsa.PSSOptions{Hash: crypto.SHA256})                                  // want `Sign with random: bytes.NewReader\(nil\) \(not-allowed\)`
	priv.Sign(rand.Reader, digest, &rsa.PSSOptions{})                                                              // want `Sign with hash: crypto.Hash\(0\) \(not-allowed\)`
	(*rsa.PrivateKey).Sign(priv, nil, digest, crypto.MD5)                                                          // want `Sign with hash: crypto.MD5 \(not-allowed\)`
	// A hash another rule reports isn't reported again.
	rsa.EncryptOAEP(sha1.New(), rand.Reader, pub, msg, nil) // want `crypto/sha1.New \(outside-module\)`

	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ek.Sign(nil, digest, crypto.SHA1)        // want `\(\*crypto/ecdsa.PrivateKey\).Sign with hash: crypto.SHA1 \(not-allowed\): ECDSA signatures with a hash other than SHA-2 or SHA-3`
	ek.Sign(rand.Reader, digest, crypto.MD5) // want `Sign with hash: crypto.MD5 \(not-allowed\)`

	_, edk, _ := ed25519.GenerateKey(bytes.NewReader(make([]byte, 32)))                                 // want `crypto/ed25519.GenerateKey with random: bytes.NewReader\(make\(\[\]byte, 32\)\) \(not-allowed\)`
	edk.Sign(nil, msg, &ed25519.Options{Context: "ctx"})                                                // want `\(crypto/ed25519.PrivateKey\).Sign with context: "ctx" \(not-allowed\): Ed25519ctx`
	ed25519.VerifyWithOptions(nil, msg, digest, &ed25519.Options{Hash: crypto.Hash(0), Context: "ctx"}) // want `crypto/ed25519.VerifyWithOptions with context: "ctx" \(not-allowed\)`
	ed25519.GenerateKey(r)                                                                              // want `crypto/ed25519.GenerateKey with random: r \(unknown\)`
}

func unknown(key *rsa.PrivateKey, der []byte, n int, h crypto.Hash, opts crypto.SignerOpts, edOpts *ed25519.Options, ctx string, digest, msg []byte) {
	rsa.GenerateKey(rand.Reader, n)                   // want `crypto/rsa.GenerateKey with bits: n \(unknown\): A value that decides whether this RSA operation is allowed`
	rsa.GenerateMultiPrimeKey(rand.Reader, n, 2048)   // want `crypto/rsa.GenerateMultiPrimeKey with primes: n \(unknown\)`
	rsa.SignPKCS1v15(nil, key, crypto.SHA256, digest) // want `crypto/rsa.SignPKCS1v15 with key: key \(unknown\)`
	parsed, _ := x509.ParsePKCS1PrivateKey(der)
	rsa.SignPKCS1v15(nil, parsed, h, digest) // want `with key: parsed from crypto/x509.ParsePKCS1PrivateKey, hash: h \(unknown\)`
	pub, _ := x509.ParsePKIXPublicKey(der)
	rsa.EncryptOAEP(sha256.New(), rand.Reader, pub.(*rsa.PublicKey), msg, nil) // want `with key: pub.\(\*rsa.PublicKey\) from crypto/x509.ParsePKIXPublicKey \(unknown\)`
	priv, _ := rsa.GenerateKey(rand.Reader, 2048)
	rsa.SignPSS(rand.Reader, priv, h, digest, &rsa.PSSOptions{SaltLength: 30})            // want `crypto/rsa.SignPSS with hash: h, salt length: 30 \(unknown\)`
	rsa.SignPSS(rand.Reader, priv, crypto.SHA256, digest, &rsa.PSSOptions{SaltLength: n}) // want `with salt length: n \(unknown\)`
	pssOpts := &rsa.PSSOptions{}
	pssOpts.Hash = crypto.SHA1
	rsa.SignPSS(rand.Reader, priv, crypto.SHA256, digest, pssOpts) // want `with opts: pssOpts \(unknown\)`
	rsa.VerifyPSS(&priv.PublicKey, h, digest, msg, nil)            // want `crypto/rsa.VerifyPSS with hash: h, salt length: automatic \(unknown\)`
	rsa.EncryptOAEP(crypto.SHA256.New(), rand.Reader, &priv.PublicKey, msg, nil)
	// A hash another rule reports isn't reported again.
	rsa.DecryptOAEP(h.New(), nil, priv, msg, nil) // want `\(crypto.Hash\).New with h \(unknown\)`
	priv.Sign(rand.Reader, digest, opts)          // want `\(\*crypto/rsa.PrivateKey\).Sign with opts: opts \(unknown\)`
	priv.Decrypt(nil, msg, nil)                   // want `opts: nil \(not-allowed\)`
	sign := rsa.SignPSS                           // want `crypto/rsa.SignPSS with arguments: function value \(unknown\): A value that decides` `crypto/rsa.SignPSS with arguments: function value \(unknown\): Keys and signatures`
	_ = sign

	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ek.Sign(rand.Reader, digest, opts) // want `\(\*crypto/ecdsa.PrivateKey\).Sign with opts: opts \(unknown\): The signer options aren't known statically`
	ek.Sign(rand.Reader, digest, h)    // want `Sign with hash: h \(unknown\)`

	_, edk, _ := ed25519.GenerateKey(nil)
	edk.Sign(nil, msg, opts) // want `\(crypto/ed25519.PrivateKey\).Sign with opts: opts \(unknown\): The options aren't known statically`
	edk.Sign(nil, msg, h)
	ed25519.VerifyWithOptions(nil, msg, digest, edOpts)                                  // want `crypto/ed25519.VerifyWithOptions with opts: edOpts \(unknown\)`
	ed25519.VerifyWithOptions(nil, msg, digest, &ed25519.Options{Context: ctx})          // want `with context: ctx \(unknown\)`
	ed25519.VerifyWithOptions(nil, msg, digest, &ed25519.Options{Hash: h, Context: "c"}) // want `with hash: h \(unknown\)`

	ecdh.X25519().GenerateKey(nil) // want `crypto/ecdh.X25519 \(outside-module\)`

	// Verification takes an automatic salt length from the signature.
	rsa.VerifyPSS(&priv.PublicKey, crypto.SHA256, digest, msg, nil)                      // want `crypto/rsa.VerifyPSS with salt length: automatic \(unknown\)`
	rsa.VerifyPSS(&priv.PublicKey, crypto.SHA256, digest, msg, &rsa.PSSOptions{Hash: h}) // want `with salt length: automatic \(unknown\)`
}

// A generated key that may have changed since has an unknown size.
func changedKeys(loaded *rsa.PrivateKey, digest []byte) {
	written, _ := rsa.GenerateKey(rand.Reader, 2048)
	written.PublicKey = loaded.PublicKey
	rsa.SignPKCS1v15(nil, written, crypto.SHA256, digest) // want `crypto/rsa.SignPKCS1v15 with key: written \(unknown\)`

	replaced, _ := rsa.GenerateKey(rand.Reader, 2048)
	*replaced = *loaded
	rsa.SignPKCS1v15(nil, replaced, crypto.SHA256, digest) // want `with key: replaced \(unknown\)`

	aliased, _ := rsa.GenerateKey(rand.Reader, 2048)
	alias := aliased
	alias.N = loaded.N
	rsa.SignPKCS1v15(nil, aliased, crypto.SHA256, digest) // want `with key: aliased \(unknown\)`

	field, _ := rsa.GenerateKey(rand.Reader, 2048)
	pub := &field.PublicKey
	pub.E = 3
	rsa.VerifyPKCS1v15(&field.PublicKey, crypto.SHA256, digest, nil) // want `crypto/rsa.VerifyPKCS1v15 with key: &field.PublicKey \(unknown\)`

	escaped, _ := rsa.GenerateKey(rand.Reader, 2048)
	get := escaped.Public
	get().(*rsa.PublicKey).E = 3
	rsa.SignPKCS1v15(nil, escaped, crypto.SHA256, digest) // want `with key: escaped \(unknown\)`

	closure, _ := rsa.GenerateKey(rand.Reader, 2048)
	getKey := func() *rsa.PrivateKey { return closure }
	getKey().E = 3
	rsa.SignPKCS1v15(nil, closure, crypto.SHA256, digest) // want `with key: closure \(unknown\)`

	passed, _ := rsa.GenerateKey(rand.Reader, 2048)
	change(passed)
	rsa.SignPKCS1v15(nil, passed, crypto.SHA256, digest) // want `with key: passed \(unknown\)`

	// Functions that only read the key, its methods, copies, and returns
	// keep it.
	kept, _ := rsa.GenerateKey(rand.Reader, 2048)
	kept.Precompute()
	copied := kept
	_, _ = x509.MarshalPKCS8PrivateKey(copied)
	rsa.SignPKCS1v15(nil, kept, crypto.SHA256, digest)
	rsa.SignPKCS1v15(nil, copied, crypto.SHA256, digest)
}

func change(k *rsa.PrivateKey) { k.E = 3 }

// Returning a key from the function that declares it keeps the key.
func generated(digest []byte) *rsa.PrivateKey {
	priv, _ := rsa.GenerateKey(rand.Reader, 2048)
	rsa.SignPKCS1v15(nil, priv, crypto.SHA256, digest)
	return priv
}

// So does returning one from a function literal that declares it.
var generate = func(digest []byte) *rsa.PrivateKey {
	priv, _ := rsa.GenerateKey(rand.Reader, 2048)
	rsa.SignPKCS1v15(nil, priv, crypto.SHA256, digest)
	return priv
}

// A reader from a call with several results is the first result.
func readerResults() {
	r, _ := readerAndError()
	ed25519.GenerateKey(r) // want `crypto/ed25519.GenerateKey with random: r \(unknown\)`
	b, _ := bufferAndError()
	ed25519.GenerateKey(b) // want `crypto/ed25519.GenerateKey with random: b \(not-allowed\)`
}

func readerAndError() (io.Reader, error)     { return rand.Reader, nil }
func bufferAndError() (*bytes.Buffer, error) { return new(bytes.Buffer), nil }
