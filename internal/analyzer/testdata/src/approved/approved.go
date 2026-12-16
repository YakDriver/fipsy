// Package approved uses approved services: SHA-2 and SHA-3 digests, HMAC,
// SHAKE and cSHAKE, HKDF, PBKDF2, ML-KEM, AES modes, key generation,
// signatures, and ECDH.
// The fixture puts every class in fail_on, so each use gets a diagnostic.
package approved

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/md5"
	"crypto/mlkem"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"hash"
	"hash/fnv"

	"golang.org/x/crypto/ssh"

	. "xoflen"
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
	// SHAKE is the Extendable Output service.
	sha3.SumSHAKE256(b, 64) // want `crypto/sha3.SumSHAKE256 \(approved\): SHAKE128, SHAKE256, cSHAKE128, and cSHAKE256`
	// A digest function has no deciding argument, so its value is approved.
	newHash := sha512.New // want `crypto/sha512.New \(approved\): SHA-2 `
	_ = newHash
	// (crypto.Hash).New returns the implementation registered last, and
	// nothing shows what the programs that link the fixture register.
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

func kdfs(secret []byte) {
	hkdf.Key(sha256.New, make([]byte, 16), nil, "", 32)       // want `crypto/hkdf.Key \(approved\): HKDF ` `crypto/sha256.New \(approved\)`
	prk, _ := hkdf.Extract(sha512.New, make([]byte, 32), nil) // want `crypto/hkdf.Extract \(approved\): HKDF ` `crypto/sha512.New \(approved\)`
	_ = prk
	hkdf.Expand(sha3.New256, make([]byte, 32), "", 32)             // want `crypto/hkdf.Expand \(approved\): HKDF ` `crypto/sha3.New256 \(approved\)`
	pbkdf2.Key(sha256.New, "password", make([]byte, 16), 1000, 32) // want `crypto/pbkdf2.Key \(approved\): PBKDF2 ` `crypto/sha256.New \(approved\)`
	// A check that doesn't pass isn't approved.
	hkdf.Key(sha256.New, secret, nil, "", 32)                     // want `crypto/hkdf.Key with secret: secret \(unknown\)` `crypto/sha256.New \(approved\)`
	pbkdf2.Key(sha256.New, "password", make([]byte, 8), 1000, 32) // want `crypto/pbkdf2.Key with salt: 8 bytes \(not-allowed\)` `crypto/sha256.New \(approved\)`
	hkdf.Key(md5.New, make([]byte, 16), nil, "", 32)              // want `crypto/hkdf.Key \(unassessed\)` `crypto/md5.New \(outside-module\)`
}

func kems(seed, encoded, ciphertext []byte) {
	dk, _ := mlkem.GenerateKey768() // want `crypto/mlkem.GenerateKey768 \(approved\): ML-KEM`
	// The key the module generated reaches its encapsulation key, but
	// fipsy doesn't trace a decapsulation key to its origin.
	ek := dk.EncapsulationKey() // want `\(\*crypto/mlkem.DecapsulationKey768\).EncapsulationKey \(unassessed\)`
	key, ct := ek.Encapsulate() // want `\(\*crypto/mlkem.EncapsulationKey768\).Encapsulate \(approved\): ML-KEM`
	dk.Decapsulate(ct)          // want `\(\*crypto/mlkem.DecapsulationKey768\).Decapsulate \(approved\): ML-KEM`
	_ = key
	// A key from the caller's seed isn't the Key Generation service, which
	// has no inputs. Decapsulating with it is the Decap service.
	dk1024, _ := mlkem.NewDecapsulationKey1024(seed)    // want `crypto/mlkem.NewDecapsulationKey1024 \(unassessed\)`
	dk1024.Decapsulate(ciphertext)                      // want `\(\*crypto/mlkem.DecapsulationKey1024\).Decapsulate \(approved\): ML-KEM`
	ek1024, _ := mlkem.NewEncapsulationKey1024(encoded) // want `crypto/mlkem.NewEncapsulationKey1024 \(approved\): ML-KEM`
	ek1024.Encapsulate()                                // want `\(\*crypto/mlkem.EncapsulationKey1024\).Encapsulate \(approved\): ML-KEM`
	// Encoding a key isn't a service.
	dk.Bytes() // want `\(\*crypto/mlkem.DecapsulationKey768\).Bytes \(unassessed\)`
}

func modes(key, iv, nonce, sealed []byte, b cipher.Block) {
	block, _ := aes.NewCipher(key)      // want `crypto/aes.NewCipher \(unassessed\)`
	cipher.NewCBCEncrypter(block, iv)   // want `crypto/cipher.NewCBCEncrypter \(approved\): AES-CBC`
	cipher.NewCBCDecrypter(block, iv)   // want `crypto/cipher.NewCBCDecrypter \(approved\): AES-CBC`
	cipher.NewCTR(block, iv)            // want `crypto/cipher.NewCTR \(approved\): AES-CBC`
	cipher.NewGCMWithRandomNonce(block) // want `crypto/cipher.NewGCMWithRandomNonce \(approved\): AES-CBC`
	open, _ := cipher.NewGCM(block)     // want `crypto/cipher.NewGCM \(approved\): AES-CBC`
	open.Open(nil, nonce, sealed, nil)
	// Parentheses don't change the AEAD, and the blank identifier doesn't
	// use it.
	paren, _ := (cipher.NewGCM(block)) // want `crypto/cipher.NewGCM \(approved\)`
	_ = paren
	paren.Open(nil, nonce, sealed, nil)
	// A block fipsy can't trace to aes.NewCipher.
	cipher.NewCTR(b, iv)            // want `crypto/cipher.NewCTR with block: b \(unknown\)`
	cipher.NewGCMWithRandomNonce(b) // want `crypto/cipher.NewGCMWithRandomNonce \(unassessed\)`
	// DES has its own finding.
	d, _ := des.NewCipher(key)    // want `crypto/des.NewCipher \(outside-module\)`
	cipher.NewCBCEncrypter(d, iv) // want `crypto/cipher.NewCBCEncrypter \(unassessed\)`
	// GCM that encrypts with the caller's nonces, that nothing uses, that
	// leaves fipsy's view, or whose nonce size isn't the default.
	seal, _ := cipher.NewGCM(block) // want `crypto/cipher.NewGCM \(not-allowed\)`
	seal.Seal(nil, nonce, nil, nil)
	_, _ = cipher.NewGCM(block)       // want `crypto/cipher.NewGCM \(unassessed\)`
	cipher.NewGCM(block)              // want `crypto/cipher.NewGCM \(unassessed\)`
	unused, _ := cipher.NewGCM(block) // want `crypto/cipher.NewGCM \(unassessed\)`
	_ = unused
	passed, _ := cipher.NewGCM(block) // want `crypto/cipher.NewGCM \(unknown\)`
	_ = []cipher.AEAD{passed}
	sized, _ := cipher.NewGCMWithNonceSize(block, 16) // want `crypto/cipher.NewGCMWithNonceSize \(unassessed\)`
	sized.Open(nil, nonce, sealed, nil)
}

func keygen(bits int, c elliptic.Curve, seed []byte) {
	rsa.GenerateKey(rand.Reader, 2048)              // want `crypto/rsa.GenerateKey \(approved\): RSA key generation`
	rsa.GenerateKey(rand.Reader, 4096)              // want `crypto/rsa.GenerateKey \(approved\)`
	rsa.GenerateMultiPrimeKey(rand.Reader, 2, 3072) // want `crypto/rsa.GenerateMultiPrimeKey \(approved\)`
	// With cryptocustomrand off, Go ignores the caller's source and uses
	// the module's DRBG.
	rsa.GenerateKey(bytes.NewReader(seed), 2048) // want `crypto/rsa.GenerateKey \(approved\)`
	// A size CAVP didn't test breaks no rule, but it isn't approved.
	rsa.GenerateKey(rand.Reader, 2560)              // want `crypto/rsa.GenerateKey \(unassessed\)`
	rsa.GenerateKey(rand.Reader, 1024)              // want `crypto/rsa.GenerateKey with bits: 1024 \(not-allowed\)`
	rsa.GenerateKey(rand.Reader, bits)              // want `crypto/rsa.GenerateKey with bits: bits \(unknown\)`
	rsa.GenerateMultiPrimeKey(rand.Reader, 3, 3072) // want `crypto/rsa.GenerateMultiPrimeKey with primes: 3 \(outside-module\)`

	ecdsa.GenerateKey(elliptic.P256(), rand.Reader) // want `crypto/ecdsa.GenerateKey \(approved\): ECDSA key generation` `crypto/elliptic.P256 \(unassessed\)`
	p384 := elliptic.P384()                         // want `crypto/elliptic.P384 \(unassessed\)`
	ecdsa.GenerateKey(p384, rand.Reader)            // want `crypto/ecdsa.GenerateKey \(approved\)`
	// A curve fipsy can't trace.
	ecdsa.GenerateKey(c, rand.Reader) // want `crypto/ecdsa.GenerateKey \(unassessed\)`

	// A nil source is the module's DRBG.
	ed25519.GenerateKey(nil) // want `crypto/ed25519.GenerateKey \(approved\): EdDSA key generation`
	// Ed25519 always reads the caller's source, and crypto/rand.Reader is a
	// variable any code can replace, as replaceReader does.
	ed25519.GenerateKey(rand.Reader)           // want `crypto/ed25519.GenerateKey \(unassessed\)`
	ed25519.GenerateKey(bytes.NewReader(seed)) // want `crypto/ed25519.GenerateKey with random: bytes.NewReader\(seed\) \(not-allowed\)`
}

func replaceReader() {
	rand.Reader = bytes.NewReader(make([]byte, 64))
	ed25519.GenerateKey(rand.Reader) // want `crypto/ed25519.GenerateKey \(unassessed\)`
}

func signatures(msg, digest, sig, seed []byte, parsed *rsa.PrivateKey, c elliptic.Curve, pub ed25519.PublicKey, edk ed25519.PrivateKey) {
	priv, _ := rsa.GenerateKey(rand.Reader, 3072)                                  // want `crypto/rsa.GenerateKey \(approved\)`
	rsa.SignPKCS1v15(nil, priv, crypto.SHA256, digest)                             // want `crypto/rsa.SignPKCS1v15 \(approved\): RSA signature generation and verification`
	rsa.VerifyPKCS1v15(&priv.PublicKey, crypto.SHA512, digest, sig)                // want `crypto/rsa.VerifyPKCS1v15 \(approved\)`
	rsa.VerifyPKCS1v15(priv.Public().(*rsa.PublicKey), crypto.SHA224, digest, sig) // want `crypto/rsa.VerifyPKCS1v15 \(approved\)` `\(\*crypto/rsa.PrivateKey\).Public \(unassessed\)`
	priv.Sign(rand.Reader, digest, crypto.SHA384)                                  // want `\(\*crypto/rsa.PrivateKey\).Sign \(approved\)`
	// Hashes CAVP didn't test with RSA signatures break no rule, but they
	// aren't approved.
	rsa.SignPKCS1v15(nil, priv, crypto.SHA3_256, digest)   // want `crypto/rsa.SignPKCS1v15 \(unassessed\)`
	rsa.SignPKCS1v15(nil, priv, crypto.SHA512_256, digest) // want `crypto/rsa.SignPKCS1v15 \(unassessed\)`
	// PSS hashes with (crypto.Hash).New, which returns the implementation
	// registered last, and nothing shows what the programs register.
	rsa.VerifyPSS(&priv.PublicKey, crypto.SHA256, digest, sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}) // want `crypto/rsa.VerifyPSS \(unassessed\)`
	// A key of a size CAVP didn't test, or one fipsy can't trace.
	untested, _ := rsa.GenerateKey(rand.Reader, 2560)           // want `crypto/rsa.GenerateKey \(unassessed\)`
	rsa.SignPKCS1v15(nil, untested, crypto.SHA256, digest)      // want `crypto/rsa.SignPKCS1v15 \(unassessed\)`
	multi, _ := rsa.GenerateMultiPrimeKey(rand.Reader, 2, 2048) // want `crypto/rsa.GenerateMultiPrimeKey \(approved\)`
	rsa.SignPKCS1v15(nil, multi, crypto.SHA256, digest)         // want `crypto/rsa.SignPKCS1v15 \(approved\)`
	rsa.SignPKCS1v15(nil, parsed, crypto.SHA256, digest)        // want `crypto/rsa.SignPKCS1v15 with key: parsed \(unknown\)`

	ek, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader) // want `crypto/ecdsa.GenerateKey \(approved\)` `crypto/elliptic.P384 \(unassessed\)`
	sum := sha256.Sum256(msg)                                // want `crypto/sha256.Sum256 \(approved\)`
	ecdsa.SignASN1(rand.Reader, ek, sum[:])                  // want `crypto/ecdsa.SignASN1 \(approved\): ECDSA signature generation and verification`
	ecdsa.VerifyASN1(&ek.PublicKey, sum[:], sig)             // want `crypto/ecdsa.VerifyASN1 \(approved\)`
	h := sha3.New256()                                       // want `crypto/sha3.New256 \(approved\)`
	h.Write(msg)                                             // want `\(\*crypto/sha3.SHA3\).Write \(approved\)`
	d := h.Sum(nil)                                          // want `\(\*crypto/sha3.SHA3\).Sum \(approved\)`
	ek.Sign(bytes.NewReader(seed), d, crypto.SHA3_256)       // want `\(\*crypto/ecdsa.PrivateKey\).Sign \(approved\)`
	// Any code can set crypto/rand.Reader to nil, which makes the
	// signature deterministic.
	ek.Sign(rand.Reader, d, crypto.SHA3_256) // want `\(\*crypto/ecdsa.PrivateKey\).Sign \(unassessed\)`
	ecdsa.Sign(rand.Reader, ek, d)           // want `crypto/ecdsa.Sign \(approved\)`
	// A deterministic signature hashes with (crypto.Hash).New, as for PSS.
	ek.Sign(nil, d, crypto.SHA256) // want `\(\*crypto/ecdsa.PrivateKey\).Sign \(unassessed\)`
	// A digest fipsy can't trace, part of one, one after a prefix, or one
	// that's changed.
	ecdsa.SignASN1(rand.Reader, ek, digest)     // want `crypto/ecdsa.SignASN1 \(unassessed\)`
	part := sha512.Sum512(msg)                  // want `crypto/sha512.Sum512 \(approved\)`
	ecdsa.SignASN1(rand.Reader, ek, part[:32])  // want `crypto/ecdsa.SignASN1 \(unassessed\)`
	ecdsa.SignASN1(rand.Reader, ek, h.Sum(msg)) // want `crypto/ecdsa.SignASN1 \(unassessed\)` `\(\*crypto/sha3.SHA3\).Sum \(approved\)`
	changed := sha256.Sum256(msg)               // want `crypto/sha256.Sum256 \(approved\)`
	changed[0] ^= 1
	ecdsa.SignASN1(rand.Reader, ek, changed[:]) // want `crypto/ecdsa.SignASN1 \(unassessed\)`
	// A key on a curve fipsy can't trace, or whose curve is changed.
	other, _ := ecdsa.GenerateKey(c, rand.Reader)               // want `crypto/ecdsa.GenerateKey \(unassessed\)`
	ecdsa.VerifyASN1(&other.PublicKey, sum[:], sig)             // want `crypto/ecdsa.VerifyASN1 \(unassessed\)`
	moved, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader) // want `crypto/ecdsa.GenerateKey \(approved\)` `crypto/elliptic.P256 \(unassessed\)`
	moved.Curve = c
	ecdsa.VerifyASN1(&moved.PublicKey, sum[:], sig) // want `crypto/ecdsa.VerifyASN1 \(unassessed\)`

	ed25519.Sign(edk, msg)                                                      // want `crypto/ed25519.Sign \(approved\): EdDSA signature generation and verification`
	ed25519.Verify(pub, msg, sig)                                               // want `crypto/ed25519.Verify \(approved\)`
	edk.Sign(nil, msg, crypto.Hash(0))                                          // want `\(crypto/ed25519.PrivateKey\).Sign \(approved\)`
	edk.Sign(nil, digest, crypto.SHA512)                                        // want `\(crypto/ed25519.PrivateKey\).Sign \(approved\)`
	edk.Sign(nil, digest, &ed25519.Options{Hash: crypto.SHA512, Context: "ph"}) // want `\(crypto/ed25519.PrivateKey\).Sign \(approved\)`
	ed25519.VerifyWithOptions(pub, msg, sig, &ed25519.Options{})                // want `crypto/ed25519.VerifyWithOptions \(approved\)`
	// Ed25519ctx, and a hash Sign rejects.
	edk.Sign(nil, msg, &ed25519.Options{Context: "ctx"}) // want `\(crypto/ed25519.PrivateKey\).Sign with context: "ctx" \(not-allowed\)`
	edk.Sign(nil, msg, crypto.SHA256)                    // want `\(crypto/ed25519.PrivateKey\).Sign \(unassessed\)`
	// Nil options panic.
	edk.Sign(nil, msg, nil) // want `\(crypto/ed25519.PrivateKey\).Sign \(unassessed\)`
	var none *ed25519.Options = nil
	ed25519.VerifyWithOptions(pub, msg, sig, none) // want `crypto/ed25519.VerifyWithOptions \(unassessed\)`
}

// signed returns the public half of a key it signs with.
func signed(msg []byte) crypto.PublicKey {
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader) // want `crypto/ecdsa.GenerateKey \(approved\)` `crypto/elliptic.P256 \(unassessed\)`
	sum := sha256.Sum256(msg)                                // want `crypto/sha256.Sum256 \(approved\)`
	ecdsa.SignASN1(rand.Reader, ek, sum[:])                  // want `crypto/ecdsa.SignASN1 \(approved\)`
	return ek.Public()                                       // want `\(\*crypto/ecdsa.PrivateKey\).Public \(unassessed\)`
}

// verifier returns public keys with a function that verifies with them.
// The caller can replace a key, such as with a parsed one, before calling
// the function.
func verifier(digest, sig []byte) (*rsa.PublicKey, *ecdsa.PublicKey, func()) {
	priv, _ := rsa.GenerateKey(rand.Reader, 2048)            // want `crypto/rsa.GenerateKey \(approved\)`
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader) // want `crypto/ecdsa.GenerateKey \(approved\)` `crypto/elliptic.P256 \(unassessed\)`
	pub, epub := &priv.PublicKey, &ek.PublicKey
	sum := sha256.Sum256(digest) // want `crypto/sha256.Sum256 \(approved\)`
	return pub, epub, func() {
		rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest, sig) // want `crypto/rsa.VerifyPKCS1v15 with key: pub \(unknown\)`
		ecdsa.VerifyASN1(epub, sum[:], sig)                 // want `crypto/ecdsa.VerifyASN1 \(unassessed\)`
	}
}

// kept passes keys to functions that keep them, so code can change them
// later, and returns keys from a function literal, whose caller can change
// them and call it again.
func kept(digest, sig []byte) func() (*rsa.PublicKey, *ecdsa.PublicKey) {
	priv, _ := rsa.GenerateKey(rand.Reader, 2048)                   // want `crypto/rsa.GenerateKey \(approved\)`
	ssh.NewPublicKey(&priv.PublicKey)                               // want `golang.org/x/crypto/ssh.NewPublicKey \(unassessed\)`
	rsa.VerifyPKCS1v15(&priv.PublicKey, crypto.SHA256, digest, sig) // want `crypto/rsa.VerifyPKCS1v15 with key: &priv.PublicKey \(unknown\)`

	key, _ := rsa.GenerateKey(rand.Reader, 2048)             // want `crypto/rsa.GenerateKey \(approved\)`
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader) // want `crypto/ecdsa.GenerateKey \(approved\)` `crypto/elliptic.P256 \(unassessed\)`
	sum := sha256.Sum256(digest)                             // want `crypto/sha256.Sum256 \(approved\)`
	return func() (*rsa.PublicKey, *ecdsa.PublicKey) {
		pub, epub := &key.PublicKey, &ek.PublicKey
		rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest, sig) // want `crypto/rsa.VerifyPKCS1v15 with key: pub \(unknown\)`
		ecdsa.VerifyASN1(epub, sum[:], sig)                 // want `crypto/ecdsa.VerifyASN1 \(unassessed\)`
		return pub, epub
	}
}

// named returns keys through named results and a bare return, with a
// function that verifies with them.
func named(digest, sig []byte) (pub *rsa.PublicKey, epub *ecdsa.PublicKey, verify func()) {
	priv, _ := rsa.GenerateKey(rand.Reader, 2048)            // want `crypto/rsa.GenerateKey \(approved\)`
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader) // want `crypto/ecdsa.GenerateKey \(approved\)` `crypto/elliptic.P256 \(unassessed\)`
	sum := sha256.Sum256(digest)                             // want `crypto/sha256.Sum256 \(approved\)`
	pub, epub = &priv.PublicKey, &ek.PublicKey
	verify = func() {
		rsa.VerifyPKCS1v15(&priv.PublicKey, crypto.SHA256, digest, sig) // want `crypto/rsa.VerifyPKCS1v15 with key: &priv.PublicKey \(unknown\)`
		ecdsa.VerifyASN1(&ek.PublicKey, sum[:], sig)                    // want `crypto/ecdsa.VerifyASN1 \(unassessed\)`
	}
	return
}

func agreement(peer *ecdh.PublicKey, curve ecdh.Curve, raw, seed []byte) {
	priv, _ := ecdh.P256().GenerateKey(rand.Reader) // want `\(crypto/ecdh.Curve\).GenerateKey \(approved\): ECDH key generation and shared secret computation` `crypto/ecdh.P256 \(unassessed\)`
	priv.ECDH(peer)                                 // want `\(\*crypto/ecdh.PrivateKey\).ECDH \(approved\)`
	// With cryptocustomrand off, Go ignores the caller's source.
	p521 := ecdh.P521()                                 // want `crypto/ecdh.P521 \(unassessed\)`
	other, _ := p521.GenerateKey(bytes.NewReader(seed)) // want `\(crypto/ecdh.Curve\).GenerateKey \(approved\)`
	other.ECDH(other.PublicKey())                       // want `\(\*crypto/ecdh.PrivateKey\).ECDH \(approved\)` `\(\*crypto/ecdh.PrivateKey\).PublicKey \(unassessed\)`
	// A curve fipsy can't trace, X25519, and a loaded key. A call through
	// ecdh.Curve is a use only when it's approved.
	untraced, _ := curve.GenerateKey(rand.Reader)
	untraced.ECDH(peer)                            // want `\(\*crypto/ecdh.PrivateKey\).ECDH \(unassessed\)`
	x, _ := ecdh.X25519().GenerateKey(rand.Reader) // want `crypto/ecdh.X25519 \(outside-module\)`
	x.ECDH(peer)                                   // want `\(\*crypto/ecdh.PrivateKey\).ECDH \(unassessed\)`
	loaded, _ := ecdh.P384().NewPrivateKey(raw)    // want `crypto/ecdh.P384 \(unassessed\)`
	loaded.ECDH(peer)                              // want `\(\*crypto/ecdh.PrivateKey\).ECDH \(unassessed\)`
	// A key passed to a function that can keep it.
	kept, _ := ecdh.P256().GenerateKey(rand.Reader) // want `\(crypto/ecdh.Curve\).GenerateKey \(approved\)` `crypto/ecdh.P256 \(unassessed\)`
	keep(kept)
	kept.ECDH(peer) // want `\(\*crypto/ecdh.PrivateKey\).ECDH \(unassessed\)`
}

func keep(*ecdh.PrivateKey) {}

// forms calls key generation as a method expression and the shared secret
// through parentheses, neither of which lets the key escape.
func forms(peer *ecdh.PublicKey, digest []byte) {
	priv, _ := ecdh.Curve.GenerateKey(ecdh.P384(), rand.Reader) // want `\(crypto/ecdh.Curve\).GenerateKey \(approved\)` `crypto/ecdh.P384 \(unassessed\)`
	priv.ECDH(peer)                                             // want `\(\*crypto/ecdh.PrivateKey\).ECDH \(approved\)`
	(priv.ECDH)(peer)                                           // want `\(\*crypto/ecdh.PrivateKey\).ECDH \(approved\)`
	key, _ := rsa.GenerateKey(rand.Reader, 2048)                // want `crypto/rsa.GenerateKey \(approved\)`
	(key.Sign)(nil, digest, crypto.SHA256)                      // want `\(\*crypto/rsa.PrivateKey\).Sign \(approved\)`
	rsa.SignPKCS1v15(nil, key, crypto.SHA256, digest)           // want `crypto/rsa.SignPKCS1v15 \(approved\)`
}

// shared returns a key with a method value that computes a shared secret
// with it. The caller can replace the key, such as with one from
// NewPrivateKey, before calling the method value.
func shared(peer *ecdh.PublicKey) (*ecdh.PrivateKey, func(*ecdh.PublicKey) ([]byte, error)) {
	key, _ := ecdh.P256().GenerateKey(rand.Reader) // want `\(crypto/ecdh.Curve\).GenerateKey \(approved\)` `crypto/ecdh.P256 \(unassessed\)`
	key.ECDH(peer)                                 // want `\(\*crypto/ecdh.PrivateKey\).ECDH \(unassessed\)`
	return key, key.ECDH                           // want `\(\*crypto/ecdh.PrivateKey\).ECDH \(unassessed\)`
}

// xofs uses SHAKE and cSHAKE. A constructor, Write, and Reset don't choose
// the output length, so only the sums and Read can be approved.
func xofs(b []byte, n int, other *sha3.SHAKE) {
	sha3.SumSHAKE128(b, 2)    // want `crypto/sha3.SumSHAKE128 \(approved\)`
	sha3.SumSHAKE256(b, 8192) // want `crypto/sha3.SumSHAKE256 \(approved\)`
	// Lengths CAVP didn't test, or one fipsy can't resolve.
	sha3.SumSHAKE128(b, 1)    // want `crypto/sha3.SumSHAKE128 \(unassessed\)`
	sha3.SumSHAKE256(b, 8193) // want `crypto/sha3.SumSHAKE256 \(unassessed\)`
	sha3.SumSHAKE256(b, n)    // want `crypto/sha3.SumSHAKE256 \(unassessed\)`

	h := sha3.NewCSHAKE256([]byte("fn"), []byte("custom")) // want `crypto/sha3.NewCSHAKE256 \(unassessed\)`
	h.Write(b)                                             // want `\(\*crypto/sha3.SHAKE\).Write \(unassessed\)`
	out := make([]byte, 64)
	h.Read(out) // want `\(\*crypto/sha3.SHAKE\).Read \(approved\)`
	// The total of several Reads, a Read in a loop, a state that's copied,
	// a SHAKE that escapes, or one fipsy can't trace.
	twice := sha3.NewSHAKE128()  // want `crypto/sha3.NewSHAKE128 \(unassessed\)`
	twice.Read(out)              // want `\(\*crypto/sha3.SHAKE\).Read \(unassessed\)`
	twice.Read(out)              // want `\(\*crypto/sha3.SHAKE\).Read \(unassessed\)`
	looped := sha3.NewSHAKE128() // want `crypto/sha3.NewSHAKE128 \(unassessed\)`
	for range 2 {
		looped.Read(out) // want `\(\*crypto/sha3.SHAKE\).Read \(unassessed\)`
	}
	copied := sha3.NewSHAKE256()  // want `crypto/sha3.NewSHAKE256 \(unassessed\)`
	copied.Read(out)              // want `\(\*crypto/sha3.SHAKE\).Read \(unassessed\)`
	copied.MarshalBinary()        // want `\(\*crypto/sha3.SHAKE\).MarshalBinary \(unassessed\)`
	escaped := sha3.NewSHAKE256() // want `crypto/sha3.NewSHAKE256 \(unassessed\)`
	escaped.Read(out)             // want `\(\*crypto/sha3.SHAKE\).Read \(unassessed\)`
	readMore(escaped)
	other.Read(out) // want `\(\*crypto/sha3.SHAKE\).Read \(unassessed\)`
	// A length CAVP didn't test.
	short := sha3.NewSHAKE256() // want `crypto/sha3.NewSHAKE256 \(unassessed\)`
	short.Read(make([]byte, 1)) // want `\(\*crypto/sha3.SHAKE\).Read \(unassessed\)`
}

// xofRepeats reads one SHAKE more than once from a single Read: in a loop
// whose header declares it, in a closure called twice, and after a goto.
func xofRepeats() {
	out := make([]byte, 8192)
	for h := sha3.NewSHAKE256(); ; { // want `crypto/sha3.NewSHAKE256 \(unassessed\)`
		h.Read(out) // want `\(\*crypto/sha3.SHAKE\).Read \(unassessed\)`
		break
	}
	captured := sha3.NewSHAKE256()        // want `crypto/sha3.NewSHAKE256 \(unassessed\)`
	read := func() { captured.Read(out) } // want `\(\*crypto/sha3.SHAKE\).Read \(unassessed\)`
	read()
	read()
	// A loop that declares a new SHAKE each time reads each once.
	for range 2 {
		fresh := sha3.NewSHAKE256() // want `crypto/sha3.NewSHAKE256 \(unassessed\)`
		fresh.Read(out)             // want `\(\*crypto/sha3.SHAKE\).Read \(approved\)`
	}
}

// xofGoto repeats a Read with a goto.
func xofGoto() {
	out := make([]byte, 8192)
	h := sha3.NewSHAKE256() // want `crypto/sha3.NewSHAKE256 \(unassessed\)`
	n := 0
again:
	h.Read(out) // want `\(\*crypto/sha3.SHAKE\).Read \(unassessed\)`
	if n++; n < 2 {
		goto again
	}
}

// xofLarge has a length past 32 bits, which fits in an int64 on any target.
// On a 32-bit host, fipsy doesn't narrow it to 2.
func xofLarge() {
	var n int64 = 1<<32 + 2
	h := sha3.NewSHAKE128() // want `crypto/sha3.NewSHAKE128 \(unassessed\)`
	h.Read(make([]byte, n)) // want `\(\*crypto/sha3.SHAKE\).Read \(unassessed\)`
}

// xofLengths has lengths of a map and a channel, which make's size doesn't
// set.
func xofLengths(b []byte) {
	sha3.SumSHAKE128(b, len(make(map[string]int, 64))) // want `crypto/sha3.SumSHAKE128 \(unassessed\)`
	sha3.SumSHAKE128(b, len(make(chan byte, 64)))      // want `crypto/sha3.SumSHAKE128 \(unassessed\)`
	sha3.SumSHAKE128(b, len(make([]byte, 64)))         // want `crypto/sha3.SumSHAKE128 \(approved\)`
}

// xofNestedGoto reads once. The goto is in a function literal, so it can't
// repeat the Read.
func xofNestedGoto() {
	h := sha3.NewSHAKE256()  // want `crypto/sha3.NewSHAKE256 \(unassessed\)`
	h.Read(make([]byte, 64)) // want `\(\*crypto/sha3.SHAKE\).Read \(approved\)`
	retry := func() {
		n := 0
	again:
		if n++; n < 2 {
			goto again
		}
	}
	retry()
}

// setLength assigns another package's variable, which a dot import names
// without a selector. Nothing calls it.
func setLength() { OutputLen = 64 }

// xofDotImport sums with that variable, still 1.
func xofDotImport(b []byte) {
	sha3.SumSHAKE128(b, OutputLen) // want `crypto/sha3.SumSHAKE128 \(unassessed\)`
}

// xofSwitch reads a caller's SHAKE in a type switch, then assigns a new one
// to the case variable.
func xofSwitch(x any) {
	switch h := x.(type) {
	case *sha3.SHAKE:
		h.Read(make([]byte, 64)) // want `\(\*crypto/sha3.SHAKE\).Read \(unassessed\)`
		h = sha3.NewSHAKE256()   // want `crypto/sha3.NewSHAKE256 \(unassessed\)`
	}
}

// xofConcurrent resets the SHAKE in a goroutine that can run during the
// Read.
func xofConcurrent() {
	h := sha3.NewSHAKE256()    // want `crypto/sha3.NewSHAKE256 \(unassessed\)`
	go h.Reset()               // want `\(\*crypto/sha3.SHAKE\).Reset \(unassessed\)`
	h.Read(make([]byte, 8192)) // want `\(\*crypto/sha3.SHAKE\).Read \(unassessed\)`
}

// macGeneric makes a key through a type parameter whose types are all
// slices, so its length is known.
func macGeneric[S ~[]byte]() {
	hmac.New(sha256.New, make(S, 10)) // want `crypto/hmac.New with key: 10 bytes \(not-allowed\)` `crypto/sha256.New \(approved\)`
	hmac.New(sha256.New, make(S, 32)) // want `crypto/hmac.New \(approved\)` `crypto/sha256.New \(approved\)`
}

func readMore(s *sha3.SHAKE) { s.Read(make([]byte, 64)) } // want `\(\*crypto/sha3.SHAKE\).Read \(unassessed\)`
