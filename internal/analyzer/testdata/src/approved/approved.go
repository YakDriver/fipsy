// Package approved uses approved services: SHA-2 and SHA-3 digests, HMAC,
// HKDF, PBKDF2, ML-KEM, AES modes, and key generation.
// The fixture puts every class in fail_on, so each use gets a diagnostic.
package approved

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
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
	unused, _ := cipher.NewGCM(block) // want `crypto/cipher.NewGCM \(unknown\)`
	_ = unused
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
