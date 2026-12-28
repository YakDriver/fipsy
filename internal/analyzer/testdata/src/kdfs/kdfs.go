// Package kdfs calls HMAC, HKDF, and PBKDF2 with known and unknown
// arguments.
package kdfs

import (
	"crypto"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/md5"
	"crypto/pbkdf2"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"hash"
	"hash/fnv"
)

const keySize = 32

func approved(password string) {
	var key [32]byte
	hmac.New(sha256.New, key[:])
	hmac.New(sha512.New384, make([]byte, keySize))
	hmac.New(crypto.SHA256.New, make([]byte, 16))
	hmac.New(func() hash.Hash { return sha3.New256() }, key[:16])
	secret := make([]byte, 32)
	hkdf.Key(sha256.New, secret, nil, "info", 32)
	hkdf.Extract(sha512.New, secret, nil)
	hkdf.Expand(sha256.New, secret[:14], "info", 32)
	salt := make([]byte, 16)
	iter := 4096
	pbkdf2.Key(sha256.New, password, salt, iter, 32)
	h := sha256.New
	hmac.New(h, key[:])
}

func notAllowed(password string) {
	hmac.New(sha256.New, make([]byte, 10))                       // want `crypto/hmac.New with key: 10 bytes \(not-allowed\): HMAC keys shorter than 112 bits`
	hmac.New(sha256.New, []byte("short"))                        // want `with key: 5 bytes \(not-allowed\)` `with key: \[\]byte\("short"\), a constant \(unknown\)`
	hmac.New(sha256.New, nil)                                    // want `with key: 0 bytes \(not-allowed\)`
	hmac.New(fnv.New128, make([]byte, 32))                       // want `crypto/hmac.New with hash: fnv.New128 \(not-allowed\): HMAC with a hash other than SHA-2 or SHA-3`
	hkdf.Key(sha256.New, make([]byte, 13), nil, "", 32)          // want `crypto/hkdf.Key with secret: 13 bytes \(not-allowed\): HKDF secrets shorter than 112 bits`
	hkdf.Expand(sha256.New, []byte{1, 2, 3}, "", 32)             // want `crypto/hkdf.Expand with pseudorandom key: 3 bytes \(not-allowed\)` `with pseudorandom key: \[\]byte\{…\}, a constant \(unknown\)`
	hkdf.Extract(fnv.New128, make([]byte, 32), nil)              // want `crypto/hkdf.Extract with hash: fnv.New128 \(not-allowed\): HKDF with a hash`
	pbkdf2.Key(sha256.New, password, make([]byte, 8), 4096, 32)  // want `crypto/pbkdf2.Key with salt: 8 bytes \(not-allowed\): PBKDF2 salts shorter than 128 bits`
	pbkdf2.Key(sha256.New, password, make([]byte, 16), 1, 32)    // want `crypto/pbkdf2.Key with iterations: 1 \(not-allowed\): PBKDF2 with fewer than 1,000 iterations`
	pbkdf2.Key(sha256.New, password, make([]byte, 16), 4096, 10) // want `crypto/pbkdf2.Key with key length: 10 \(not-allowed\): PBKDF2 derived keys`
	pbkdf2.Key(fnv.New128, password, make([]byte, 16), 4096, 32) // want `crypto/pbkdf2.Key with hash: fnv.New128 \(not-allowed\)`
	pbkdf2.Key(sha256.New, password, make([]byte, 4), 10, 32)    // want `with salt: 4 bytes \(not-allowed\)` `with iterations: 10 \(not-allowed\)`
}

// A hash another rule reports isn't reported again.
func reported(key []byte) {
	hmac.New(md5.New, key)         // want `crypto/md5.New \(outside-module\)`
	hmac.New(crypto.SHA1.New, key) // want `\(crypto.Hash\).New with crypto.SHA1 \(outside-module\)`
}

func unknown(key []byte, h func() hash.Hash, iter int, password string) {
	hmac.New(sha256.New, key)     // want `crypto/hmac.New with key: key \(unknown\): A value that decides whether this HMAC is allowed`
	hmac.New(h, make([]byte, 32)) // want `crypto/hmac.New with hash: h \(unknown\)`
	hmac.New(h, key)              // want `with hash: h, key: key \(unknown\)`
	k := make([]byte, 32)
	k = key
	hmac.New(sha256.New, k)                         // want `with key: k \(unknown\)`
	hkdf.Key(sha256.New, key, nil, "", 32)          // want `crypto/hkdf.Key with secret: key \(unknown\)`
	pbkdf2.Key(sha256.New, password, key, iter, 32) // want `crypto/pbkdf2.Key with salt: key, iterations: iter \(unknown\)`
	// A known violation is reported even when other values are unknown.
	pbkdf2.Key(sha256.New, password, key, 1, 32) // want `with iterations: 1 \(not-allowed\)`
	n := 0
	n++
	hmac.New(sha256.New, make([]byte, n)) // want `with key: make\(\[\]byte, n\) \(unknown\)`
	// Writes through parentheses count.
	a := 32
	(a) = 1
	hmac.New(sha256.New, make([]byte, a)) // want `with key: make\(\[\]byte, a\) \(unknown\)`
	b := 32
	(b)++
	hmac.New(sha256.New, make([]byte, b)) // want `with key: make\(\[\]byte, b\) \(unknown\)`
	c := 32
	set(&(c))
	hmac.New(sha256.New, make([]byte, c)) // want `with key: make\(\[\]byte, c\) \(unknown\)`
	// A package path without a dot isn't the standard library, so a local
	// constructor is unknown, not a non-approved hash.
	hmac.New(newHash, make([]byte, 32)) // want `with hash: newHash \(unknown\)`
	// A function value's arguments aren't known.
	newHMAC := hmac.New // want `crypto/hmac.New with arguments: function value \(unknown\)`
	newHMAC(sha256.New, nil)
	derive := pbkdf2.Key[hash.Hash] // want `crypto/pbkdf2.Key with arguments: function value \(unknown\)`
	derive(sha256.New, password, nil, 1, 1)
}

func set(*int) {}

// Keys from a hash's Sum have the digest's length, and generic functions
// are checked when instantiated.
func digests(password string, x []byte) {
	sum := sha256.Sum256(x)
	hmac.New(sha256.New, sum[:])
	short := sha256.Sum224(x)
	hmac.New(sha256.New, short[:10])                                       // want `with key: 10 bytes \(not-allowed\)`
	pbkdf2.Key[hash.Hash](sha256.New, password, make([]byte, 8), 4096, 32) // want `crypto/pbkdf2.Key with salt: 8 bytes \(not-allowed\)`
}

// Conversions keep their element counts. A []rune has as many elements as
// the string has runes, not bytes.
func conversions(rs []rune) {
	hmac.New(sha256.New, make([]byte, len([]rune("世界世界世"))))    // want `with key: 5 bytes \(not-allowed\)`
	hmac.New(sha256.New, make([]byte, len("世界世界世")))            // 15 bytes
	hmac.New(sha256.New, make([]byte, len([]rune(string(rs))))) // want `with key: make\(\[\]byte, len\(\[\]rune\(string\(rs\)\)\)\) \(unknown\)`
	type key []byte
	hmac.New(sha256.New, []byte(key(make([]byte, 32))))
	hmac.New(sha256.New, []byte(key("short"))) // want `with key: 5 bytes \(not-allowed\)` `a constant \(unknown\)`
}

func newHash() hash.Hash { return sha256.New() }
