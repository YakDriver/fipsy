// Package stdlib uses standard library cryptography, inside and outside the
// module.
package stdlib

import (
	"crypto/aes"
	"crypto/des"
	"crypto/dsa"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/hpke"
	"crypto/md5"
	"crypto/rand"
	"crypto/rc4"
	"crypto/sha1"
	"crypto/sha256"
	"io"
)

func outside(key []byte, r io.Reader) {
	des.NewCipher(key)           // want `crypto/des.NewCipher \(outside-module\): DES`
	des.NewTripleDESCipher(key)  // want `crypto/des.NewTripleDESCipher \(outside-module\)`
	dsa.GenerateKey(nil, r)      // want `crypto/dsa.GenerateKey \(outside-module\): DSA`
	md5.Sum(key)                 // want `crypto/md5.Sum \(outside-module\): MD5`
	rc4.NewCipher(key)           // want `crypto/rc4.NewCipher \(outside-module\): RC4`
	sha1.Sum(key)                // want `crypto/sha1.Sum \(outside-module\): SHA-1`
	ecdh.X25519().GenerateKey(r) // want `crypto/ecdh.X25519 \(outside-module\): X25519`
	hpke.ChaCha20Poly1305()      // want `crypto/hpke.ChaCha20Poly1305 \(outside-module\): ChaCha20-Poly1305`
	rand.Prime(r, 1024)          // want `crypto/rand.Prime \(outside-module\)`
	hmac.New(sha1.New, key)      // want `crypto/sha1.New \(outside-module\): SHA-1`
	c, _ := rc4.NewCipher(key)   // want `crypto/rc4.NewCipher`
	c.XORKeyStream(key, key)     // want `\(\*crypto/rc4.Cipher\).XORKeyStream \(outside-module\)`
	f := md5.New                 // want `crypto/md5.New \(outside-module\)`
	_ = f
}

// Approved uses are not findings here.
func inside(key []byte, r io.Reader) {
	aes.NewCipher(key)
	sha256.Sum256(key)
	hmac.New(sha256.New, make([]byte, 32))
	ecdh.P256().GenerateKey(r)
	hpke.AES128GCM()
	rand.Read(key)
}
