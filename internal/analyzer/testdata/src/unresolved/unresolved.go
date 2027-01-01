// Package unresolved has a use of each rule for values fipsy can't
// resolve, with some values resolved and some not. Each use is on a line
// that names its case in a comment.
package unresolved

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"hash"
	"io"
)

func cases(key, secret, prk, salt []byte, h func() hash.Hash, iter, bits int, pub *rsa.PublicKey, opts *rsa.PSSOptions, oaep *rsa.OAEPOptions, signer crypto.SignerOpts, decrypter crypto.DecrypterOpts, ec *ecdsa.PrivateKey) {
	hmac.New(sha256.New, key)                               // hmacKey
	hmac.New(h, make([]byte, 32))                           // hmacHash
	hmac.New(h, key)                                        // hmacNone
	hmac.New(h, []byte("0123456789abcdef"))                 // hmacConstantKey
	hmac.New(func() hash.Hash { return sha256.New() }, key) // hmacLiteral
	newMAC := hmac.New                                      // hmacValue
	hkdf.Key(sha256.New, secret, nil, "", 32)               // hkdfSecret
	hkdf.Expand(h, prk, "", 32)                             // hkdfExpand
	pbkdf2.Key(sha256.New, "pw", salt, iter, 32)            // pbkdf2Two

	digest := make([]byte, 32)
	rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest, nil) // rsaKey
	rsa.GenerateKey(rand.Reader, bits)                  // rsaBits
	priv, _ := rsa.GenerateKey(rand.Reader, 3072)
	rsa.VerifyPSS(&priv.PublicKey, crypto.SHA256, digest, nil, opts)       // rsaPSSVerify
	rsa.SignPSS(rand.Reader, priv, crypto.SHA256, digest, opts)            // rsaPSSSign
	rsa.EncryptOAEPWithOptions(rand.Reader, &priv.PublicKey, digest, oaep) // rsaOAEP
	priv.Sign(rand.Reader, digest, opts)                                   // rsaPSSSigner
	priv.Sign(rand.Reader, digest, signer)                                 // rsaSigner
	priv.Decrypt(rand.Reader, digest, decrypter)                           // rsaDecrypter

	ec.Sign(rand.Reader, digest, signer)  // ecdsaOther
	hmac.New(sha256.New, make([]byte, 8)) // notAllowed
	_, _ = newMAC, io.EOF
}
