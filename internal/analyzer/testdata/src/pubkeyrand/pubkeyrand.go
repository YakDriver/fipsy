// Package pubkeyrand generates keys and signs in a program with
// cryptocustomrand=1, so Go uses the caller's random source.
package pubkeyrand

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"io"
	mathrand "math/rand"
)

func approved(digest []byte) {
	r := rand.Reader
	priv, _ := rsa.GenerateKey(r, 2048)
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ecdsa.SignASN1(rand.Reader, ek, digest)
	ek.Sign(nil, digest, crypto.SHA256)
	ecdh.P256().GenerateKey(rand.Reader)
	// PKCS #1 v1.5 signing ignores the random source.
	rsa.SignPKCS1v15(bytes.NewReader(nil), priv, crypto.SHA256, digest)
}

func custom(r io.Reader, digest []byte) {
	src := mathrand.New(mathrand.NewSource(1))
	rsa.GenerateKey(src, 2048)                               // want `crypto/rsa.GenerateKey with random: src \(not-allowed\): Keys and signatures need randomness`
	rsa.GenerateMultiPrimeKey(bytes.NewReader(nil), 2, 2048) // want `crypto/rsa.GenerateMultiPrimeKey with random: bytes.NewReader\(nil\) \(not-allowed\)`
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), nil)         // want `crypto/ecdsa.GenerateKey with random: nil \(not-allowed\)`
	ecdsa.SignASN1(src, ek, digest)                          // want `crypto/ecdsa.SignASN1 with random: src \(not-allowed\)`
	ecdsa.Sign(r, ek, digest)                                // want `crypto/ecdsa.Sign with random: r \(unknown\)`
	ek.Sign(src, digest, crypto.SHA256)                      // want `\(\*crypto/ecdsa.PrivateKey\).Sign with random: src \(not-allowed\)`
	ecdh.P256().GenerateKey(r)                               // want `\(crypto/ecdh.Curve\).GenerateKey with random: r \(unknown\)`
}
