// Package traces has a call of hmac.New for each way a trace ends. Each
// call is on a line that names its case in a comment.
package traces

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"

	"tracesums"
)

type config struct{ key []byte }

var packageKey = make([]byte, 32)

func cases(param []byte, c config, keys [][]byte, h crypto.Hash) {
	hmac.New(sha256.New, make([]byte, 32)) // atCall

	k1 := make([]byte, 32)
	k2 := k1
	hmac.New(sha256.New, k2) // twoVariables

	hmac.New(sha256.New, param) // parameter

	hmac.New(sha256.New, c.key) // field

	hmac.New(sha256.New, keys[0]) // element

	hmac.New(sha256.New, packageKey) // packageVariable

	twice := make([]byte, 16)
	twice = make([]byte, 32)
	hmac.New(sha256.New, twice) // assignedTwice

	var empty []byte
	hmac.New(sha256.New, empty) // noValue

	a, b := two()
	hmac.New(sha256.New, a) // firstResult
	hmac.New(sha256.New, b) // secondResult

	addr := make([]byte, 32)
	take(&addr)
	hmac.New(sha256.New, addr) // addressTaken

	for _, r := range keys {
		hmac.New(sha256.New, r) // rangeVariable
	}

	// The other package's variable is an origin: the checks know it by name.
	rsa.GenerateKey(rand.Reader, 3072) // otherPackage

	// The check reads a crypto.Hash only from a constant at the call.
	h.New()             // hashVariable
	crypto.SHA256.New() // hashConstant
}

func two() ([]byte, []byte) { return nil, nil }

func take(*[]byte) {}

func named() (r []byte) {
	hmac.New(sha256.New, r) // namedResult
	return r
}

func deep() {
	v0 := make([]byte, 32)
	v1 := v0
	v2 := v1
	v3 := v2
	v4 := v3
	v5 := v4
	v6 := v5
	v7 := v6
	v8 := v7
	v9 := v8
	hmac.New(sha256.New, v9) // tooDeep
}

// keys follows keys and digests as the key and digest checks do.
func keys(msg, sig []byte) {
	priv, _ := rsa.GenerateKey(rand.Reader, 3072)
	sum := sha256.Sum256(msg)
	_ = rsa.VerifyPKCS1v15(&priv.PublicKey, crypto.SHA256, sum[:], sig) // publicKeyField

	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, _ = ecdsa.SignASN1(rand.Reader, key, sum[:]) // sumSlice

	h := sha256.New()
	d := h.Sum(nil)
	_ = ecdsa.VerifyASN1(&key.PublicKey, d, sig) // hashSum

	written, _ := rsa.GenerateKey(rand.Reader, 3072)
	written.PublicKey = rsa.PublicKey{}
	_, _ = rsa.SignPKCS1v15(rand.Reader, written, crypto.SHA256, sum[:]) // changedKey
}

func atLimit() {
	b1 := 3072
	b2 := b1
	b3 := b2
	b4 := b3
	b5 := b4
	b6 := b5
	b7 := b6
	b8 := b7
	rsa.GenerateKey(rand.Reader, b8) // originAtLimit
}

// pkgSum's digest is from a package's function named Sum, not a hash's
// method.
func pkgSum(sig []byte) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	d := tracesums.Sum(nil)
	_ = ecdsa.VerifyASN1(&key.PublicKey, d, sig) // packageSum
}

// keyCopies copies a key through eight variables. keyOrigin checks a key's
// copies from its own depth, so from k2 on, they go past the limit.
func keyCopies(d []byte) {
	k0, _ := rsa.GenerateKey(rand.Reader, 3072)
	k1 := k0
	k2 := k1
	k3 := k2
	k4 := k3
	k5 := k4
	k6 := k5
	k7 := k6
	_, _ = rsa.SignPKCS1v15(rand.Reader, k7, crypto.SHA256, d) // keyCopies
}
