// Package modes uses crypto/cipher modes over AES and other blocks.
package modes

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
)

// myBlock is a block cipher of a concrete type, so it isn't the module's AES.
type myBlock struct{ cipher.Block }

func approved(key, iv, nonce, dst, src []byte) {
	b, _ := aes.NewCipher(key)
	cipher.NewCBCEncrypter(b, iv)
	cipher.NewCBCDecrypter(b, iv)
	cipher.NewCTR(b, iv)
	g, _ := cipher.NewGCMWithRandomNonce(b)
	g.Seal(dst, nil, src, nil)
	// Decryption with caller-chosen nonces is allowed.
	d, _ := cipher.NewGCM(b)
	d.Open(dst, nonce, src, nil)
	_ = d.NonceSize()
	// An unused AEAD.
	_, _ = cipher.NewGCM(b)
	cipher.NewGCM(b)
	// Parentheses don't change the AEAD, and the blank identifier doesn't
	// use it.
	p, _ := (cipher.NewGCM(b))
	p.Open(dst, nonce, src, nil)
	q, _ := cipher.NewGCM(b)
	_ = q
	(q).Open(dst, nonce, src, nil)
	r, _ := cipher.NewGCM(b)
	var _ cipher.AEAD = r
	_ = (r)
}

func notAllowed(key, nonce, dst, src []byte) {
	b, _ := aes.NewCipher(key)
	g, _ := cipher.NewGCM(b) // want `crypto/cipher.NewGCM \(not-allowed\): AES-GCM encryption with nonces the caller chooses`
	g.Seal(dst, nonce, src, nil)
	n, _ := cipher.NewGCMWithNonceSize(b, 16) // want `NewGCMWithNonceSize \(not-allowed\)`
	n.Seal(dst, nonce, src, nil)
	n.Open(dst, nonce, src, nil)
	b.Encrypt(dst, src) // want `\(crypto/cipher.Block\).Encrypt with block: b \(not-allowed\): Calling Encrypt or Decrypt on an AES block directly is ECB`
	b.Decrypt(dst, src) // want `\(crypto/cipher.Block\).Decrypt with block: b \(not-allowed\)`
}

func outside(key, iv []byte) {
	cipher.NewCFBEncrypter(nil, iv) // want `NewCFBEncrypter \(outside-module\): CFB mode`
	cipher.NewCFBDecrypter(nil, iv) // want `NewCFBDecrypter \(outside-module\): CFB mode`
	cipher.NewOFB(nil, iv)          // want `NewOFB \(outside-module\): OFB mode`
	var m myBlock
	cipher.NewCBCEncrypter(m, iv) // want `NewCBCEncrypter with block: m \(outside-module\): The block isn't AES`
	cipher.NewCTR(&m, iv)         // want `NewCTR with block: &m \(outside-module\)`
	// The embedded block may be AES, so this may be ECB.
	m.Encrypt(key, key) // want `\(crypto/cipher.Block\).Encrypt with block: m \(unknown\)`
	// DES is reported where it's made, not again for the mode.
	d, _ := des.NewCipher(key) // want `crypto/des.NewCipher`
	cipher.NewCBCEncrypter(d, iv)
	d.Encrypt(key, key)
}

// NewGCMWithRandomNonce fails unless the block is AES, so the block
// doesn't need to be known.
func randomNonce(b cipher.Block, m myBlock) {
	cipher.NewGCMWithRandomNonce(b)
	cipher.NewGCMWithRandomNonce(m)
	f := cipher.NewGCMWithRandomNonce
	f(b)
}

func unknownBlocks(b cipher.Block, iv, dst, src []byte) cipher.AEAD {
	cipher.NewCBCEncrypter(b, iv) // want `NewCBCEncrypter with block: b \(unknown\): fipsy can't tell whether the cipher.Block is AES`
	b.Encrypt(dst, src)           // want `\(crypto/cipher.Block\).Encrypt with block: b \(unknown\)`
	c, _ := aes.NewCipher(dst)
	c = b
	cipher.NewCTR(c, iv) // want `NewCTR with block: c \(unknown\)`
	key, _ := aes.NewCipher(src)
	g, _ := cipher.NewGCM(key) // want `NewGCM \(unknown\): The AEAD has caller-chosen nonces`
	return g
}

func unknownDirection(b cipher.Block) {
	aead, _ := cipher.NewGCMWithTagSize(b, 16) // want `NewGCMWithTagSize with block: b \(unknown\)` `NewGCMWithTagSize \(unknown\): The AEAD`
	use(aead)
	if x, err := cipher.NewGCM(b); err == nil { // want `NewGCM with block: b \(unknown\)`
		x.Open(nil, nil, nil, nil)
	}
}

func use(cipher.AEAD) {}

// Function values: the arguments aren't known.
func values(key, iv []byte) {
	cfb := cipher.NewCFBEncrypter // want `NewCFBEncrypter \(outside-module\): CFB mode`
	cfb(nil, iv)
	cbc := cipher.NewCBCEncrypter // want `NewCBCEncrypter with arguments: function value \(unknown\)`
	cbc(nil, iv)
	gcm := cipher.NewGCM // want `NewGCM with arguments: function value \(unknown\): fipsy can't tell` `NewGCM with arguments: function value \(unknown\): The AEAD`
	gcm(nil)
	b, _ := aes.NewCipher(key)
	enc := b.Encrypt // want `\(crypto/cipher.Block\).Encrypt with block: b \(not-allowed\)`
	enc(key, key)
	dec := cipher.Block.Decrypt // want `\(crypto/cipher.Block\).Decrypt with arguments: function value \(unknown\)`
	dec(b, key, key)
}

// Method expressions take the receiver as the first argument.
func methodExpressions(key, dst, src []byte) {
	b, _ := aes.NewCipher(key)
	cipher.Block.Encrypt(b, dst, src) // want `\(crypto/cipher.Block\).Encrypt with block: b \(not-allowed\)`
	d, _ := des.NewCipher(key)        // want `crypto/des.NewCipher`
	cipher.Block.Decrypt(d, dst, src)
}

// An AEAD that seals is reported as encrypting even when it escapes.
func sealsAndEscapes(key, nonce, dst, src []byte) cipher.AEAD {
	b, _ := aes.NewCipher(key)
	g, _ := cipher.NewGCM(b) // want `NewGCM \(not-allowed\): AES-GCM encryption`
	g.Seal(dst, nonce, src, nil)
	return g
}

// encrypter is an interface the program declares. It can hold an AES block.
type encrypter interface {
	Encrypt(dst, src []byte)
}

// block declares all three cipher.Block methods itself.
type block interface {
	BlockSize() int
	Encrypt(dst, src []byte)
	Decrypt(dst, src []byte)
}

// encoder has an Encrypt method with another signature, so it isn't a block.
type encoder interface {
	Encrypt(s string) string
}

func ownInterfaces(key, dst, src []byte, unknownEnc encrypter, enc encoder) {
	b, _ := aes.NewCipher(key)
	var e encrypter = b
	e.Encrypt(dst, src) // want `\(modes.encrypter\).Encrypt with block: e \(not-allowed\): Calling Encrypt or Decrypt on an AES block directly is ECB`
	var full block = b
	full.Decrypt(dst, src)         // want `\(modes.block\).Decrypt with block: full \(not-allowed\)`
	encrypter(b).Encrypt(dst, src) // want `\(modes.encrypter\).Encrypt with block: encrypter\(b\) \(not-allowed\)`
	unknownEnc.Encrypt(dst, src)   // want `\(modes.encrypter\).Encrypt with block: unknownEnc \(unknown\)`
	enc.Encrypt("text")
	d, _ := des.NewCipher(key) // want `crypto/des.NewCipher`
	var de encrypter = d
	de.Encrypt(dst, src)
}

type sealer struct{ aead cipher.AEAD }

// wrapper forwards to an embedded block, which may be AES. Its own Encrypt
// makes it an implementation that fipsy can't judge.
type wrapper struct{ cipher.Block }

func (w *wrapper) Encrypt(dst, src []byte) { // want `\(\*modes.wrapper\).Encrypt \(unknown\): A type outside the standard library implements cipher.Block`
	w.Block.Encrypt(dst, src) // want `\(crypto/cipher.Block\).Encrypt with block: w.Block \(unknown\)`
}

// Each AEAD here leaves fipsy's view, so its direction is unknown.
func aeadShapes(key, nonce, dst, src []byte) {
	b, _ := aes.NewCipher(key)
	var s sealer
	s.aead, _ = cipher.NewGCM(b) // want `NewGCM \(unknown\): The AEAD`
	must(cipher.NewGCM(b))       // want `NewGCM \(unknown\): The AEAD`
	var g cipher.AEAD
	g, _ = cipher.NewGCM(b) // want `NewGCM \(unknown\): The AEAD`
	g.Seal(dst, nonce, src, nil)
	h, _ := cipher.NewGCM(b) // want `NewGCM \(unknown\): The AEAD`
	seal := h.Seal
	seal(dst, nonce, src, nil)
	i, _ := cipher.NewGCM(b) // want `NewGCM \(unknown\): The AEAD`
	j := i
	j.Seal(dst, nonce, src, nil)
}

func must(a cipher.AEAD, err error) cipher.AEAD { return a }
