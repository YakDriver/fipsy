// Package hpkev100 uses HPKE with module v1.0.0, which can't encrypt with HPKE's AES-GCM.
package hpkev100

import (
	"crypto/hpke"
)

var kdf = hpke.HKDFSHA256()

func seal(pk hpke.PublicKey, pt []byte) ([]byte, error) {
	return hpke.Seal(pk, kdf, hpke.AES128GCM(), nil, pt) // want `crypto/hpke.AES128GCM \(not-allowed\): With module v1.0.0 or v1.0.1, crypto/hpke builds AES-GCM`
}

func sender(pk hpke.PublicKey) error {
	aead := hpke.AES256GCM() // want `crypto/hpke.AES256GCM \(not-allowed\): With module v1.0.0`
	_ = aead.ID()
	_, _, err := hpke.NewSender(pk, kdf, aead, nil)
	return err
}

// open only decrypts, which the Security Policy allows with every module.
func open(k hpke.PrivateKey, ct []byte) ([]byte, error) {
	aead := hpke.AES128GCM()
	if _, err := hpke.Open(k, kdf, aead, nil, ct); err != nil {
		return nil, err
	}
	return hpke.Open(k, kdf, aead, nil, ct)
}

func recipient(enc []byte, k hpke.PrivateKey) (*hpke.Recipient, error) {
	return hpke.NewRecipient(enc, k, kdf, hpke.AES256GCM(), nil)
}

// parenInit, parenUse, and discard only decrypt, with parentheses around
// the AEAD or a use that discards it.
func parenInit(k hpke.PrivateKey, ct []byte) ([]byte, error) {
	aead := (hpke.AES256GCM())
	return hpke.Open(k, kdf, aead, nil, ct)
}

func parenUse(k hpke.PrivateKey, ct []byte) ([]byte, error) {
	aead := hpke.AES256GCM()
	_ = (aead).ID()
	return hpke.Open(k, kdf, (aead), nil, ct)
}

func discard(k hpke.PrivateKey, ct []byte) ([]byte, error) {
	aead := hpke.AES256GCM()
	_ = aead
	return hpke.Open(k, kdf, aead, nil, ct)
}

// idOnly, idOnlyParen, and idOnlyLocal use only the AEAD's ID.
func idOnly() uint16 {
	return hpke.AES128GCM().ID()
}

func idOnlyParen() uint16 {
	return (hpke.AES128GCM().ID)()
}

func idOnlyLocal() uint16 {
	aead := hpke.AES256GCM()
	return ((aead).ID)() + (aead.ID)()
}

// discardVar discards the AEAD in a declaration.
func discardVar() {
	aead := hpke.AES128GCM()
	var _ hpke.AEAD = aead
}

// parallel and parallelVar only decrypt, with the AEAD in a parallel
// assignment.
func parallel(k hpke.PrivateKey, ct []byte) ([]byte, error) {
	n, aead := 0, hpke.AES128GCM()
	return hpke.Open(k, kdf, aead, nil, ct[n:])
}

func parallelVar(k hpke.PrivateKey, ct []byte) ([]byte, error) {
	var n, aead = 0, hpke.AES256GCM()
	return hpke.Open(k, kdf, aead, nil, ct[n:])
}

// both decrypts and encrypts.
func both(k hpke.PrivateKey, ct []byte) ([]byte, error) {
	aead := hpke.AES128GCM() // want `crypto/hpke.AES128GCM \(not-allowed\): With module v1.0.0`
	if _, err := hpke.Open(k, kdf, aead, nil, ct); err != nil {
		return nil, err
	}
	return hpke.Seal(k.PublicKey(), kdf, aead, nil, ct)
}

// unused makes AEADs it never uses.
func unused() {
	hpke.AES128GCM()
	_ = hpke.AES256GCM()
}

// escapes returns the AEAD, so fipsy can't tell what it does.
func escapes() hpke.AEAD {
	return hpke.AES256GCM() // want `crypto/hpke.AES256GCM \(unknown\): With module v1.0.0 or v1.0.1, HPKE's AES-GCM can decrypt`
}

var newAEAD = hpke.AES128GCM // want `crypto/hpke.AES128GCM with arguments: function value \(unknown\): With module v1.0.0 or v1.0.1, HPKE's AES-GCM can decrypt`

func byID(pk hpke.PublicKey, id uint16) error {
	aead, err := hpke.NewAEAD(1) // want `crypto/hpke.NewAEAD with id: 0x0001 \(not-allowed\): With module v1.0.0`
	if err != nil {
		return err
	}
	if _, err := hpke.Seal(pk, kdf, aead, nil, nil); err != nil {
		return err
	}
	if _, err := hpke.NewAEAD(3); err != nil { // want `crypto/hpke.NewAEAD with id: 0x0003 \(outside-module\): ChaCha20-Poly1305`
		return err
	}
	if _, err := hpke.NewAEAD(0xFFFF); err != nil {
		return err
	}
	if _, err := hpke.NewKEM(0x0020); err != nil { // want `crypto/hpke.NewKEM with id: 0x0020 \(outside-module\): X25519`
		return err
	}
	if _, err := hpke.NewKEM(0x0041); err != nil {
		return err
	}
	if _, err := hpke.NewKDF(id); err != nil {
		return err
	}
	_, err = hpke.NewKEM(id) // want `crypto/hpke.NewKEM with id: id \(unknown\): The HPKE algorithm ID isn't known statically`
	return err
}
