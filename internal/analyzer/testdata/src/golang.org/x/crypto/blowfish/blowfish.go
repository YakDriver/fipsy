// Package blowfish is a stub for analyzer tests.
package blowfish

type Cipher struct{}

func NewCipher(key []byte) (*Cipher, error) { return nil, nil }

func (c *Cipher) Encrypt(dst, src []byte) {}
