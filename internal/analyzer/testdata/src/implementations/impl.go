// Package implementations has types that implement a cryptography
// interface, and some that don't quite.
package implementations

import (
	"crypto/cipher"
	"hash"
)

// digest implements hash.Hash through *digest.
type digest struct{ n int }

func (d *digest) Write(p []byte) (int, error) { d.n += len(p); return len(p), nil }
func (d *digest) Sum(b []byte) []byte         { return append(b, byte(d.n)) } // want `\(\*implementations.digest\).Sum \(unknown\): A type outside the standard library implements hash.Hash`
func (d *digest) Reset()                      { d.n = 0 }
func (d *digest) Size() int                   { return 1 }
func (d *digest) BlockSize() int              { return 1 }

// block implements cipher.Block with value methods. Its Encrypt is the use,
// and its Decrypt isn't another.
type block struct{}

func (block) BlockSize() int          { return 16 }
func (block) Encrypt(dst, src []byte) { copy(dst, src) } // want `\(implementations.block\).Encrypt \(unknown\): A type outside the standard library implements cipher.Block`
func (block) Decrypt(dst, src []byte) { copy(dst, src) }

type stream struct{}

func (stream) XORKeyStream(dst, src []byte) { copy(dst, src) } // want `\(implementations.stream\).XORKeyStream \(unknown\)`

type mode struct{}

func (mode) BlockSize() int              { return 16 }
func (mode) CryptBlocks(dst, src []byte) { copy(dst, src) } // want `\(implementations.mode\).CryptBlocks \(unknown\)`

type aead struct{}

func (aead) NonceSize() int                      { return 12 }
func (aead) Overhead() int                       { return 16 }
func (aead) Seal(dst, _, plain, _ []byte) []byte { return append(dst, plain...) } // want `\(implementations.aead\).Seal \(unknown\)`
func (aead) Open(dst, _, sealed, _ []byte) ([]byte, error) {
	return append(dst, sealed...), nil
}

// generic implements hash.Hash for any T.
type generic[T any] struct{ v T }

func (g *generic[T]) Write(p []byte) (int, error) { return len(p), nil }
func (g *generic[T]) Sum(b []byte) []byte         { return b } // want `\(\*implementations.generic\[T\]\).Sum \(unknown\)`
func (g *generic[T]) Reset()                      {}
func (g *generic[T]) Size() int                   { return 0 }
func (g *generic[T]) BlockSize() int              { return 1 }

// wrapper's Sum is promoted from the hash it embeds, which is a use where
// it's made, so wrapper has none of its own.
type wrapper struct {
	hash.Hash
	n int
}

func (w *wrapper) Write(p []byte) (int, error) { w.n += len(p); return w.Hash.Write(p) }

// counter has a Sum, but not hash.Hash's.
type counter struct{ n int }

func (c *counter) Write(p []byte) (int, error) { return len(p), nil }
func (c *counter) Sum() int                    { return c.n }
func (c *counter) Reset()                      {}
func (c *counter) Size() int                   { return 0 }
func (c *counter) BlockSize() int              { return 1 }

// partial has hash.Hash's Sum but no Reset.
type partial struct{}

func (partial) Write(p []byte) (int, error) { return len(p), nil }
func (partial) Sum(b []byte) []byte         { return b }
func (partial) Size() int                   { return 0 }
func (partial) BlockSize() int              { return 1 }

// byteStream implements cipher.Stream once B is []byte.
type byteStream[B ~[]byte] struct{}

func (byteStream[B]) XORKeyStream(dst, src B) { copy(dst, src) } // want `\(implementations.byteStream\[B\]\).XORKeyStream \(unknown\)`

// sums has a Sum but none of hash.Hash's other methods.
type sums[T any] struct{ v T }

func (s sums[T]) Sum(b []byte) []byte { return b }

// opener's Open is its own, though Seal is promoted from the AEAD it embeds.
type opener struct{ cipher.AEAD }

func (o opener) Open(dst, nonce, sealed, data []byte) ([]byte, error) { // want `\(implementations.opener\).Open \(unknown\)`
	return append(dst, sealed...), nil
}

// decrypter's Decrypt is its own, though Encrypt is promoted.
type decrypter struct{ cipher.Block }

func (d *decrypter) Decrypt(dst, src []byte) { copy(dst, src) } // want `\(\*implementations.decrypter\).Decrypt \(unknown\)`
