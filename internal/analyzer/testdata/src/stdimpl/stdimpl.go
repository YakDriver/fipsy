// Package stdimpl has a type that implements hash.Hash, in a package the
// analyzer is told is in the standard library.
package stdimpl

type digest struct{}

func (digest) Write(p []byte) (int, error) { return len(p), nil }
func (digest) Sum(b []byte) []byte         { return b }
func (digest) Reset()                      {}
func (digest) Size() int                   { return 0 }
func (digest) BlockSize() int              { return 1 }
