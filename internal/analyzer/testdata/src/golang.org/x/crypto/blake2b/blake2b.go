// Package blake2b is a stub for analyzer tests.
package blake2b

func Sum256(data []byte) [32]byte { return [32]byte{} }

// digest implements hash.Hash, but the blake2b rule classifies the package,
// so it isn't a use of its own.
type digest struct{}

func (digest) Write(p []byte) (int, error) { return len(p), nil }
func (digest) Sum(b []byte) []byte         { return b }
func (digest) Reset()                      {}
func (digest) Size() int                   { return 32 }
func (digest) BlockSize() int              { return 128 }
