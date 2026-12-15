// Package xxhash is a stub of github.com/cespare/xxhash/v2, whose Digest is
// exempt from hash-implementation.
package xxhash

type Digest struct{ n uint64 }

func (d *Digest) Write(p []byte) (int, error) { d.n += uint64(len(p)); return len(p), nil }
func (d *Digest) Sum(b []byte) []byte         { return append(b, byte(d.n)) }
func (d *Digest) Reset()                      { d.n = 0 }
func (d *Digest) Size() int                   { return 8 }
func (d *Digest) BlockSize() int              { return 32 }

// other isn't exempt.
type other struct{ Digest }

func (o *other) Sum(b []byte) []byte { return b } // want `\(\*github.com/cespare/xxhash/v2.other\).Sum \(unknown\)`
