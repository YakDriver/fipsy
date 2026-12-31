// Package cryptobyte is a stub for analyzer tests.
package cryptobyte

// String is a byte string to parse.
type String []byte

// ReadASN1 reads an ASN.1 element into out.
func (s *String) ReadASN1(out *String, tag uint8) bool { return s.read(len(*s)) }

func (s *String) read(n int) bool { return n > 0 }
