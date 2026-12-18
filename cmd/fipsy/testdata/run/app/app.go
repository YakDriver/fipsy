// Package app has uses that a run under fips140=only shows in each way.
package app

import (
	"crypto/sha1"
	"crypto/sha256"
)

// Errors writes to SHA-1, which fips140=only rejects with an error.
func Errors() error {
	_, err := sha1.New().Write([]byte("x"))
	return err
}

// Swallowed drops the error.
func Swallowed() {
	_, _ = sha1.New().Write([]byte("x"))
}

// Sum is approved.
func Sum() []byte {
	s := sha256.Sum256([]byte("x"))
	return s[:]
}

// Untested has no test.
func Untested() []byte {
	s := sha1.Sum([]byte("x"))
	return s[:]
}
