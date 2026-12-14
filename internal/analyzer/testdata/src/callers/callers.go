// Package callers has uses in package initialization, a method, and a
// function literal, for the callers the analyzer records.
package callers

import "crypto/md5"

var atInit = md5.Sum(nil) // want `crypto/md5.Sum`

func init() { md5.Sum(nil) } // want `crypto/md5.Sum`

type T struct{}

func (*T) M() { md5.Sum(nil) } // want `crypto/md5.Sum`

func F() {
	func() { md5.Sum(nil) }() // want `crypto/md5.Sum`
}
