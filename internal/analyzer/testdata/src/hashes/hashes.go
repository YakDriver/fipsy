// Package hashes calls (crypto.Hash).New on constants and variables.
package hashes

import (
	"crypto"
	"crypto/sha256"
	"hash"
	"hash/crc32"
)

const myHash = crypto.MD5

// SHA256 is a variable named like an approved hash. Only a constant names a
// hash.
var SHA256 = crypto.MD5

func constants() {
	crypto.SHA256.New()
	crypto.SHA3_256.New()
	crypto.SHA512_256.New()
	crypto.MD5.New()         // want `\(crypto.Hash\).New with crypto.MD5 \(outside-module\): MD5`
	crypto.SHA1.New()        // want `\(crypto.Hash\).New with crypto.SHA1 \(outside-module\): SHA-1`
	crypto.MD4.New()         // want `\(crypto.Hash\).New with crypto.MD4 \(outside-module\): MD4`
	crypto.MD5SHA1.New()     // want `\(crypto.Hash\).New with crypto.MD5SHA1 \(outside-module\): MD5`
	crypto.RIPEMD160.New()   // want `with crypto.RIPEMD160 \(outside-module\): RIPEMD-160`
	crypto.BLAKE2s_256.New() // want `with crypto.BLAKE2s_256 \(outside-module\): BLAKE2s`
	crypto.BLAKE2b_512.New() // want `with crypto.BLAKE2b_512 \(outside-module\): BLAKE2b`
	myHash.New()             // want `with crypto.MD5 \(outside-module\)`
	crypto.Hash(3).New()     // want `with crypto.SHA1 \(outside-module\)`
	f := crypto.SHA1.New     // want `with crypto.SHA1 \(outside-module\)`
	_ = f
}

func notConstants(h crypto.Hash, opts crypto.SignerOpts) {
	h.New()               // want `\(crypto.Hash\).New with h \(unknown\): The crypto.Hash isn't a known constant`
	SHA256.New()          // want `with SHA256 \(unknown\)`
	opts.HashFunc().New() // want `with opts.HashFunc\(\) \(unknown\)`
	crypto.Hash(99).New() // want `with crypto.Hash\(99\) \(unknown\)`
	g := crypto.Hash.New  // want `\(crypto.Hash\).New \(unknown\)`
	_ = g
}

// RegisterHash changes what every crypto.SHA256.New() in the program returns.
func register() {
	crypto.RegisterHash(crypto.SHA256, func() hash.Hash { return crc32.NewIEEE() }) // want `crypto.RegisterHash \(unknown\): RegisterHash replaces the implementation`
	_ = sha256.New
}
