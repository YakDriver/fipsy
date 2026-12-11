package policy

import (
	"slices"
	"strings"
)

const (
	fips140onlyTest = "https://github.com/golang/go/blob/go1.27.5/src/crypto/internal/fips140only/fips140only_test.go"
	tlsFIPSDefaults = "https://github.com/golang/go/blob/go1.27.5/src/crypto/tls/defaults_fips140.go"
	cert5581        = "https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5581"
)

// Classes of a use (docs/design/initial.md, Classification).
const (
	ClassOutsideModule = "outside-module"
	ClassUnknown       = "unknown"
)

// ClassNotAllowed is the class of a module algorithm used in a way the
// Security Policy forbids.
const ClassNotAllowed = "not-allowed"

// DefaultFailOn lists the classes that fail a scan by default.
var DefaultFailOn = []string{ClassNotAllowed, ClassOutsideModule, ClassUnknown}

// EvidenceReferenced is the evidence kind for a function that a package's
// source refers to, by a call or a function value. It says nothing about
// whether a program's main can reach the reference.
const EvidenceReferenced = "referenced"

// Use is a reference in a package's source to a function that a rule covers:
// a call or a function value.
type Use struct {
	Rule  string `json:"rule"`
	Class string `json:"class"`
	// Function is the full name, such as "crypto/md5.Sum" or
	// "(crypto.Hash).New".
	Function string `json:"function"`
	// Argument is the argument that decides the rule, such as "crypto.MD5",
	// or the expression fipsy couldn't resolve. It's empty when no argument
	// decides.
	Argument string `json:"argument,omitempty"`
	// Package is the package with the reference.
	Package  string   `json:"package"`
	File     string   `json:"file"`
	Line     int      `json:"line"`
	Column   int      `json:"column"`
	Message  string   `json:"message"`
	Source   string   `json:"source"`
	Evidence []string `json:"evidence"`
}

// Rule classifies uses of the functions in a package.
type Rule struct {
	ID    string `json:"id"`
	Class string `json:"class"`
	// Modules are the module versions the rule covers. Every rule so far
	// covers every version, so nothing filters by the target's version yet.
	Modules []string `json:"modules"`
	// Package is a package path, or a path prefix ending in "/".
	Package string `json:"package"`
	Reason  string `json:"reason"`
	Source  string `json:"source"`

	// fn, if set, limits the rule to functions whose name it accepts.
	fn func(name string) bool
	// forwards lists functions that call the standard library from the
	// golang.org/x/crypto version forwardsFrom on. Older versions, and every
	// other function in the package, implement the algorithm themselves. An
	// entry covers the function's closures too, an entry ending in "."
	// covers every method of a type, including promoted ones, and "*" covers
	// every function.
	forwards     []string
	forwardsFrom string
}

// forwardsFn reports whether fn is one of the rule's forwarding functions, a
// closure in one, or a method of a forwarding type.
func (r Rule) forwardsFn(fn string) bool {
	return slices.ContainsFunc(r.forwards, func(f string) bool {
		if f == "*" {
			return true
		}
		if strings.HasSuffix(f, ".") {
			return strings.HasPrefix(fn, f)
		}
		return fn == f || strings.HasPrefix(fn, f+".func")
	})
}

// matches reports whether the rule covers pkg. A rule ending in "/" covers
// the package at that path and every package below it.
func (r Rule) matches(pkg string) bool {
	if r.Package == "" {
		return false
	}
	if root, ok := strings.CutSuffix(r.Package, "/"); ok {
		return pkg == root || strings.HasPrefix(pkg, r.Package)
	}
	return pkg == r.Package
}

const notApproved = "not an approved algorithm of the module"

// allModules lists every module version, for rules that cover them all.
var allModules = func() []string {
	var v []string
	for _, m := range modules {
		v = append(v, m.Version)
	}
	return v
}()

func outside(id, pkg, reason, source string) Rule {
	return Rule{ID: id, Class: ClassOutsideModule, Modules: allModules, Package: pkg, Reason: reason, Source: source}
}

func only(name string) func(string) bool {
	return func(fn string) bool { return fn == name }
}

// Rules are checked in order, and the first that matches a function applies.
// IDs are unique.
var rules = []Rule{
	outside("des", "crypto/des", "DES and Triple-DES: "+notApproved, fips140onlyTest),
	outside("dsa", "crypto/dsa", "DSA: "+notApproved, fips140onlyTest),
	outside("md5", "crypto/md5", "MD5: "+notApproved, fips140onlyTest),
	outside("rc4", "crypto/rc4", "RC4: "+notApproved, fips140onlyTest),
	outside("sha1", "crypto/sha1", "SHA-1: "+notApproved, fips140onlyTest),
	withFn(outside("ecdh-x25519", "crypto/ecdh", "X25519: "+notApproved, fips140onlyTest),
		func(name string) bool { return strings.Contains(strings.ToLower(name), "x25519") }),
	withFn(outside("hpke-chacha20poly1305", "crypto/hpke", "ChaCha20-Poly1305: "+notApproved, fips140onlyTest),
		func(name string) bool { return strings.Contains(strings.ToLower(name), "chacha20") }),
	withFn(outside("rand-prime", "crypto/rand", "Prime generates primes outside the module, with no approved key generation method", fips140onlyTest),
		only("Prime")),
	outside("tls-chacha20poly1305", "vendor/golang.org/x/crypto/chacha20poly1305",
		"ChaCha20-Poly1305: "+notApproved+". crypto/tls links it but doesn't negotiate it in FIPS 140-3 mode.", tlsFIPSDefaults),
	outside("tls-chacha20", "vendor/golang.org/x/crypto/chacha20",
		"ChaCha20: "+notApproved+". crypto/tls links it but doesn't negotiate it in FIPS 140-3 mode.", tlsFIPSDefaults),
	outside("tls-poly1305", "vendor/golang.org/x/crypto/internal/poly1305",
		"Poly1305: "+notApproved+". crypto/tls links it but doesn't negotiate it in FIPS 140-3 mode.", tlsFIPSDefaults),
	outside("argon2", "golang.org/x/crypto/argon2", "Argon2: "+notApproved, cert5581),
	outside("bcrypt", "golang.org/x/crypto/bcrypt", "bcrypt: "+notApproved, cert5581),
	outside("blake2b", "golang.org/x/crypto/blake2b", "BLAKE2b: "+notApproved, cert5581),
	outside("blake2s", "golang.org/x/crypto/blake2s", "BLAKE2s: "+notApproved, cert5581),
	outside("blowfish", "golang.org/x/crypto/blowfish", "Blowfish: "+notApproved, cert5581),
	outside("bn256", "golang.org/x/crypto/bn256", "BN256 pairings: "+notApproved, cert5581),
	outside("cast5", "golang.org/x/crypto/cast5", "CAST5: "+notApproved, cert5581),
	outside("chacha20", "golang.org/x/crypto/chacha20", "ChaCha20: "+notApproved, fips140onlyTest),
	outside("chacha20poly1305", "golang.org/x/crypto/chacha20poly1305", "ChaCha20-Poly1305: "+notApproved, fips140onlyTest),
	outside("curve25519", "golang.org/x/crypto/curve25519", "X25519: "+notApproved, fips140onlyTest),
	outside("x-poly1305-internal", "golang.org/x/crypto/internal/poly1305", "Poly1305: "+notApproved, cert5581),
	outside("md4", "golang.org/x/crypto/md4", "MD4: "+notApproved, cert5581),
	outside("nacl", "golang.org/x/crypto/nacl/", "NaCl (XSalsa20, Poly1305, X25519): "+notApproved, cert5581),
	outside("x-openpgp", "golang.org/x/crypto/openpgp/", "OpenPGP's own ciphers and modes: outside the module", cert5581),
	outside("pkcs12", "golang.org/x/crypto/pkcs12/", "PKCS #12 with its own RC2 and SHA-1 key derivation: outside the module", cert5581),
	outside("poly1305", "golang.org/x/crypto/poly1305", "Poly1305: "+notApproved, cert5581),
	outside("ripemd160", "golang.org/x/crypto/ripemd160", "RIPEMD-160: "+notApproved, cert5581),
	outside("salsa20", "golang.org/x/crypto/salsa20/", "Salsa20: "+notApproved, cert5581),
	outside("scrypt", "golang.org/x/crypto/scrypt", "scrypt: "+notApproved, cert5581),
	outside("tea", "golang.org/x/crypto/tea", "TEA: "+notApproved, cert5581),
	outside("twofish", "golang.org/x/crypto/twofish", "Twofish: "+notApproved, cert5581),
	outside("xtea", "golang.org/x/crypto/xtea", "XTEA: "+notApproved, cert5581),
	outside("xts", "golang.org/x/crypto/xts", "XTS: the module doesn't implement it", cert5581),
	withForwards(outside("x-hkdf", "golang.org/x/crypto/hkdf",
		"HKDF implemented outside the module. From golang.org/x/crypto v0.51.0, Extract forwards to crypto/hkdf, but Expand and New still don't.",
		"https://github.com/golang/crypto/blob/v0.51.0/hkdf/hkdf.go"),
		"v0.51.0", "Extract"),
	withForwards(outside("x-pbkdf2", "golang.org/x/crypto/pbkdf2",
		"PBKDF2 implemented outside the module. From golang.org/x/crypto v0.51.0, Key forwards to crypto/pbkdf2.",
		"https://github.com/golang/crypto/blob/v0.51.0/pbkdf2/pbkdf2.go"),
		"v0.51.0", "Key"),
	withForwards(outside("x-sha3", "golang.org/x/crypto/sha3",
		"SHA-3 or Keccak implemented outside the module. From golang.org/x/crypto v0.44.0, the SHA-3 and SHAKE functions forward to crypto/sha3, but the legacy Keccak hashes don't.",
		"https://github.com/golang/crypto/blob/v0.44.0/sha3/legacy_hash.go"),
		"v0.44.0",
		"New224", "New256", "New384", "New512",
		"Sum224", "Sum256", "Sum384", "Sum512",
		"NewShake128", "NewShake256", "NewCShake128", "NewCShake256",
		"ShakeSum128", "ShakeSum256",
		// shakeWrapper embeds *crypto/sha3.SHAKE, so its own and promoted
		// methods forward.
		"(*shakeWrapper).", "shakeWrapper."),
	withForwards(outside("x-ed25519", "golang.org/x/crypto/ed25519/",
		"Ed25519 implemented outside the module. From golang.org/x/crypto commit ea8f1a30c443 (June 2019), the package forwards to crypto/ed25519 on Go 1.13 and later.",
		"https://github.com/golang/crypto/commit/ea8f1a30c4438cc8b13f05538385ad8dc6049b43"),
		"v0.0.0-20190618222545-ea8f1a30c443", "*"),
	outside("protonmail-go-crypto", "github.com/ProtonMail/go-crypto/", "Part of a third-party cryptography module: outside the module", cert5581),
	outside("circl", "github.com/cloudflare/circl/", "Part of a third-party cryptography module: outside the module", cert5581),
	{
		ID: "hash-unknown", Class: ClassUnknown, Modules: allModules,
		Reason: "The crypto.Hash isn't a known constant, so fipsy can't tell whether it's an approved hash.",
		Source: fips140onlyTest,
	},
	{
		ID: "register-hash", Class: ClassUnknown, Modules: allModules,
		Reason: "RegisterHash replaces the implementation that (crypto.Hash).New returns for the hash, in the whole program, so fipsy can't tell which implementation those calls use.",
		Source: "https://github.com/golang/go/blob/go1.27.5/src/crypto/crypto.go",
	},
	{
		ID: "hash-registered", Class: ClassUnknown, Modules: allModules,
		Reason: "(crypto.Hash).New returns the implementation registered last, and golang.org/x/crypto/sha3 before v0.44.0 may be in the build: its init registers its own SHA-3 for this hash.",
		Source: "https://github.com/golang/crypto/blob/v0.43.0/sha3/hashes.go",
	},
}

// Rules returns the rules in the order they're checked.
func Rules() []Rule {
	return slices.Clone(rules)
}

func withFn(r Rule, fn func(string) bool) Rule {
	r.fn = fn
	return r
}

func withForwards(r Rule, from string, fns ...string) Rule {
	r.forwardsFrom = from
	r.forwards = fns
	return r
}

// RuleFor returns the rule for function fn of package pkg, both as in a Go
// symbol name ("crypto/md5" and "Sum", or "(*digest).Write"). deps maps module
// paths to versions, or to "=> path version" for a replacement. ok is false
// when no rule covers the function, including when an x/crypto function
// forwards to the standard library at the version in deps.
func RuleFor(pkg, fn string, deps map[string]string) (r Rule, ok bool) {
	for _, r := range rules {
		if !r.matches(pkg) || r.fn != nil && !r.fn(fn) {
			continue
		}
		if r.forwardsFn(fn) && !versionBefore(deps["golang.org/x/crypto"], r.forwardsFrom) {
			return Rule{}, false
		}
		return r, true
	}
	return Rule{}, false
}

// approvedHashes are the crypto.Hash constants that fips140=only allows.
var approvedHashes = []string{
	"SHA224", "SHA256", "SHA384", "SHA512",
	"SHA3_224", "SHA3_256", "SHA3_384", "SHA3_512",
	"SHA512_224", "SHA512_256",
}

// hashPackages maps the other crypto.Hash constants to the package that
// implements them, whose rule applies. MD5SHA1 has no implementation, but
// it's MD5 and SHA-1 together.
var hashPackages = map[string]string{
	"MD4":         "golang.org/x/crypto/md4",
	"MD5":         "crypto/md5",
	"SHA1":        "crypto/sha1",
	"MD5SHA1":     "crypto/md5",
	"RIPEMD160":   "golang.org/x/crypto/ripemd160",
	"BLAKE2s_256": "golang.org/x/crypto/blake2s",
	"BLAKE2b_256": "golang.org/x/crypto/blake2b",
	"BLAKE2b_384": "golang.org/x/crypto/blake2b",
	"BLAKE2b_512": "golang.org/x/crypto/blake2b",
}

// hashRegistrars are packages outside the module that register their own
// implementation of a hash the module provides, before the x/crypto version
// from which they stopped. The rest of x/crypto registers only hashes the
// module doesn't provide (MD4, RIPEMD-160, BLAKE2), which are findings anyway.
var hashRegistrars = []struct {
	pkg, until string
	hashes     []string
}{
	{pkg: "golang.org/x/crypto/sha3", until: "v0.44.0", hashes: []string{"SHA3_224", "SHA3_256", "SHA3_384", "SHA3_512"}},
}

// HashRule returns the rule for (crypto.Hash).New on the crypto.Hash constant
// name, such as "MD5". New returns the implementation registered last, so an
// approved hash gets the hash-registered rule when a package that registers
// its own may be in the build. pkgs holds the build's package paths, or is
// nil when the build isn't known. deps is as for RuleFor.
//
// ok is false for an approved hash with no other registration. An empty or
// unrecognized name gets the hash-unknown rule.
func HashRule(name string, deps map[string]string, pkgs map[string]bool) (r Rule, ok bool) {
	if slices.Contains(approvedHashes, name) {
		for _, h := range hashRegistrars {
			if slices.Contains(h.hashes, name) && (pkgs == nil || pkgs[h.pkg]) && versionBefore(deps["golang.org/x/crypto"], h.until) {
				return ruleByID("hash-registered"), true
			}
		}
		return Rule{}, false
	}
	if pkg, found := hashPackages[name]; found {
		return RuleFor(pkg, "New", nil)
	}
	return ruleByID("hash-unknown"), true
}

// RegisterHashRule returns the rule for crypto.RegisterHash. It isn't in
// RuleFor, because the standard library's hash packages call it in every
// program, so it means something only in scanned source.
func RegisterHashRule() Rule {
	return ruleByID("register-hash")
}

func ruleByID(id string) Rule {
	i := slices.IndexFunc(rules, func(r Rule) bool { return r.ID == id })
	return rules[i]
}
