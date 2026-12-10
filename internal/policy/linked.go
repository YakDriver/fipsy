package policy

import (
	"maps"
	"slices"
	"strconv"
	"strings"
)

// EvidenceLinked is the evidence kind for functions in a program's binary
// (docs/design/initial.md, Evidence). Linked isn't executed.
const EvidenceLinked = "linked"

const (
	fips140onlyTest = "https://github.com/golang/go/blob/go1.27.5/src/crypto/internal/fips140only/fips140only_test.go"
	tlsFIPSDefaults = "https://github.com/golang/go/blob/go1.27.5/src/crypto/tls/defaults_fips140.go"
	cert5581        = "https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5581"
)

// Linked is a package with functions linked into a program that implement
// cryptography outside the Go Cryptographic Module.
type Linked struct {
	Package string `json:"package"`
	// Module is the module path and version, "std" for the standard library,
	// or empty for C symbols.
	Module    string   `json:"module"`
	Reason    string   `json:"reason"`
	Source    string   `json:"source"`
	Functions []string `json:"functions"`
	Evidence  []string `json:"evidence"`
}

// linkedRule says which linked functions are outside the module.
type linkedRule struct {
	// pkg is a package path, or a path prefix ending in "/".
	pkg string
	// fn, if set, limits the rule to functions whose name it accepts.
	fn func(name string) bool
	// forwards lists functions that call the standard library from the
	// golang.org/x/crypto version forwardsFrom on. Older versions, and every
	// other function in the package, implement the algorithm themselves. An
	// entry covers the function's closures too, and an entry ending in "."
	// covers every method of a type, including promoted ones.
	forwards     []string
	forwardsFrom string
	reason       string
	source       string
}

// forwardsFn reports whether fn is one of the rule's forwarding functions, a
// closure in one, or a method of a forwarding type.
func (r linkedRule) forwardsFn(fn string) bool {
	return slices.ContainsFunc(r.forwards, func(f string) bool {
		if strings.HasSuffix(f, ".") {
			return strings.HasPrefix(fn, f)
		}
		return fn == f || strings.HasPrefix(fn, f+".func")
	})
}

// matches reports whether the rule covers pkg. A rule ending in "/" covers
// the package at that path and every package below it.
func (r linkedRule) matches(pkg string) bool {
	if root, ok := strings.CutSuffix(r.pkg, "/"); ok {
		return pkg == root || strings.HasPrefix(pkg, r.pkg)
	}
	return pkg == r.pkg
}

const notApproved = "not an approved algorithm of the module"

var linkedRules = []linkedRule{
	{pkg: "crypto/des", reason: "DES and Triple-DES: " + notApproved, source: fips140onlyTest},
	{pkg: "crypto/dsa", reason: "DSA: " + notApproved, source: fips140onlyTest},
	{pkg: "crypto/md5", reason: "MD5: " + notApproved, source: fips140onlyTest},
	{pkg: "crypto/rc4", reason: "RC4: " + notApproved, source: fips140onlyTest},
	{pkg: "crypto/sha1", reason: "SHA-1: " + notApproved, source: fips140onlyTest},
	{
		pkg:    "crypto/ecdh",
		fn:     func(name string) bool { return strings.Contains(strings.ToLower(name), "x25519") },
		reason: "X25519: " + notApproved,
		source: fips140onlyTest,
	},
	{
		pkg:    "vendor/golang.org/x/crypto/chacha20poly1305",
		reason: "ChaCha20-Poly1305: " + notApproved + ". crypto/tls links it but doesn't negotiate it in FIPS 140-3 mode.",
		source: tlsFIPSDefaults,
	},
	{
		pkg:    "vendor/golang.org/x/crypto/chacha20",
		reason: "ChaCha20: " + notApproved + ". crypto/tls links it but doesn't negotiate it in FIPS 140-3 mode.",
		source: tlsFIPSDefaults,
	},
	{
		pkg:    "vendor/golang.org/x/crypto/internal/poly1305",
		reason: "Poly1305: " + notApproved + ". crypto/tls links it but doesn't negotiate it in FIPS 140-3 mode.",
		source: tlsFIPSDefaults,
	},
	{pkg: "golang.org/x/crypto/argon2", reason: "Argon2: " + notApproved, source: cert5581},
	{pkg: "golang.org/x/crypto/bcrypt", reason: "bcrypt: " + notApproved, source: cert5581},
	{pkg: "golang.org/x/crypto/blake2b", reason: "BLAKE2b: " + notApproved, source: cert5581},
	{pkg: "golang.org/x/crypto/blake2s", reason: "BLAKE2s: " + notApproved, source: cert5581},
	{pkg: "golang.org/x/crypto/blowfish", reason: "Blowfish: " + notApproved, source: cert5581},
	{pkg: "golang.org/x/crypto/bn256", reason: "BN256 pairings: " + notApproved, source: cert5581},
	{pkg: "golang.org/x/crypto/cast5", reason: "CAST5: " + notApproved, source: cert5581},
	{pkg: "golang.org/x/crypto/chacha20", reason: "ChaCha20: " + notApproved, source: fips140onlyTest},
	{pkg: "golang.org/x/crypto/chacha20poly1305", reason: "ChaCha20-Poly1305: " + notApproved, source: fips140onlyTest},
	{pkg: "golang.org/x/crypto/curve25519", reason: "X25519: " + notApproved, source: fips140onlyTest},
	{pkg: "golang.org/x/crypto/internal/poly1305", reason: "Poly1305: " + notApproved, source: cert5581},
	{pkg: "golang.org/x/crypto/md4", reason: "MD4: " + notApproved, source: cert5581},
	{pkg: "golang.org/x/crypto/nacl/", reason: "NaCl (XSalsa20, Poly1305, X25519): " + notApproved, source: cert5581},
	{pkg: "golang.org/x/crypto/openpgp/", reason: "OpenPGP's own ciphers and modes: outside the module", source: cert5581},
	{pkg: "golang.org/x/crypto/pkcs12/", reason: "PKCS #12 with its own RC2 and SHA-1 key derivation: outside the module", source: cert5581},
	{pkg: "golang.org/x/crypto/poly1305", reason: "Poly1305: " + notApproved, source: cert5581},
	{pkg: "golang.org/x/crypto/ripemd160", reason: "RIPEMD-160: " + notApproved, source: cert5581},
	{pkg: "golang.org/x/crypto/salsa20/", reason: "Salsa20: " + notApproved, source: cert5581},
	{pkg: "golang.org/x/crypto/scrypt", reason: "scrypt: " + notApproved, source: cert5581},
	{pkg: "golang.org/x/crypto/tea", reason: "TEA: " + notApproved, source: cert5581},
	{pkg: "golang.org/x/crypto/twofish", reason: "Twofish: " + notApproved, source: cert5581},
	{pkg: "golang.org/x/crypto/xtea", reason: "XTEA: " + notApproved, source: cert5581},
	{pkg: "golang.org/x/crypto/xts", reason: "XTS: the module doesn't implement it", source: cert5581},
	{
		pkg:          "golang.org/x/crypto/hkdf",
		forwards:     []string{"Extract"},
		forwardsFrom: "v0.51.0",
		reason:       "HKDF implemented outside the module. From golang.org/x/crypto v0.51.0, Extract forwards to crypto/hkdf, but Expand and New still don't.",
		source:       "https://github.com/golang/crypto/blob/v0.51.0/hkdf/hkdf.go",
	},
	{
		pkg:          "golang.org/x/crypto/pbkdf2",
		forwards:     []string{"Key"},
		forwardsFrom: "v0.51.0",
		reason:       "PBKDF2 implemented outside the module. From golang.org/x/crypto v0.51.0, Key forwards to crypto/pbkdf2.",
		source:       "https://github.com/golang/crypto/blob/v0.51.0/pbkdf2/pbkdf2.go",
	},
	{
		pkg: "golang.org/x/crypto/sha3",
		forwards: []string{
			"New224", "New256", "New384", "New512",
			"Sum224", "Sum256", "Sum384", "Sum512",
			"NewShake128", "NewShake256", "NewCShake128", "NewCShake256",
			"ShakeSum128", "ShakeSum256",
			// shakeWrapper embeds *crypto/sha3.SHAKE, so its own and promoted
			// methods forward.
			"(*shakeWrapper).", "shakeWrapper.",
		},
		forwardsFrom: "v0.44.0",
		reason:       "SHA-3 or Keccak implemented outside the module. From golang.org/x/crypto v0.44.0, the SHA-3 and SHAKE functions forward to crypto/sha3, but the legacy Keccak hashes don't.",
		source:       "https://github.com/golang/crypto/blob/v0.44.0/sha3/legacy_hash.go",
	},
	{pkg: "github.com/ProtonMail/go-crypto/", reason: "Part of a third-party cryptography module: outside the module", source: cert5581},
	{pkg: "github.com/cloudflare/circl/", reason: "Part of a third-party cryptography module: outside the module", source: cert5581},
}

// cPrefixes are C symbol prefixes of OpenSSL and BoringSSL.
var cPrefixes = []string{"EVP_", "OPENSSL_", "CRYPTO_", "BN_", "SSL_"}

// ClassifyLinked returns the packages among funcs, Go function names from a
// binary, that implement cryptography outside the module, plus any C crypto
// symbols among cSymbols. deps maps module paths to versions, from build info.
// The result is sorted by package and is the same for the same input.
func ClassifyLinked(funcs, cSymbols []string, deps map[string]string) []Linked {
	byPkg := map[string]*Linked{}
	for _, name := range funcs {
		pkg, fn, ok := splitFunc(name)
		if !ok {
			continue
		}
		r, ok := ruleFor(pkg, fn, deps)
		if !ok {
			continue
		}
		l := byPkg[pkg]
		if l == nil {
			l = &Linked{Package: pkg, Module: moduleOf(pkg, deps), Reason: r.reason, Source: r.source, Evidence: []string{EvidenceLinked}}
			byPkg[pkg] = l
		}
		l.Functions = append(l.Functions, fn)
	}
	for _, s := range cSymbols {
		s = strings.TrimPrefix(s, "_") // Mach-O prefixes C symbols with an underscore.
		s, _, _ = strings.Cut(s, "@")  // ELF versioned symbols, such as EVP_DigestInit@OPENSSL_3.0.0.
		s, _, _ = strings.Cut(s, ":")  // PE imports are name:library.
		if !slices.ContainsFunc(cPrefixes, func(p string) bool { return strings.HasPrefix(s, p) }) {
			continue
		}
		l := byPkg["C"]
		if l == nil {
			l = &Linked{Package: "C", Reason: "OpenSSL or BoringSSL symbols: a C library, not the Go Cryptographic Module", Source: goDoc, Evidence: []string{EvidenceLinked}}
			byPkg["C"] = l
		}
		l.Functions = append(l.Functions, s)
	}

	var out []Linked
	for _, pkg := range slices.Sorted(maps.Keys(byPkg)) {
		l := byPkg[pkg]
		slices.Sort(l.Functions)
		l.Functions = slices.Compact(l.Functions)
		out = append(out, *l)
	}
	return out
}

func ruleFor(pkg, fn string, deps map[string]string) (linkedRule, bool) {
	for _, r := range linkedRules {
		if !r.matches(pkg) || r.fn != nil && !r.fn(fn) {
			continue
		}
		if r.forwardsFn(fn) && !versionBefore(deps["golang.org/x/crypto"], r.forwardsFrom) {
			return linkedRule{}, false
		}
		return r, true
	}
	return linkedRule{}, false
}

// splitFunc splits a Go function name, such as "crypto/md5.(*digest).Write",
// into its package and the rest. Compiler-generated names that don't start
// with a package path, such as "type:.eq.crypto/md5.digest", aren't split.
// Type arguments, as in "p/q.F[p/r.T]", can hold slashes, so the package
// ends at the last slash before the first bracket, as in debug/gosym.
func splitFunc(name string) (pkg, fn string, ok bool) {
	if strings.HasPrefix(name, "type:") || strings.HasPrefix(name, "go:") {
		return "", "", false
	}
	head, _, _ := strings.Cut(name, "[")
	slash := strings.LastIndex(head, "/")
	dot := strings.Index(name[slash+1:], ".")
	if dot < 0 {
		return "", "", false
	}
	i := slash + 1 + dot
	return name[:i], name[i+1:], true
}

// moduleOf returns "path@version" for the module in deps that holds pkg, or
// "std" for the standard library, including packages it vendors.
func moduleOf(pkg string, deps map[string]string) string {
	first, _, _ := strings.Cut(pkg, "/")
	if !strings.Contains(first, ".") {
		return "std"
	}
	var best string
	for mod := range deps {
		if (pkg == mod || strings.HasPrefix(pkg, mod+"/")) && len(mod) > len(best) {
			best = mod
		}
	}
	if best == "" {
		return ""
	}
	if v := deps[best]; strings.HasPrefix(v, "=> ") {
		return best + " " + v
	}
	return best + "@" + deps[best]
}

// versionBefore reports whether module version v is older than want. Both
// are "vMAJOR.MINOR.PATCH", and v may have a prerelease or pseudo-version
// suffix, which sorts before its release. A missing or unparsable v counts as
// older, so an unknown version never hides an implementation.
func versionBefore(v, want string) bool {
	a, pre, ok := parseVersion(v)
	if !ok {
		return true
	}
	b, _, _ := parseVersion(want)
	if c := slices.Compare(a, b); c != 0 {
		return c < 0
	}
	return pre
}

// parseVersion returns the numbers of a "vMAJOR.MINOR.PATCH" version and
// whether it has a prerelease suffix.
func parseVersion(v string) (nums []int, prerelease bool, ok bool) {
	v, ok = strings.CutPrefix(v, "v")
	if !ok {
		return nil, false, false
	}
	v, _, _ = strings.Cut(v, "+")
	core, pre, hasPre := strings.Cut(v, "-")
	for p := range strings.SplitSeq(core, ".") {
		n, err := strconv.Atoi(p)
		if err != nil {
			return nil, false, false
		}
		nums = append(nums, n)
	}
	if len(nums) != 3 {
		return nil, false, false
	}
	return nums, hasPre && pre != "", true
}
