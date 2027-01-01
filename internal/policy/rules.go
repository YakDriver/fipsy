package policy

import (
	"fmt"
	"maps"
	"slices"
	"strings"
)

// moduleUnknown says where each command gets the target's module, for
// rules that depend on it.
const moduleUnknown = "fipsy doesn't know the target's module. fipsy scan takes it from GOFIPS140 when that selects a known version, such as v1.26.0 or certified, but not latest. fipsy-vet takes it from target.gofips140 or policy.module in fipsy.hcl."

const (
	hpkeAEADv10     = "https://github.com/golang/go/blob/go1.27.5/src/crypto/hpke/aead_fips140v1.0.go"
	hpkeIDs         = "https://github.com/golang/go/tree/go1.27.5/src/crypto/hpke"
	mldsaStub       = "https://github.com/golang/go/blob/go1.27.5/src/crypto/mldsa/mldsa_fips140v1.0.go"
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

// ClassApproved is the class of an approved service of the target's module,
// with every deciding argument known and allowed.
const ClassApproved = "approved"

// ClassUnassessed is the class of a cryptography use that fipsy has no
// basis to judge. It isn't a finding: it lists what fipsy didn't check.
const ClassUnassessed = "unassessed"

// Classes lists the classes of a use.
var Classes = []string{ClassNotAllowed, ClassOutsideModule, ClassUnknown, ClassUnassessed, ClassApproved}

// FailClasses lists the classes that fail_on can name: every class but
// approved, which never fails a scan.
var FailClasses = []string{ClassNotAllowed, ClassOutsideModule, ClassUnknown, ClassUnassessed}

// DefaultFailOn lists the classes that fail a scan by default.
var DefaultFailOn = []string{ClassNotAllowed, ClassOutsideModule, ClassUnknown}

// EvidenceReferenced is the evidence kind for a function that a package's
// source refers to, by a call or a function value. It says nothing about
// whether a program's main can reach the reference.
const EvidenceReferenced = "referenced"

// Use is a reference in a package's source to a cryptography function: a
// call or a function value. A reference to a function that a rule covers is
// a use, and so is any other reference to a function of a package that
// Inventoried accepts, except through an interface. That kind is unassessed.
type Use struct {
	Rule  string `json:"rule"`
	Class string `json:"class"`
	// Function is the full name, such as "crypto/md5.Sum" or
	// "(crypto.Hash).New".
	Function string `json:"function"`
	// Argument is the argument that decides the rule, such as "crypto.MD5"
	// or "key: 10 bytes", or the expression fipsy couldn't resolve, such as
	// "key: k". It's empty when no argument decides.
	Argument string `json:"argument,omitempty"`
	// Unresolved names the deciding values that fipsy couldn't resolve,
	// for a use of hmac-unknown, hkdf-unknown, pbkdf2-unknown, or
	// rsa-unknown, as Argument names them, such as ["key"], except RSA
	// options that aren't a literal, which are named by what they decide,
	// such as "PSS options". It's ["arguments"] for a function value,
	// whose arguments fipsy can't see.
	Unresolved []string `json:"unresolved,omitempty"`
	// Direction is "encrypt" or "decrypt" when the use's direction decides
	// or limits the rule, and empty otherwise.
	Direction string `json:"direction,omitempty"`
	// Package is the package with the reference, and Module the module
	// that provides it, as path or path@version, or empty when it isn't
	// known.
	Package string `json:"package"`
	Module  string `json:"module,omitempty"`
	// Caller is what holds the reference, as fipsy scan's reachability
	// names it: a function by its full name, such as "(*example.com/p.T).M",
	// a function literal ("example.com/p.func@f.go:12:9"), a package's
	// initialization ("example.com/p.init"), a package-level variable
	// whose initializer or a store holds the reference, or the code that a
	// folded crypto/fips140.Enabled() guard skips, named for the guard's
	// position ("example.com/p.fips140.Enabled@f.go:11:5").
	Caller   string   `json:"caller,omitempty"`
	File     string   `json:"file"`
	Line     int      `json:"line"`
	Column   int      `json:"column"`
	Message  string   `json:"message"`
	Source   string   `json:"source"`
	Evidence []string `json:"evidence"`
	// Reach is whether the program's entry points reach Caller: ReachYes,
	// ReachNo, ReachUnproven, or ReachGuarded. A use in the scanned
	// packages counts whether or not it runs, so it has none unless it's
	// ReachGuarded, and it's empty for fipsy-vet and fipsy binary.
	Reach string `json:"reach,omitempty"`
	// Path is a shortest path to Caller from an entry point, or from a
	// function that code fipsy can't follow calls, for a dependency's use
	// whose class is in fail_on, and for any guarded use, where it names
	// the guard.
	Path []Step `json:"path,omitempty"`
	// EntryPoints are the kinds of entry point that reach Caller, for a
	// dependency's use that's reachable and any use that's guarded: EntryMain,
	// EntryExported, or EntryTests.
	EntryPoints []string `json:"entry_points,omitempty"`
	// Feature is the owner's code that brings in a use whose class is a
	// finding or is in fail_on, or nil when nothing shows what does.
	Feature *Feature `json:"feature,omitempty"`
	// Waived is the waiver that matched the use, or nil.
	Waived *Waived `json:"waived,omitempty"`
	// Through is, for a dependency's unwaived use in fail_on that the
	// entry points reach, the failing use of a third-party cryptography
	// module that every path to it goes through, or nil. Replacing or
	// guarding that module removes the use, so it fails with that use and
	// not on its own.
	Through *Through `json:"through,omitempty"`
	// Observed is what fipsy run saw of the use, or nil outside fipsy run.
	Observed *Observed `json:"observed,omitempty"`
	// Traces show, for a call that argument checks read, where each of its
	// arguments came from.
	Traces []Trace `json:"traces,omitempty"`
}

// Trace is how fipsy followed an argument of a call, from the call to the
// expression that made its value: through each local variable assigned
// once, as the argument checks follow values.
type Trace struct {
	// Argument is the parameter's name, such as "key", or "receiver".
	Argument string `json:"argument"`
	// Steps are the argument at the call, then the value assigned to each
	// variable followed. The last is the origin, unless Stopped is set.
	Steps []TraceStep `json:"steps"`
	// Stopped says why fipsy didn't follow the last step, such as "a
	// parameter" or "assigned 2 times". It's empty when the last step is
	// the origin.
	Stopped string `json:"stopped,omitempty"`
}

// TraceStep is an expression on a trace, at its position with //line
// adjustments. The file is named as a use's is.
type TraceStep struct {
	Expr   string `json:"expr"`
	File   string `json:"file"`
	Line   int    `json:"line"`
	Column int    `json:"column"`
}

// Kinds of entry point (docs/design/initial.md, Reachability).
const (
	// EntryMain is main in each main package, and the initialization of
	// every package one links.
	EntryMain = "main"
	// EntryExported is the exported API of each package other modules can
	// import, and the initialization of every package one links.
	EntryExported = "exported"
	// EntryTests is each test binary's test functions, and the
	// initialization of every package one links.
	EntryTests = "tests"
)

// Reach states of a use (docs/design/initial.md, Reachability).
const (
	// ReachYes is a use an entry point reaches.
	ReachYes = "reachable"
	// ReachNo is a use no entry point reaches. A dependency's use that no
	// entry point reaches doesn't fail a scan.
	ReachNo = "unreachable"
	// ReachUnproven is a use that fipsy can't show is unreachable: only
	// code it can't follow, such as a //go:linkname or cgo //export
	// function, reaches it. It fails a scan as a reachable use does.
	ReachUnproven = "unproven"
	// ReachGuarded is a use that only code a crypto/fips140.Enabled()
	// guard skips reaches, when the target runs in FIPS 140-3 mode. It
	// doesn't fail a scan.
	ReachGuarded = "guarded"
)

// EvidenceReachable is the evidence kind for a use that the program's
// entry points reach, by calls, function references, and the methods of
// the types they use.
const EvidenceReachable = "reachable"

// Feature is the owner's code that brings in a use: for a use in the
// scanned packages, its caller; for a dependency's, the last step of its
// path in the owner's code, where that code hands off to the dependency;
// and for a path with no step there, such as one from a dependency's
// initialization, the path's first step. Grouped by Package, features say
// which of a program's parts each finding comes with.
type Feature struct {
	// Package is the import path of the package that holds Name.
	Package string `json:"package"`
	// Name is a caller or a path step's name: a function, a type, a
	// package-level variable, a package's initialization, or a guarded
	// branch.
	Name string `json:"name"`
	// Dependency says that the path has no step in the owner's code, so
	// Package is a dependency's, where the path starts.
	Dependency bool `json:"dependency,omitempty"`
}

// Through names the use, of a module that an implementation rule covers,
// through which the entry points reach another use.
type Through struct {
	Rule     string `json:"rule"`
	Module   string `json:"module"`
	Function string `json:"function"`
	File     string `json:"file"`
	Line     int    `json:"line"`
}

// Step is one function, type, or variable on a path from an entry point.
type Step struct {
	// Name is a function's full name, a package's path and ".init", or a
	// type's or package-level variable's package path and name.
	Name string `json:"name"`
	// Kind is "function", "type", "variable", or "branch": code that a
	// fips140.Enabled() guard skips, named for the guard's position.
	Kind string `json:"kind"`
	// Edge is how the step before reaches this one: "calls", "refers to",
	// "uses type", "has method", "contains", "may call from assembly", or
	// "runs only outside FIPS 140-3 mode", or "entry point" for the first
	// step.
	Edge string `json:"edge"`
	// File, Line, and Column are where a function, function literal,
	// package-level variable, or guarded branch is declared, without
	// //line adjustments. The file is named as a use's is: relative to the
	// scanned directory, or within its module as path@version/file. They're
	// empty for a type, a package's initialization, and a standard library
	// function.
	File   string `json:"file,omitempty"`
	Line   int    `json:"line,omitempty"`
	Column int    `json:"column,omitempty"`
}

// Waived records the waiver that matched a use. A waived use keeps its
// class (docs/design/initial.md, Waivers).
type Waived struct {
	// Name is a waiver block's name, and empty for a //fipsy:waive comment.
	Name     string `json:"name,omitempty"`
	Category string `json:"category"`
	Reason   string `json:"reason"`
	// Owner answers for a waiver block's decision. A comment has none.
	Owner string `json:"owner,omitempty"`
	// Expires is a waiver block's last day, YYYY-MM-DD, or empty.
	Expires string `json:"expires,omitempty"`
	// File and Line locate the waiver.
	File string `json:"file"`
	Line int    `json:"line"`
}

// WaiverBlock is a waiver block from fipsy.hcl or a waiver file. It
// matches the uses in Package, of the functions in Uses, or both when it
// has both.
type WaiverBlock struct {
	Name string
	// Package is an import path, or empty for any package.
	Package string
	// Uses are full function names, such as "crypto/md5.New", or empty for
	// any function.
	Uses     []string
	Category string
	Reason   string
	Owner    string
	// Expires is the last day the waiver applies, YYYY-MM-DD, or empty.
	Expires string
	// File and Line locate the block.
	File string
	Line int
}

// Matches reports whether the block covers u.
func (w WaiverBlock) Matches(u Use) bool {
	return (w.Package == "" || w.Package == u.Package) && (len(w.Uses) == 0 || slices.Contains(w.Uses, u.Function))
}

// Expired reports whether the block no longer applies on date, YYYY-MM-DD.
// An empty date expires nothing.
func (w WaiverBlock) Expired(date string) bool {
	return w.Expires != "" && date != "" && date > w.Expires
}

// WaiverCategories are the categories a waiver can give.
var WaiverCategories = []string{"non-security", "protocol", "legacy", "accepted-risk", CategoryVerified}

// CategoryVerified is the waiver category for a use that the program's
// owner checked is an approved service, which fipsy couldn't decide, such as
// an HMAC whose key length fipsy can't see. The reason gives the evidence.
const CategoryVerified = "verified"

// Unverifiable explains that a verified waiver doesn't waive uses, each a
// class and a function.
func Unverifiable(uses []string) string {
	return fmt.Sprintf("A verified waiver records that a use is an approved service, and a not-allowed or outside-module use isn't one, so it waives none of: %s. Use another category.", strings.Join(uses, ", "))
}

// Verifiable reports whether a waiver can record that a use of class is an
// approved service. A not-allowed or outside-module use can't be one.
func Verifiable(class string) bool {
	return class != ClassNotAllowed && class != ClassOutsideModule
}

// Rules for problems with inline waivers.
const (
	RuleWaiverInvalid = "waiver-invalid"
	RuleWaiverUnused  = "waiver-unused"
	RuleWaiverExpired = "waiver-expired"
)

// WaiverFinding is a problem with a waiver: a comment that can't be read, a
// comment or block that matches no use, or a block that has expired. It
// always fails a scan.
type WaiverFinding struct {
	Rule    string `json:"rule"`
	Message string `json:"message"`
	Package string `json:"package"`
	File    string `json:"file"`
	Line    int    `json:"line"`
	Column  int    `json:"column"`
	// WaiverFile and WaiverLine locate the expired block of a
	// RuleWaiverExpired finding, which File, Line, and Column put at the
	// use it matches.
	WaiverFile string `json:"waiver_file,omitempty"`
	WaiverLine int    `json:"waiver_line,omitempty"`
}

// Rule classifies uses of the functions in a package.
type Rule struct {
	ID    string `json:"id"`
	Class string `json:"class"`
	// Modules are the module versions the rule covers.
	Modules []string `json:"modules"`
	// Package is a package path, or a path prefix ending in "/".
	Package string `json:"package"`
	Reason  string `json:"reason"`
	Source  string `json:"source"`
	// Only says how GODEBUG=fips140=only treats the uses differently, for
	// the differential test. Empty means it agrees.
	Only string `json:"only,omitempty"`
	// Functions lists the functions an approved-service rule covers, by
	// symbol name, such as "Sum256" or "(*SHA3).Write".
	Functions []string `json:"functions,omitempty"`
	// Exempt lists the types an interface rule doesn't apply to.
	Exempt []Exemption `json:"exempt,omitempty"`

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
	// moduleUnknown, if set, is the ID of the rule that applies instead when
	// the target's module isn't known. A rule whose answer depends on the
	// module can't report its own class then.
	moduleUnknown string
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

// SourceURL splits the rule's source into its URL and the section it names,
// such as "Table 8". section is empty when the source is only a URL.
func (r Rule) SourceURL() (url, section string) {
	url, section, _ = strings.Cut(r.Source, " ")
	return url, section
}

// Covers reports whether module version v is one the rule's Modules names.
// An empty v, when the target's module isn't known, gets every rule. For
// whether a rule applies with v, use ForModule, which also leaves out the
// rules that apply only when the module isn't known.
func (r Rule) Covers(v string) bool {
	return v == "" || slices.Contains(r.Modules, v)
}

// ForModule returns the rule that applies with module version v, or false
// when none does. That's r if it covers v. When v is empty, because the
// target's module isn't known, a rule whose class depends on the module
// gives way to its unknown rule.
func (r Rule) ForModule(v string) (Rule, bool) {
	if v == "" && r.moduleUnknown != "" {
		return ruleByID(r.moduleUnknown), true
	}
	if v != "" && unknownOnly[r.ID] {
		return r, false
	}
	return r, r.Covers(v)
}

// unknownOnly holds the rules that apply only when the target's module
// isn't known: those another rule gives way to then. unassessed also
// applies for other reasons.
var unknownOnly = func() map[string]bool {
	m := map[string]bool{}
	for _, r := range Rules() {
		if r.moduleUnknown != "" && r.moduleUnknown != unassessed.ID {
			m[r.moduleUnknown] = true
		}
	}
	return m
}()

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
	{
		ID: "mldsa-unavailable", Class: ClassNotAllowed, Modules: v10, Package: "crypto/mldsa",
		Reason: "ML-DSA isn't in module v1.0.0 or v1.0.1 (Security Policy 5247). With either, crypto/mldsa is a stub: GenerateKey, NewPrivateKey, NewPublicKey, and Verify always return an error. ML-DSA is approved from v1.26.0.",
		Source: mldsaStub,
		// Only these can run. With no way to make a key, code that calls a
		// key's methods, such as a type switch case for *mldsa.PublicKey,
		// never runs, though the stub's methods would panic.
		fn: func(name string) bool {
			return slices.Contains([]string{"GenerateKey", "NewPrivateKey", "NewPublicKey", "Verify"}, name)
		},
		moduleUnknown: "mldsa-module-unknown",
	},
	outside("protonmail-go-crypto", "github.com/ProtonMail/go-crypto/", "Part of a third-party cryptography module: outside the module", cert5581),
	outside("circl", "github.com/cloudflare/circl/", "Part of a third-party cryptography module: outside the module", cert5581),
	{
		ID: "mldsa-module-unknown", Class: ClassUnknown, Modules: allModules,
		Reason: "ML-DSA is approved from module v1.26.0. With v1.0.0 or v1.0.1, crypto/mldsa is a stub: GenerateKey, NewPrivateKey, NewPublicKey, and Verify always return an error. " + moduleUnknown,
		Source: mldsaStub,
	},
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

const (
	table8    = sp5581 + " Table 8"
	sec27     = sp5581 + " §2.7"
	ciphers   = "https://github.com/golang/go/blob/go1.27.5/src/crypto/cipher"
	rsaSource = "https://github.com/golang/go/blob/go1.27.5/src/crypto/rsa/rsa.go"
	only1000  = "fips140=only accepts any iteration count. The Security Policy requires at least 1,000."
	sp800133  = "https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-133r2.pdf"
)

// v126 covers v1.26.0 only. Security Policy 5247 (v1.0.0 and v1.0.1) has
// the same Table 8, but its §2.7 has none of 5581's numeric PBKDF2 rules.
var v126 = []string{"v1.26.0"}

// v10 covers v1.0.0 and v1.0.1, which share Security Policy 5247 and the
// fips140v1.0 build tag.
var v10 = []string{"v1.0.1", "v1.0.0"}

func notAllowed(id, reason, source string) Rule {
	return Rule{ID: id, Class: ClassNotAllowed, Modules: allModules, Reason: reason, Source: source}
}

func unknown(id, reason, source string) Rule {
	return Rule{ID: id, Class: ClassUnknown, Modules: allModules, Reason: reason, Source: source}
}

// useRules classify how module functions are called, rather than which
// functions are called. The analyzer finds the uses, and RuleByID looks
// them up. RuleFor never matches them.
var useRules = []Rule{
	{
		ID: "gcm-nonce", Class: ClassNotAllowed, Modules: allModules,
		Reason: "AES-GCM encryption with nonces the caller chooses isn't allowed. Use cipher.NewGCMWithRandomNonce, which generates them.",
		Source: table8,
		Only:   "fips140=only rejects these constructors even when the AEAD only decrypts, which the Security Policy allows.",
	},
	unknown("gcm-unknown", "The AEAD has caller-chosen nonces, which aren't allowed for encryption. fipsy can't tell whether it only decrypts, because it leaves the function or is used other than by Seal and Open.", table8),
	{
		ID: "cfb", Class: ClassOutsideModule, Modules: allModules,
		Reason: "CFB mode isn't an approved mode of the module. crypto/cipher implements it outside the module.",
		Source: cert5581,
	},
	{
		ID: "ofb", Class: ClassOutsideModule, Modules: allModules,
		Reason: "OFB mode isn't an approved mode of the module. crypto/cipher implements it outside the module.",
		Source: cert5581,
	},
	{
		ID: "mode-non-aes", Class: ClassOutsideModule, Modules: allModules,
		Reason: "The block isn't AES, so crypto/cipher runs the mode outside the module. The module provides CBC, CTR, and GCM only over AES.",
		Source: ciphers,
	},
	unknown("block-unknown", "fipsy can't tell whether the cipher.Block is AES from crypto/aes.NewCipher. Over another block, the mode runs outside the module, and Encrypt and Decrypt on an AES block are ECB.", table8),
	{
		ID: "ecb", Class: ClassNotAllowed, Modules: allModules,
		Reason: "Calling Encrypt or Decrypt on an AES block directly is ECB, which isn't allowed for encryption or decryption.",
		Source: table8,
		Only:   "fips140=only allows Encrypt and Decrypt on an AES block. Only the Security Policy rejects ECB.",
	},
	{
		ID: "hpke-gcm-nonce", Class: ClassNotAllowed, Modules: v10,
		Reason:        "With module v1.0.0 or v1.0.1, crypto/hpke builds AES-GCM with cipher.NewGCM, whose nonces the caller chooses, and Security Policy 5247 doesn't list HPKE's nonces, so HPKE can't encrypt with AES-GCM in approved mode. From v1.26.0, HPKE uses the module's NewGCMForHPKE.",
		Source:        hpkeAEADv10,
		Only:          "fips140=only rejects HPKE's AES-GCM with v1.0.x even when it only decrypts, which the Security Policy allows.",
		moduleUnknown: "hpke-gcm-module-unknown",
	},
	{
		ID: "hpke-gcm-unknown", Class: ClassUnknown, Modules: v10,
		Reason: "With module v1.0.0 or v1.0.1, HPKE's AES-GCM can decrypt but not encrypt in approved mode. fipsy can't tell whether this AEAD only decrypts, because it's used other than as an argument to hpke.Open or hpke.NewRecipient.",
		Source: hpkeAEADv10,
	},
	unknown("hpke-gcm-module-unknown", "With module v1.0.0 or v1.0.1, HPKE can't encrypt with AES-GCM in approved mode. From v1.26.0, it can. "+moduleUnknown, hpkeAEADv10),
	unknown("hpke-id-unknown", "The HPKE algorithm ID isn't known statically, so fipsy can't tell whether it selects X25519 or ChaCha20-Poly1305, which aren't approved, or, with module v1.0.0 or v1.0.1, AES-GCM, which can't encrypt in approved mode.", hpkeIDs),
	notAllowed("hmac-key", "HMAC keys shorter than 112 bits (14 bytes) aren't allowed.", table8),
	notAllowed("hmac-hash", "HMAC with a hash other than SHA-2 or SHA-3 isn't allowed.", table8),
	unknown("hmac-unknown", "A value that decides whether this HMAC is allowed isn't known statically: the key length (at least 14 bytes) or the hash (SHA-2 or SHA-3).", table8),
	notAllowed("hkdf-secret", "HKDF secrets shorter than 112 bits (14 bytes) aren't allowed.", table8),
	notAllowed("hkdf-hash", "HKDF with a hash other than SHA-2 or SHA-3 isn't allowed.", table8),
	unknown("hkdf-unknown", "A value that decides whether this HKDF is allowed isn't known statically: the secret length (at least 14 bytes) or the hash (SHA-2 or SHA-3).", table8),
	notAllowed("pbkdf2-salt", "PBKDF2 salts shorter than 128 bits (16 bytes) aren't allowed.", table8),
	notAllowed("pbkdf2-hash", "PBKDF2 with a hash other than SHA-2 or SHA-3 isn't allowed.", table8),
	{
		ID: "pbkdf2-key", Class: ClassNotAllowed, Modules: v126,
		Reason: "PBKDF2 derived keys shorter than 112 bits (14 bytes) aren't allowed.",
		Source: sec27,
		Only:   "fips140=only rejects keys under 14 bytes with every module version. Only Security Policy 5581 requires it.",
	},
	{
		ID: "pbkdf2-iterations", Class: ClassNotAllowed, Modules: v126,
		Reason: "PBKDF2 with fewer than 1,000 iterations isn't allowed.",
		Source: sec27,
		Only:   only1000,
	},
	unknown("pbkdf2-unknown", "A value that decides whether this PBKDF2 is allowed isn't known statically: the salt length (at least 16 bytes), the iteration count (at least 1,000), the key length (at least 14 bytes), or the hash (SHA-2 or SHA-3).", table8),
	notAllowed("rsa-key-size", "RSA keys shorter than 2048 bits or with an odd bit length aren't allowed.", table8),
	{
		ID: "rsa-multi-prime", Class: ClassOutsideModule, Modules: allModules,
		Reason: "RSA keys with other than two primes aren't FIPS 186-5 keys. crypto/rsa generates them outside the module.",
		Source: rsaSource,
	},
	notAllowed("rsa-hash", "RSA signatures and OAEP with a hash other than SHA-2 or SHA-3, as the hash or as OAEP's mask (MGF1) hash, aren't allowed.", table8),
	notAllowed("rsa-pss-salt", "RSA-PSS salts longer than the hash output aren't allowed.", table8),
	notAllowed("rsa-pkcs1v15-encryption", "PKCS #1 v1.5 encryption isn't an approved scheme. crypto/rsa pads outside the module and uses the module's RSA operation without its padding, which isn't allowed.", table8),
	unknown("rsa-unknown", "A value that decides whether this RSA operation is allowed isn't known statically: the key size (at least 2048 bits, and even), the hash (SHA-2 or SHA-3), the PSS salt length (at most the hash size), or the padding. fipsy can't see the size of a key parsed or loaded at run time.", table8),
	{
		ID: "ecdsa-hash", Class: ClassNotAllowed, Modules: allModules,
		Reason: "ECDSA signatures with a hash other than SHA-2 or SHA-3 aren't allowed.",
		Source: table8,
		Only:   "fips140=only checks the hash only for deterministic signatures, when the random source is nil.",
	},
	unknown("ecdsa-unknown", "The signer options aren't known statically, so fipsy can't tell whether they name SHA-2 or SHA-3.", table8),
	notAllowed("ed25519ctx", "Ed25519ctx, a context without Ed25519ph's SHA-512, isn't allowed for signing or verification.", table8),
	unknown("ed25519-unknown", "The options aren't known statically, so fipsy can't tell whether they select Ed25519ctx: a context without a hash.", table8),
	notAllowed("rand-custom", "Keys and signatures need randomness from the module's DRBG, which only crypto/rand.Reader provides, and Go uses the caller's random source here.", table8),
	unknown("rand-unknown", "Keys and signatures need randomness from the module's DRBG, which only crypto/rand.Reader provides. fipsy can't tell whether this random source is crypto/rand.Reader, or, for a package that's in no scanned program, whether cryptocustomrand=1 makes Go use it.", table8),
	{
		ID: "key-math-rand", Class: ClassNotAllowed, Modules: allModules,
		Reason: "math/rand or math/rand/v2 wrote into this key, secret, or salt, and neither is an approved RBG. SP 800-133 Rev. 2 requires a key made from random bits to get them from an approved RBG, and SP 800-132 §5.1 requires a PBKDF2 salt at least partly from one.",
		Source: sp800133 + " SP 800-133 Rev. 2 §4",
		Only:   "fips140=only doesn't check where a key, secret, or salt comes from.",
	},
	unknown("key-constant", "This key, secret, or salt is a constant in the source. SP 800-133 Rev. 2 requires a key made from random bits to get them from an approved RBG, and SP 800-132 §5.1 requires a PBKDF2 salt at least partly from one. fipsy can't tell how a constant was made, and the certificate gives no assurance for keys loaded from outside the module.", sp800133+" SP 800-133 Rev. 2 §4"),
}

// Exemption is a type that implements an interface an implementation rule
// covers but isn't cryptography, or only wraps cryptography that a rule
// classifies where it's made.
type Exemption struct {
	// Type is the type's package path and name, such as
	// "github.com/cespare/xxhash/v2.Digest".
	Type   string `json:"type"`
	Reason string `json:"reason"`
	Source string `json:"source"`
}

// interfaceRules classify types outside the standard library that implement
// a cryptography interface: a hash or MAC, or a cipher or mode, of their own.
// The analyzer finds them, and InterfaceRule looks them up. RuleFor never
// matches them.
var interfaceRules = []Rule{
	{
		ID: "hash-implementation", Class: ClassUnknown, Modules: allModules,
		Reason: "A type outside the standard library implements hash.Hash. If it's a cryptographic hash or MAC, it runs outside the module. fipsy can't tell whether it is, because checksums such as CRC-32 and xxHash implement hash.Hash too.",
		Source: cert5581,
		Exempt: []Exemption{
			{
				Type:   "github.com/cespare/xxhash/v2.Digest",
				Reason: "xxHash (XXH64), which its authors describe as a non-cryptographic hash.",
				Source: "https://github.com/Cyan4973/xxHash",
			},
			{
				Type:   "github.com/klauspost/compress/zstd/internal/xxhash.Digest",
				Reason: "A copy of github.com/cespare/xxhash's xxHash (XXH64), a non-cryptographic hash.",
				Source: "https://github.com/klauspost/compress/blob/v1.20.2/zstd/internal/xxhash/xxhash.go",
			},
			{
				Type:   "github.com/ulikunitz/xz.crc32Hash",
				Reason: "Writes the CRC-32 that it wraps, which xz makes with hash/crc32.NewIEEE, in little-endian order.",
				Source: "https://github.com/ulikunitz/xz/blob/v0.5.15/crc.go",
			},
			{
				Type:   "github.com/ulikunitz/xz.crc64Hash",
				Reason: "Writes the CRC-64 that it wraps, which xz makes with hash/crc64.New, in little-endian order.",
				Source: "https://github.com/ulikunitz/xz/blob/v0.5.15/crc.go",
			},
			{
				Type:   "github.com/ulikunitz/xz.noneHash",
				Reason: "xz's \"none\" check, which computes nothing and returns its input unchanged.",
				Source: "https://github.com/ulikunitz/xz/blob/v0.5.15/none-check.go",
			},
			{
				Type:   "github.com/aliyun/aliyun-oss-go-sdk/oss.digest",
				Reason: "CRC-64, computed with hash/crc64.Update.",
				Source: "https://github.com/aliyun/aliyun-oss-go-sdk/blob/v2.2.7/oss/crc.go",
			},
			{
				Type:   "golang.org/x/crypto/ssh.truncatingMAC",
				Reason: "Truncates the output of an HMAC that ssh makes with crypto/hmac.New, a use fipsy classifies where it's made.",
				Source: "https://github.com/golang/crypto/blob/v0.59.0/ssh/mac.go",
			},
		},
	},
	{
		ID: "cipher-implementation", Class: ClassUnknown, Modules: allModules,
		Reason: "A type outside the standard library implements cipher.Block, cipher.Stream, cipher.BlockMode, or cipher.AEAD, so it may be a cipher or mode that runs outside the module. fipsy can't tell what it computes.",
		Source: cert5581,
		Exempt: []Exemption{
			{
				Type:   "golang.org/x/crypto/ssh.noneCipher",
				Reason: "SSH's \"none\" cipher, which copies its input unchanged.",
				Source: "https://github.com/golang/crypto/blob/v0.59.0/ssh/cipher.go",
			},
		},
	},
}

// interfaceRuleIDs maps the interfaces the analyzer looks for to the ID of
// the rule that classifies their implementations.
var interfaceRuleIDs = map[string]string{
	"hash.Hash":               "hash-implementation",
	"crypto/cipher.Block":     "cipher-implementation",
	"crypto/cipher.Stream":    "cipher-implementation",
	"crypto/cipher.BlockMode": "cipher-implementation",
	"crypto/cipher.AEAD":      "cipher-implementation",
}

// InterfaceRule returns the rule for a type outside the standard library
// that implements iface, such as "hash.Hash" or "crypto/cipher.Block". ok is
// false for another interface, or when the rule exempts typ, the type's
// package path and name.
func InterfaceRule(iface, typ string) (r Rule, ok bool) {
	id, ok := interfaceRuleIDs[iface]
	if !ok {
		return Rule{}, false
	}
	r = ruleByID(id)
	if slices.ContainsFunc(r.Exempt, func(e Exemption) bool { return e.Type == typ }) {
		return Rule{}, false
	}
	return r, true
}

// Classified reports whether a rule that RuleFor checks covers package pkg,
// such as golang.org/x/crypto/blake2b or golang.org/x/crypto/sha3. Its types
// need no interface rule: calls to the functions that make them are uses
// already.
func Classified(pkg string) bool {
	return slices.ContainsFunc(rules, func(r Rule) bool { return r.matches(pkg) })
}

// approvedRules are the approved services of each module, from its Security
// Policy: the algorithm in Table 6 (Approved Algorithms) and the service in
// Table 14 of 5581 or Table 12 of 5247 (Approved Services). A use gets one
// only when the analyzer has no finding for it and every argument check that
// covers its function passed. A service that depends on state the whole
// program can change is approved only with evidence about every program
// that links the use: crypto/rand.Reader that nothing replaces, and a
// crypto.Hash that nothing outside the standard library registers.
var approvedRules = []Rule{
	approved("sha256-5581", v126, "crypto/sha256", sha2v126, sha256Funcs...),
	approved("sha512-5581", v126, "crypto/sha512", sha2v126, sha512Funcs...),
	approved("sha3-5581", v126, "crypto/sha3", sha3v126, sha3Funcs...),
	approved("hash-new-5581", v126, "crypto", hashNew+v126Digest, "Hash.New"),
	approved("hmac-5581", v126, "crypto/hmac", hmacv126, "New"),
	approved("sha256-5247", v10, "crypto/sha256", sha2v10, sha256Funcs...),
	approved("sha512-5247", v10, "crypto/sha512", sha2v10, sha512Funcs...),
	approved("sha3-5247", v10, "crypto/sha3", sha3v10, sha3Funcs...),
	approved("hash-new-5247", v10, "crypto", hashNew+v10Digest, "Hash.New"),
	approved("shake-5581", v126, "crypto/sha3", shake+v126XOF, shakeFuncs...),
	approved("shake-5247", v10, "crypto/sha3", shake+v10XOF, shakeFuncs...),
	approved("x-shake-5581", v126, "golang.org/x/crypto/sha3", xShake+v126XOF+forwards, "ShakeSum128", "ShakeSum256"),
	approved("x-shake-5247", v10, "golang.org/x/crypto/sha3", xShake+v10XOF+forwards, "ShakeSum128", "ShakeSum256"),
	approved("hmac-5247", v10, "crypto/hmac", hmacv10, "New"),
	approved("hkdf-5581", v126, "crypto/hkdf", hkdfv126, hkdfFuncs...),
	approved("pbkdf2-5581", v126, "crypto/pbkdf2", pbkdf2v126, "Key"),
	approved("hkdf-5247", v10, "crypto/hkdf", hkdfv10, hkdfFuncs...),
	approved("pbkdf2-5247", v10, "crypto/pbkdf2", pbkdf2v10, "Key"),
	// x/crypto's Extract and Key are approved only at the versions that
	// forward to the standard library: RuleFor reports them before that,
	// and when the version isn't known.
	approved("x-hkdf-5581", v126, "golang.org/x/crypto/hkdf", hkdfv126+forwards, "Extract"),
	approved("x-pbkdf2-5581", v126, "golang.org/x/crypto/pbkdf2", pbkdf2v126+forwards, "Key"),
	approved("x-hkdf-5247", v10, "golang.org/x/crypto/hkdf", hkdfv10+forwards, "Extract"),
	approved("x-pbkdf2-5247", v10, "golang.org/x/crypto/pbkdf2", pbkdf2v10+forwards, "Key"),
	approved("aes-5581", v126, "crypto/cipher", aesv126, aesFuncs...),
	approved("aes-5247", v10, "crypto/cipher", aesv10, aesFuncs...),
	approved("rsa-keygen-5581", v126, "crypto/rsa", rsaKeygen+v126Keygen, "GenerateKey", "GenerateMultiPrimeKey"),
	approved("ecdsa-keygen-5581", v126, "crypto/ecdsa", ecdsaKeygen+v126Keygen, "GenerateKey"),
	approved("ed25519-keygen-5581", v126, "crypto/ed25519", ed25519Keygen+v126Keygen, "GenerateKey"),
	approved("x-ed25519-keygen-5581", v126, "golang.org/x/crypto/ed25519", ed25519Keygen+v126Keygen+forwards, "GenerateKey"),
	approved("mldsa-keygen-5581", v126, "crypto/mldsa", mldsaKeygen, "GenerateKey"),
	approved("rsa-keygen-5247", v10, "crypto/rsa", rsaKeygen+v10Keygen, "GenerateKey", "GenerateMultiPrimeKey"),
	approved("ecdsa-keygen-5247", v10, "crypto/ecdsa", ecdsaKeygen+v10Keygen, "GenerateKey"),
	approved("ed25519-keygen-5247", v10, "crypto/ed25519", ed25519Keygen+v10Keygen, "GenerateKey"),
	approved("x-ed25519-keygen-5247", v10, "golang.org/x/crypto/ed25519", ed25519Keygen+v10Keygen+forwards, "GenerateKey"),
	approved("rsa-sig-5581", v126, "crypto/rsa", rsaSig+v126Sig, rsaSigFuncs...),
	approved("ecdsa-sig-5581", v126, "crypto/ecdsa", ecdsaSig+v126Sig, ecdsaSigFuncs...),
	approved("ed25519-sig-5581", v126, "crypto/ed25519", ed25519Sig+v126Sig+keyOrigin, ed25519SigFuncs...),
	approved("x-ed25519-sig-5581", v126, "golang.org/x/crypto/ed25519", ed25519Sig+v126Sig+keyOrigin+forwards, "Sign", "Verify"),
	approved("mldsa-sig-5581", v126, "crypto/mldsa", mldsaSig, mldsaSigFuncs...),
	approved("rsa-sig-5247", v10, "crypto/rsa", rsaSig+v10Sig, rsaSigFuncs...),
	approved("ecdsa-sig-5247", v10, "crypto/ecdsa", ecdsaSig+v10Sig, ecdsaSigFuncs...),
	approved("ed25519-sig-5247", v10, "crypto/ed25519", ed25519Sig+v10Sig+keyOrigin, ed25519SigFuncs...),
	approved("x-ed25519-sig-5247", v10, "golang.org/x/crypto/ed25519", ed25519Sig+v10Sig+keyOrigin+forwards, "Sign", "Verify"),
	approved("ecdh-5581", v126, "crypto/ecdh", ecdh+v126ECDH, ecdhFuncs...),
	approved("ecdh-5247", v10, "crypto/ecdh", ecdh+v10ECDH, ecdhFuncs...),
	approved("mlkem-5581", v126, "crypto/mlkem", mlkemv126, mlkemFuncs...),
	approved("mlkem-5247", v10, "crypto/mlkem", mlkemv10, mlkemFuncs...),
}

var (
	sha256Funcs = []string{"New", "New224", "Sum224", "Sum256"}
	sha512Funcs = []string{"New", "New384", "New512_224", "New512_256", "Sum384", "Sum512", "Sum512_224", "Sum512_256"}
	// SHAKE and cSHAKE are the Extendable Output service, not Message
	// Digest. Of SHA3's methods, those that hash or describe the hash:
	// marshaling and cloning its state aren't the service.
	sha3Funcs = []string{
		"New224", "New256", "New384", "New512", "Sum224", "Sum256", "Sum384", "Sum512",
		"(*SHA3).Write", "(*SHA3).Sum", "(*SHA3).Reset", "(*SHA3).Size", "(*SHA3).BlockSize",
	}
	// SHAKE and cSHAKE where the output length is known: the one-shot sums,
	// and Read. A constructor, like aes.NewCipher, sets up the service
	// without choosing the length, and neither do Write and Reset.
	shakeFuncs    = []string{"SumSHAKE128", "SumSHAKE256", "(*SHAKE).Read"}
	hkdfFuncs     = []string{"Key", "Extract", "Expand"}
	rsaSigFuncs   = []string{"SignPKCS1v15", "VerifyPKCS1v15", "SignPSS", "VerifyPSS", "(*PrivateKey).Sign"}
	ecdsaSigFuncs = []string{"SignASN1", "Sign", "VerifyASN1", "Verify", "(*PrivateKey).Sign"}
	// Sign and Verify are pure Ed25519. PrivateKey.Sign and
	// VerifyWithOptions are approved only with options for pure Ed25519 or
	// Ed25519ph, not Ed25519ctx (Security Policy Table 8).
	ed25519SigFuncs = []string{"Sign", "Verify", "VerifyWithOptions", "PrivateKey.Sign"}
	mldsaSigFuncs   = []string{"(*PrivateKey).Sign", "(*PrivateKey).SignDeterministic", "Verify"}
	// Key generation and the shared secret. GenerateKey is a method of the
	// ecdh.Curve interface, approved only on a curve fipsy traces.
	ecdhFuncs = []string{"Curve.GenerateKey", "(*PrivateKey).ECDH"}
	// Modes over a block from crypto/aes.NewCipher, and NewGCM only when
	// the AEAD only decrypts. The block's own Encrypt and Decrypt are ECB,
	// and aes.NewCipher makes a key schedule, not the service.
	aesFuncs = []string{"NewCBCEncrypter", "NewCBCDecrypter", "NewCTR", "NewGCMWithRandomNonce", "NewGCM"}
	// Key generation from the module's DRBG, the encapsulation key's check
	// when it's parsed, encapsulation, and decapsulation. Table 14's ML-KEM
	// Key Generation service has no inputs, so a key from the caller's
	// seed (NewDecapsulationKey768), whose source fipsy can't see, isn't
	// it, and nor is deriving the encapsulation key from a decapsulation
	// key fipsy can't trace. Encoding a key and wrapping one as a
	// crypto.Encapsulator aren't services either.
	mlkemFuncs = []string{
		"GenerateKey768", "GenerateKey1024",
		"NewEncapsulationKey768", "NewEncapsulationKey1024",
		"(*DecapsulationKey768).Decapsulate", "(*DecapsulationKey1024).Decapsulate",
		"(*EncapsulationKey768).Encapsulate", "(*EncapsulationKey1024).Encapsulate",
	}
)

const (
	sha2v126 = "SHA-2 (SHA2-224, SHA2-256, SHA2-384, SHA2-512, SHA2-512/224, SHA2-512/256): the Message Digest service of module v1.26.0, CAVP A8028 (Security Policy 5581 Table 6 and Table 14)."
	sha3v126 = "SHA-3 (SHA3-224, SHA3-256, SHA3-384, SHA3-512): the Message Digest service of module v1.26.0, CAVP A8028 (Security Policy 5581 Table 6 and Table 14)."
	hmacv126 = "HMAC with SHA-2 or SHA-3 and a key of at least 112 bits: the Message Authentication service of module v1.26.0, CAVP A8028 (Security Policy 5581 Table 6 and Table 14)." + keyOriginNote
	sha2v10  = "SHA-2 (SHA2-224, SHA2-256, SHA2-384, SHA2-512, SHA2-512/224, SHA2-512/256): the Message Digest service of modules v1.0.0 and v1.0.1, CAVP A6650 and A8668 (Security Policy 5247 Table 6 and Table 12)."
	sha3v10  = "SHA-3 (SHA3-224, SHA3-256, SHA3-384, SHA3-512): the Message Digest service of modules v1.0.0 and v1.0.1, CAVP A6650 and A8668 (Security Policy 5247 Table 6 and Table 12)."
	hmacv10  = "HMAC with SHA-2 or SHA-3 and a key of at least 112 bits: the Message Authentication service of modules v1.0.0 and v1.0.1, CAVP A6650 and A8668 (Security Policy 5247 Table 6 and Table 12)." + keyOriginNote

	// The standard library registers its own SHA-2 and SHA-3, which are
	// the module's.
	hashNew    = "SHA-2 or SHA-3 from (crypto.Hash).New, which returns the implementation registered last, from a package that imports the standard library package that registers the hash, so it's registered first, in programs where no package outside the standard library registers one for it or can change the registry otherwise"
	v126Digest = ": the Message Digest service of module v1.26.0, CAVP A8028 (Security Policy 5581 Table 6 and Table 14)."
	v10Digest  = ": the Message Digest service of modules v1.0.0 and v1.0.1, CAVP A6650 and A8668 (Security Policy 5247 Table 6 and Table 12)."

	hkdfv126   = "HKDF (KDA HKDF SP 800-56Cr1) with SHA-2 or SHA-3 and a secret of at least 112 bits: the Key Derivation Function service of module v1.26.0, CAVP A8028 (Security Policy 5581 Table 6 and Table 14)." + keyOriginNote
	pbkdf2v126 = "PBKDF2 (SP 800-132) with SHA-2 or SHA-3, a salt of at least 128 bits, at least 1,000 iterations, and a key of at least 112 bits: the Key Derivation Function service of module v1.26.0, CAVP A8028 (Security Policy 5581 Table 6, Table 14, and §2.7)." + keyOriginNote
	mlkemv126  = "ML-KEM-768 and ML-KEM-1024 (FIPS 203): the ML-KEM Key Generation, KEM Encap, and KEM Decap services of module v1.26.0, CAVP A8028 (Security Policy 5581 Table 6 and Table 14). Key generation is approved only from the module's DRBG. fipsy doesn't check where an encapsulation or decapsulation key comes from, and the certificate gives no assurance for keys loaded from outside the module."
	hkdfv10    = "HKDF (KDA HKDF SP 800-56Cr1) with SHA-2 or SHA-3 and a secret of at least 112 bits: the Key Derivation Function service of modules v1.0.0 and v1.0.1, CAVP A6650 and A8668 (Security Policy 5247 Table 6 and Table 12)." + keyOriginNote
	pbkdf2v10  = "PBKDF2 (SP 800-132) with SHA-2 or SHA-3, a salt of at least 128 bits, at least 1,000 iterations, and a key of at least 112 bits: the Key Derivation Function service of modules v1.0.0 and v1.0.1, CAVP A6650 and A8668 (Security Policy 5247 Table 6 and Table 12). Security Policy 5247 doesn't set the iteration count or key length, so fipsy approves only what 5581 and SP 800-132 allow, and fips140=only rejects a shorter key." + keyOriginNote
	mlkemv10   = "ML-KEM-768 and ML-KEM-1024 (FIPS 203): ML-KEM key generation, encapsulation, and decapsulation in modules v1.0.0 and v1.0.1, CAVP A6650 and A8668 (Security Policy 5247 Table 6 and §2.10). 5247's approved services have no ML-KEM row of their own. Key generation is approved only from the module's DRBG. fipsy doesn't check where an encapsulation or decapsulation key comes from, and the certificate gives no assurance for keys loaded from outside the module."
	forwards   = " golang.org/x/crypto forwards to the standard library at this version."
	// keyOriginNote is where a symmetric key, an HKDF secret, or a PBKDF2
	// salt comes from, which SP 800-133 Rev. 2 and SP 800-132 govern.
	keyOriginNote = " A key, secret, or salt that fipsy traces to math/rand or to a constant isn't approved (key-math-rand, key-constant). fipsy doesn't check where any other comes from, and the certificate gives no assurance for keys loaded from outside the module."

	rsaKeygen     = "RSA key generation (FIPS 186-5) with a 2,048-, 3,072-, or 4,096-bit modulus, the sizes CAVP tested, and two primes, with randomness from the module's DRBG: Go ignores the caller's source in a program with cryptocustomrand off, and otherwise reads it, which is the DRBG only for crypto/rand.Reader in programs where nothing can replace that variable"
	ecdsaKeygen   = "ECDSA key generation (FIPS 186-5) on P-224, P-256, P-384, or P-521, with randomness from the module's DRBG: Go ignores the caller's source in a program with cryptocustomrand off, and otherwise reads it, which is the DRBG only for crypto/rand.Reader in programs where nothing can replace that variable"
	ed25519Keygen = "EdDSA key generation (FIPS 186-5) on Ed25519 with randomness from the module's DRBG: Go reads the caller's source, and nil is the DRBG with cryptocustomrand off, while crypto/rand.Reader, which nil means with cryptocustomrand=1, is the DRBG only in programs where nothing can replace that variable"
	v126Keygen    = ": the Key Generation service of module v1.26.0, CAVP A8028 (Security Policy 5581 Table 6 and Table 14)."
	v10Keygen     = ": the Key Generation service of modules v1.0.0 and v1.0.1, CAVP A6650 and A8668 (Security Policy 5247 Table 6 and Table 12)."
	mldsaKeygen   = "ML-DSA key generation (FIPS 204) with ML-DSA-44, ML-DSA-65, or ML-DSA-87: the ML-DSA Key Generation service of module v1.26.0, CAVP A8028 (Security Policy 5581 Table 6 and Table 14)."

	shake   = "SHAKE128, SHAKE256, cSHAKE128, and cSHAKE256 (FIPS 202, SP 800-185) with an output of 2 to 8,192 bytes, the lengths CAVP tested, from SumSHAKE128 or SumSHAKE256 or from a single Read of a SHAKE that nothing else reads or copies"
	xShake  = "SHAKE128 and SHAKE256 (FIPS 202) with an output of 2 to 8,192 bytes, the lengths CAVP tested"
	v126XOF = ": the Extendable Output Function service of module v1.26.0, CAVP A8028 (Security Policy 5581 Table 6 and Table 14)."
	v10XOF  = ": the Extendable Output Function service of modules v1.0.0 and v1.0.1, CAVP A6650 and A8668 (Security Policy 5247 Table 6 and Table 12)."

	rsaSig     = "RSA signature generation and verification (FIPS 186-5) with PKCS #1 v1.5 or PSS padding, SHA2-224, SHA2-256, SHA2-384, or SHA2-512, and a key from RSA key generation with a 2,048-, 3,072-, or 4,096-bit modulus and two primes, the combinations CAVP tested, and, to sign, randomness from the module's DRBG, as that key generation's own approval needs. Table 6's hash-pair cell shows only SHA2-224, and Go's ACVP registration for the module lists all four. PSS also needs a salt as long as the hash, the only length CAVP tested, a hash from (crypto.Hash).New that every program keeps the standard library's registration for, and, for signing, a salt from the module's DRBG: crypto/rand.Reader in programs where nothing can replace that variable, which Go reads whatever cryptocustomrand is"
	ecdsaSig   = "ECDSA signature generation and verification (FIPS 186-5) with a key from ECDSA key generation on P-224, P-256, P-384, or P-521 and a digest from SHA-2 or SHA-3 in the module. To sign, the key's generation needs randomness from the module's DRBG, as that key generation's own approval does, and so does the signature: Go ignores the caller's source in a program with cryptocustomrand off, and otherwise reads it, which is the DRBG only for crypto/rand.Reader in programs where nothing can replace that variable. A deterministic signature (PrivateKey.Sign with a nil source) needs instead options that name the SHA-2 or SHA-3 hash that made the digest, as Go requires, and that every program keeps the standard library's registration for, because the signature uses that hash from (crypto.Hash).New"
	ed25519Sig = "EdDSA signature generation and verification (FIPS 186-5) on Ed25519, pure or prehashed (Ed25519ph). Ed25519ctx isn't approved (Table 8)"
	v126Sig    = ": the Digital Signature service of module v1.26.0, CAVP A8028 (Security Policy 5581 Table 6 and Table 14)."
	v10Sig     = ": the Digital Signature service of modules v1.0.0 and v1.0.1, CAVP A6650 and A8668 (Security Policy 5247 Table 6 and Table 12)."
	keyOrigin  = " fipsy doesn't check where the key comes from, and the certificate gives no assurance for keys loaded from outside the module."
	mldsaSig   = "ML-DSA signature generation, hedged or deterministic, and verification (FIPS 204) with ML-DSA-44, ML-DSA-65, or ML-DSA-87, of a message with a context or of an external μ: the ML-DSA Hedged Sign, Deterministic Sign, and Signature Verification services of module v1.26.0, CAVP A8028 (Security Policy 5581 Table 6 and Table 14). Signing uses the module's DRBG whatever io.Reader it's given." + keyOrigin

	ecdh       = "ECDH key generation and shared secret computation (KAS-ECC-SSC, SP 800-56A Rev. 3) on P-256, P-384, or P-521, with the curve traced to crypto/ecdh.P256, P384, or P521 and the private key from GenerateKey on it, with randomness from the module's DRBG: Go ignores the caller's source in a program with cryptocustomrand off, and otherwise reads it, which is the DRBG only for crypto/rand.Reader in programs where nothing can replace that variable"
	v126ECDH   = ": the Key Generation and Key Agreement services of module v1.26.0, CAVP A8028 (Security Policy 5581 Table 6, Table 14, and §2.10)." + ecdhLimits
	v10ECDH    = ": the Key Generation and Key Agreement services of modules v1.0.0 and v1.0.1, CAVP A6650 and A8668 (Security Policy 5247 Table 6, Table 12, and §2.10)." + ecdhLimits
	ecdhLimits = " Table 8 doesn't allow a shared secret from a key a non-approved DRBG made, so a key loaded with NewPrivateKey is unassessed. §2.10 leaves deriving keys from the shared secret to the application."

	aesv126 = "AES-CBC and AES-CTR (SP 800-38A), and AES-GCM (SP 800-38D) with random nonces from the module or for decryption only, over a block from crypto/aes.NewCipher: the Data Encryption, Decryption service of module v1.26.0, CAVP A8028 (Security Policy 5581 Table 6, Table 8, Table 14, and §2.7). §2.7 allows no more than 2³² encryptions with one key and random nonces, which fipsy doesn't check." + keyOriginNote
	aesv10  = "AES-CBC and AES-CTR (SP 800-38A), and AES-GCM (SP 800-38D) with random nonces from the module or for decryption only, over a block from crypto/aes.NewCipher: the Data Encryption, Decryption service of modules v1.0.0 and v1.0.1, CAVP A6650 and A8668 (Security Policy 5247 Table 6, Table 8, Table 12, and §2.7). §2.7 allows no more than 2³² encryptions with one key and random nonces, which fipsy doesn't check." + keyOriginNote
)

// approved returns an approved-service rule. With the target's module
// unknown, the use is unassessed instead.
func approved(id string, modules []string, pkg, reason string, fns ...string) Rule {
	source := sp5581 + " Table 6"
	if slices.Equal(modules, v10) {
		source = sp5247 + " Table 6"
	}
	return Rule{
		ID: id, Class: ClassApproved, Modules: modules, Package: pkg, Reason: reason, Source: source,
		Functions: fns, moduleUnknown: unassessed.ID,
	}
}

// ApprovedRule returns the approved-service rule for function fn of package
// pkg, both as in a Go symbol name, with module version v. ok is false when
// v is empty: with the target's module unknown, nothing is approved.
func ApprovedRule(pkg, fn, v string) (r Rule, ok bool) {
	if v == "" {
		return Rule{}, false
	}
	for _, r := range approvedRules {
		if r.matches(pkg) && r.Covers(v) && slices.Contains(r.Functions, fn) {
			return r, true
		}
	}
	return Rule{}, false
}

// unassessed is the rule for a use that no other rule flags. Argument
// checks may have passed, as for an HMAC key that's long enough.
var unassessed = Rule{
	ID: "unassessed", Class: ClassUnassessed, Modules: allModules,
	Reason: "No rule flags this use, but fipsy has no basis to classify it as an approved service of the module, so it hasn't judged it.",
	Source: classification,
}

const classification = "https://yakdriver.github.io/fipsy/uses.html#classes"

// UnassessedRule returns the rule for a use of a function in a package that
// Inventoried accepts, when no other rule covers it.
func UnassessedRule() Rule {
	return unassessed
}

// Inventoried reports whether every use of a function in package pkg is
// listed: pkg is crypto, a package below it, or a package of
// golang.org/x/crypto.
func Inventoried(pkg string) bool {
	return pkg == "crypto" || strings.HasPrefix(pkg, "crypto/") || strings.HasPrefix(pkg, "golang.org/x/crypto/")
}

// Reasons a reference to a function of a package that Inventoried accepts,
// which no rule covers, isn't a use. Omitted returns them.
const (
	// OmittedInternal is a golang.org/x/crypto package's reference to a
	// function of its own, such as ssh calling ssh.Marshal. The use is the
	// reference into the package.
	OmittedInternal = "x-crypto-internal"
	// OmittedStatus is a reference to a crypto/fips140 function that
	// reports the mode and computes nothing.
	OmittedStatus = "fips140-status"
)

// fips140Status are the crypto/fips140 functions that report the mode.
// WithoutEnforcement isn't one: it changes what fips140=only allows.
var fips140Status = []string{"Enabled", "Enforced", "Version"}

// Omitted returns why a reference from package from to function fn of
// package pkg, both as in a Go symbol name, isn't a use. ok is false when
// it's a use: when a rule covers fn for any module, as RuleFor or an
// approved service does, whatever the target's module is. deps is as for
// RuleFor.
func Omitted(from, pkg, fn string, deps map[string]string) (reason string, ok bool) {
	if _, ok := RuleFor(pkg, fn, deps); ok {
		return "", false
	}
	if slices.ContainsFunc(approvedRules, func(r Rule) bool { return r.matches(pkg) && slices.Contains(r.Functions, fn) }) {
		return "", false
	}
	switch {
	case from == pkg && strings.HasPrefix(pkg, xCrypto+"/"):
		return OmittedInternal, true
	case pkg == "crypto/fips140" && slices.Contains(fips140Status, fn):
		return OmittedStatus, true
	}
	return "", false
}

// RuleByID returns the rule with the given ID, from Rules.
func RuleByID(id string) (Rule, bool) {
	for _, r := range Rules() {
		if r.ID == id {
			return r, true
		}
	}
	return Rule{}, false
}

// Rules returns every rule: those RuleFor checks, in order, the rule for C
// symbols in a binary, the use rules, the interface rules, the approved
// services, and the rule for unassessed uses.
func Rules() []Rule {
	return slices.Concat(rules, []Rule{cCrypto}, useRules, interfaceRules, approvedRules, []Rule{unassessed})
}

// SourceRules returns the rules that apply to source with module version
// v, in Rules order, each once. With v empty, a rule whose class depends on
// the module is replaced by its unknown rule (Rule.ForModule). The rule for
// C symbols applies only to binaries.
func SourceRules(v string) []Rule {
	var out []Rule
	seen := map[string]bool{}
	for _, r := range Rules() {
		u, ok := r.ForModule(v)
		if !ok || seen[u.ID] || u.ID == cCrypto.ID {
			continue
		}
		seen[u.ID] = true
		out = append(out, u)
	}
	return out
}

// LinkedRules returns the rules ClassifyLinked applies: the outside-module
// rules for packages, then the rule for C symbols.
func LinkedRules() []Rule {
	var out []Rule
	for _, r := range rules {
		if r.Package != "" && r.Class == ClassOutsideModule {
			out = append(out, r)
		}
	}
	return append(out, cCrypto)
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

// Implements reports whether a rule classifies every function of the
// package at pkg as outside the module, as for golang.org/x/crypto/cast5
// or github.com/ProtonMail/go-crypto/openpgp. A call into such a package is
// a use. The package's own references to cryptography are part of what that
// use classifies, not uses of their own.
func Implements(pkg string) bool {
	_, ok := ImplementationRule(pkg)
	return ok
}

// ImplementationRule returns the rule that classifies every function of the
// package at pkg as outside the module, if there is one.
func ImplementationRule(pkg string) (Rule, bool) {
	for _, r := range rules {
		if r.Class == ClassOutsideModule && r.fn == nil && len(r.forwards) == 0 && r.matches(pkg) {
			return r, true
		}
	}
	return Rule{}, false
}

// Forwards reports whether function fn of package pkg, as in a Go symbol
// name, is a golang.org/x/crypto function that forwards to the standard
// library at the version in deps, which is as for RuleFor. Its body is the
// call it forwards, with its caller's arguments, so the caller's call is the
// use, and the body's references aren't uses of their own. Only the rule's
// own package forwards, not the packages below it.
func Forwards(pkg, fn string, deps map[string]string) bool {
	return slices.ContainsFunc(rules, func(r Rule) bool {
		if len(r.forwards) == 0 || pkg != strings.TrimSuffix(r.Package, "/") || !r.forwardsFn(fn) {
			return false
		}
		v, _ := provider(deps, xCrypto, pkg)
		return !versionBefore(v, r.forwardsFrom)
	})
}

// xCrypto is the module whose packages forward to the standard library at
// some versions.
const xCrypto = "golang.org/x/crypto"

// provider returns the version in deps of module, which can provide package
// pkg, and whether any module in deps can: one whose path is pkg's or a
// prefix of it. When a module other than module can, the version is "",
// which counts as one fipsy doesn't know.
func provider(deps map[string]string, module, pkg string) (v string, listed bool) {
	v = deps[module]
	for m := range deps {
		if pkg == m || strings.HasPrefix(pkg, m+"/") {
			listed = true
			if m != module {
				v = ""
			}
		}
	}
	return v, listed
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
		if r.forwardsFn(fn) {
			if v, _ := provider(deps, xCrypto, pkg); !versionBefore(v, r.forwardsFrom) {
				return Rule{}, false
			}
		}
		return r, true
	}
	return Rule{}, false
}

// approvedHashes are the crypto.Hash constants that fips140=only allows,
// with their output sizes in bytes.
var approvedHashes = map[string]int{
	"SHA224": 28, "SHA256": 32, "SHA384": 48, "SHA512": 64,
	"SHA3_224": 28, "SHA3_256": 32, "SHA3_384": 48, "SHA3_512": 64,
	"SHA512_224": 28, "SHA512_256": 32,
}

// approvedHashRegistrars map the approved hashes to the standard library
// package whose init registers the module's implementation. Without it in
// the program, (crypto.Hash).New panics.
var approvedHashRegistrars = map[string]string{
	"SHA224": "crypto/sha256", "SHA256": "crypto/sha256",
	"SHA384": "crypto/sha512", "SHA512": "crypto/sha512", "SHA512_224": "crypto/sha512", "SHA512_256": "crypto/sha512",
	"SHA3_224": "crypto/sha3", "SHA3_256": "crypto/sha3", "SHA3_384": "crypto/sha3", "SHA3_512": "crypto/sha3",
}

// ApprovedHashes returns the names of the crypto.Hash constants that
// ApprovedHash accepts, sorted.
func ApprovedHashes() []string {
	return slices.Sorted(maps.Keys(approvedHashes))
}

// ApprovedHashRegistrar returns the standard library package that registers
// the approved hash name, such as "crypto/sha256" for "SHA256", or "" for
// another name.
func ApprovedHashRegistrar(name string) string {
	return approvedHashRegistrars[name]
}

// MinApprovedHashSize is the smallest output, in bytes, of an approved hash.
const MinApprovedHashSize = 28

// RSAKeyBits are the RSA key sizes CAVP tested for key generation
// (Security Policy 5581 and 5247 Table 6). Other sizes of at least 2,048
// bits break no rule, but they're no basis for approval.
var RSAKeyBits = []int{2048, 3072, 4096}

// RSASignatureHashes are the hashes, by crypto.Hash constant name, that
// CAVP tested for RSA signatures with each modulus in RSAKeyBits. Security
// Policy 5581 and 5247 Table 6 show only SHA2-224 in the hash-pair cell,
// and Go's ACVP registration for both modules
// (crypto/internal/fips140test/acvp_capabilities_fips140v1.0.json and
// acvp_capabilities_fips140v1.26.json) lists these four.
var RSASignatureHashes = []string{"SHA224", "SHA256", "SHA384", "SHA512"}

// ECDSACurves are the crypto/elliptic curves of ECDSA key generation
// (Security Policy 5581 and 5247 Table 6), by full function name.
var ECDSACurves = []string{"crypto/elliptic.P224", "crypto/elliptic.P256", "crypto/elliptic.P384", "crypto/elliptic.P521"}

// ECDHCurves are crypto/ecdh's curves in the module, all of which
// KAS-ECC-SSC covers (Security Policy 5581 and 5247 Table 6), by full
// function name. crypto/ecdh has no P-224.
var ECDHCurves = []string{"crypto/ecdh.P256", "crypto/ecdh.P384", "crypto/ecdh.P521"}

// MLDSAParameters are ML-DSA's parameter sets, all of which ML-DSA key
// generation covers (Security Policy 5581 Table 6), by full function name.
// A zero Parameters isn't one.
var MLDSAParameters = []string{"crypto/mldsa.MLDSA44", "crypto/mldsa.MLDSA65", "crypto/mldsa.MLDSA87"}

// XOFConstructors make a SHAKE or cSHAKE, whose output Read returns.
var XOFConstructors = []string{"crypto/sha3.NewSHAKE128", "crypto/sha3.NewSHAKE256", "crypto/sha3.NewCSHAKE128", "crypto/sha3.NewCSHAKE256"}

// The output lengths, in bytes, that CAVP tested for SHAKE and cSHAKE: 16
// to 65,536 bits in steps of 8 (Security Policy 5581 and 5247 Table 6).
const (
	XOFMinBytes = 2
	XOFMaxBytes = 8192
)

// XOFLength reports whether n bytes is an output length CAVP tested for
// SHAKE and cSHAKE.
func XOFLength(n int) bool {
	return XOFMinBytes <= n && n <= XOFMaxBytes
}

// ApprovedHash reports whether name, a crypto.Hash constant's name such as
// "SHA256", is SHA-2 or SHA-3, and returns its output size in bytes.
func ApprovedHash(name string) (size int, ok bool) {
	size, ok = approvedHashes[name]
	return size, ok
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
	module, pkg, until string
	hashes             []string
}{
	{module: "golang.org/x/crypto", pkg: "golang.org/x/crypto/sha3", until: "v0.44.0", hashes: []string{"SHA3_224", "SHA3_256", "SHA3_384", "SHA3_512"}},
}

// HashRule returns the rule for (crypto.Hash).New on the crypto.Hash constant
// name, such as "MD5". New returns the implementation registered last, so an
// approved hash gets the hash-registered rule when a package that registers
// its own may be in the build. pkgs holds the build's package paths, or is
// nil when the build isn't known. deps is as for RuleFor. allDeps reports
// whether deps lists every module that provides a package to the build, as
// go.mod does from Go 1.17, so that a module it doesn't list isn't in the
// build.
//
// ok is false for an approved hash with no other registration. An empty or
// unrecognized name gets the hash-unknown rule.
func HashRule(name string, deps map[string]string, allDeps bool, pkgs map[string]bool) (r Rule, ok bool) {
	if _, ok := approvedHashes[name]; ok {
		for _, h := range hashRegistrars {
			v, listed := provider(deps, h.module, h.pkg)
			inBuild := pkgs[h.pkg] || pkgs == nil && (listed || !allDeps)
			if slices.Contains(h.hashes, name) && inBuild && versionBefore(v, h.until) {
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
	r, _ := RuleByID(id)
	return r
}

// Covering returns the params whose rules cover module version v.
func (c ParamCheck) Covering(v string) []Param {
	return slices.DeleteFunc(slices.Clone(c.Params), func(p Param) bool {
		r, _ := RuleByID(p.Rule)
		return !r.Covers(v)
	})
}

// Kinds of a deciding parameter.
const (
	ParamHash  = "hash"  // a hash constructor, such as sha256.New
	ParamBytes = "bytes" // a byte slice whose length decides
	ParamInt   = "int"   // an integer value
)

// Param is an argument of a module function that decides whether a call is
// allowed (Security Policy Table 8 and §2.7).
type Param struct {
	// Index is the argument's position.
	Index int
	Name  string
	Kind  string
	// Min is the smallest allowed length in bytes or value. Hashes have
	// none.
	Min int
	// Rule is the rule ID for a value below Min or a hash that isn't
	// approved.
	Rule string
}

// ParamCheck lists the deciding parameters of a function.
type ParamCheck struct {
	// Function is the full name, such as "crypto/hmac.New".
	Function string
	Params   []Param
	// Unknown is the rule ID for a deciding value fipsy can't resolve.
	Unknown string
	// Forwards is set for golang.org/x/crypto functions that forward to the
	// standard library. They're checked only when RuleFor doesn't report
	// them, at versions that forward.
	Forwards bool
}

// paramChecks are the HMAC, HKDF, and PBKDF2 functions with argument rules.
// 112 bits is 14 bytes, and 128 bits is 16.
var paramChecks = []ParamCheck{
	{Function: "crypto/hmac.New", Unknown: "hmac-unknown", Params: []Param{
		{Index: 0, Name: "hash", Kind: ParamHash, Rule: "hmac-hash"},
		{Index: 1, Name: "key", Kind: ParamBytes, Min: 14, Rule: "hmac-key"},
	}},
	{Function: "crypto/hkdf.Key", Unknown: "hkdf-unknown", Params: []Param{
		{Index: 0, Name: "hash", Kind: ParamHash, Rule: "hkdf-hash"},
		{Index: 1, Name: "secret", Kind: ParamBytes, Min: 14, Rule: "hkdf-secret"},
	}},
	{Function: "crypto/hkdf.Extract", Unknown: "hkdf-unknown", Params: []Param{
		{Index: 0, Name: "hash", Kind: ParamHash, Rule: "hkdf-hash"},
		{Index: 1, Name: "secret", Kind: ParamBytes, Min: 14, Rule: "hkdf-secret"},
	}},
	{Function: "crypto/hkdf.Expand", Unknown: "hkdf-unknown", Params: []Param{
		{Index: 0, Name: "hash", Kind: ParamHash, Rule: "hkdf-hash"},
		{Index: 1, Name: "pseudorandom key", Kind: ParamBytes, Min: 14, Rule: "hkdf-secret"},
	}},
	{Function: "crypto/pbkdf2.Key", Unknown: "pbkdf2-unknown", Params: []Param{
		{Index: 0, Name: "hash", Kind: ParamHash, Rule: "pbkdf2-hash"},
		{Index: 2, Name: "salt", Kind: ParamBytes, Min: 16, Rule: "pbkdf2-salt"},
		{Index: 3, Name: "iterations", Kind: ParamInt, Min: 1000, Rule: "pbkdf2-iterations"},
		{Index: 4, Name: "key length", Kind: ParamInt, Min: 14, Rule: "pbkdf2-key"},
	}},
	{Function: "golang.org/x/crypto/hkdf.Extract", Unknown: "hkdf-unknown", Forwards: true, Params: []Param{
		{Index: 0, Name: "hash", Kind: ParamHash, Rule: "hkdf-hash"},
		{Index: 1, Name: "secret", Kind: ParamBytes, Min: 14, Rule: "hkdf-secret"},
	}},
	{Function: "golang.org/x/crypto/pbkdf2.Key", Unknown: "pbkdf2-unknown", Forwards: true, Params: []Param{
		{Index: 1, Name: "salt", Kind: ParamBytes, Min: 16, Rule: "pbkdf2-salt"},
		{Index: 2, Name: "iterations", Kind: ParamInt, Min: 1000, Rule: "pbkdf2-iterations"},
		{Index: 3, Name: "key length", Kind: ParamInt, Min: 14, Rule: "pbkdf2-key"},
		{Index: 4, Name: "hash", Kind: ParamHash, Rule: "pbkdf2-hash"},
	}},
}

// Known is a deciding value that fipsy resolved to one that's allowed:
// its name, as Use.Argument names it, and the value, such as "sha256.New"
// or "32".
type Known struct{ Name, Value string }

// decidingValue describes a deciding value: what it is, what it has to
// be, its unit, and a note on why it's often unknown.
type decidingValue struct{ what, requires, unit, note string }

var (
	hashValue = decidingValue{what: "the hash", requires: "SHA-2 or SHA-3"}
	rsaSize   = decidingValue{what: "the key size", requires: "at least 2048 bits, and even", unit: "bits"}
)

// unresolvedRules describe, for each rule for deciding values fipsy can't
// resolve, the operation it decides and each value by its name in
// Use.Unresolved. The rules' own reasons list every value.
var unresolvedRules = map[string]struct {
	operation string
	values    map[string]decidingValue
}{
	"hmac-unknown": {"HMAC", map[string]decidingValue{
		"hash": hashValue,
		"key":  {what: "the key length", requires: "at least 14 bytes", unit: "bytes"},
	}},
	"hkdf-unknown": {"HKDF", map[string]decidingValue{
		"hash":             hashValue,
		"secret":           {what: "the secret length", requires: "at least 14 bytes", unit: "bytes"},
		"pseudorandom key": {what: "the pseudorandom key length", requires: "at least 14 bytes", unit: "bytes"},
	}},
	"pbkdf2-unknown": {"PBKDF2", map[string]decidingValue{
		"hash":       hashValue,
		"salt":       {what: "the salt length", requires: "at least 16 bytes", unit: "bytes"},
		"iterations": {what: "the iteration count", requires: "at least 1,000"},
		"key length": {what: "the key length", requires: "at least 14 bytes", unit: "bytes"},
	}},
	"rsa-unknown": {"RSA operation", map[string]decidingValue{
		"key":         {what: rsaSize.what, requires: rsaSize.requires, note: "fipsy can't see the size of a key parsed or loaded at run time."},
		"bits":        rsaSize,
		"primes":      {what: "the number of primes", requires: "two"},
		"hash":        hashValue,
		"opts.Hash":   {what: "the options' hash", requires: hashValue.requires},
		"MGF hash":    {what: "the mask (MGF1) hash", requires: hashValue.requires},
		"salt length": {what: "the PSS salt length", requires: "at most the hash size"},
		// Options that aren't a literal, by what they decide for the function.
		"PSS options":         {what: "the PSS options' salt length", requires: "at most the hash size"},
		"PSS signing options": {what: "the PSS options' salt length and hash", requires: "a salt length of at most the hash size, and a hash of zero, which uses the hash argument, or of SHA-2 or SHA-3"},
		"PSS signer options":  {what: "the PSS options' salt length and hash", requires: "a salt length of at most the hash size, and SHA-2 or SHA-3"},
		"OAEP options":        {what: "the OAEP options' hashes", requires: "a hash of SHA-2 or SHA-3, and an MGF1 hash of zero, which reuses it, or of SHA-2 or SHA-3"},
		"signer options":      {what: "the signer options", requires: "PSS or PKCS #1 v1.5 with SHA-2 or SHA-3, and a PSS salt length of at most the hash size"},
		"decrypter options":   {what: "the decrypter options", requires: "OAEP with SHA-2 or SHA-3, since PKCS #1 v1.5 encryption isn't allowed"},
	}},
}

// UnresolvedArguments is the name of a function value's deciding values in
// Use.Unresolved: its arguments, none of which fipsy can see.
const UnresolvedArguments = "arguments"

// UnresolvedReason returns the reason for a use of r whose deciding values
// named unresolved fipsy couldn't resolve, while those in known resolved to
// allowed values, and the names for Use.Unresolved, each once. It returns
// r's own reason, which lists every value, for a function value's
// arguments. It returns r's own reason and no names when r isn't a rule
// for unresolved values or a name isn't one of its values.
func UnresolvedReason(r Rule, unresolved []string, known []Known) (string, []string) {
	rule, ok := unresolvedRules[r.ID]
	if !ok || len(unresolved) == 0 {
		return r.Reason, nil
	}
	if slices.Contains(unresolved, UnresolvedArguments) {
		return r.Reason, []string{UnresolvedArguments}
	}
	var names, items, notes []string
	for _, n := range unresolved {
		v, ok := rule.values[n]
		if !ok {
			return r.Reason, nil
		}
		if slices.Contains(names, n) {
			continue
		}
		names = append(names, n)
		items = append(items, v.what+" ("+v.requires+")")
		if v.note != "" && !slices.Contains(notes, v.note) {
			notes = append(notes, v.note)
		}
	}
	var b strings.Builder
	if len(items) == 1 {
		fmt.Fprintf(&b, "A value that decides whether this %s is allowed isn't known statically: %s.", rule.operation, items[0])
	} else {
		fmt.Fprintf(&b, "Values that decide whether this %s is allowed aren't known statically: %s.", rule.operation, list(items, "and"))
	}
	for _, n := range notes {
		b.WriteString(" " + n)
	}
	var allowed []string
	for _, k := range known {
		v, ok := rule.values[k.Name]
		if !ok || slices.Contains(names, k.Name) {
			continue
		}
		item := v.what + " (" + strings.TrimSpace(k.Value+" "+v.unit) + ")"
		if !slices.Contains(allowed, item) {
			allowed = append(allowed, item)
		}
	}
	if len(allowed) > 0 {
		b.WriteString(" Known and allowed: " + list(allowed, "and") + ".")
	}
	return b.String(), names
}

// ParamCheckFor returns the argument rules for a function, by full name.
func ParamCheckFor(function string) (ParamCheck, bool) {
	i := slices.IndexFunc(paramChecks, func(c ParamCheck) bool { return c.Function == function })
	if i < 0 {
		return ParamCheck{}, false
	}
	return paramChecks[i], true
}

// approvedHashFuncs are hash constructors of SHA-2 and SHA-3, the hashes
// fips140only.ApprovedHash accepts. golang.org/x/crypto/sha3 forwards to
// crypto/sha3 at the versions where RuleFor doesn't report it.
var approvedHashFuncs = map[string]string{
	"crypto/sha256.New": "SHA256", "crypto/sha256.New224": "SHA224",
	"crypto/sha512.New": "SHA512", "crypto/sha512.New384": "SHA384", "crypto/sha512.New512_224": "SHA512_224", "crypto/sha512.New512_256": "SHA512_256",
	"crypto/sha3.New224": "SHA3_224", "crypto/sha3.New256": "SHA3_256", "crypto/sha3.New384": "SHA3_384", "crypto/sha3.New512": "SHA3_512",
	"golang.org/x/crypto/sha3.New224": "SHA3_224", "golang.org/x/crypto/sha3.New256": "SHA3_256", "golang.org/x/crypto/sha3.New384": "SHA3_384", "golang.org/x/crypto/sha3.New512": "SHA3_512",
}

// notApprovedHashFuncs are standard library hash constructors that aren't
// SHA-2 or SHA-3 and that no rule reports. The go command resolves these
// import paths to the standard library, so no module can provide them.
var notApprovedHashFuncs = []string{
	"hash/adler32.New",
	"hash/crc32.NewIEEE",
	"hash/fnv.New32", "hash/fnv.New32a", "hash/fnv.New64", "hash/fnv.New64a", "hash/fnv.New128", "hash/fnv.New128a",
}

// approvedSumFuncs return a digest of SHA-2 or SHA-3 as an array.
// golang.org/x/crypto/sha3 forwards to crypto/sha3 at the versions where
// RuleFor doesn't report it.
var approvedSumFuncs = map[string]string{
	"crypto/sha256.Sum224": "SHA224", "crypto/sha256.Sum256": "SHA256",
	"crypto/sha512.Sum384": "SHA384", "crypto/sha512.Sum512": "SHA512", "crypto/sha512.Sum512_224": "SHA512_224", "crypto/sha512.Sum512_256": "SHA512_256",
	"crypto/sha3.Sum224": "SHA3_224", "crypto/sha3.Sum256": "SHA3_256", "crypto/sha3.Sum384": "SHA3_384", "crypto/sha3.Sum512": "SHA3_512",
	"golang.org/x/crypto/sha3.Sum224": "SHA3_224", "golang.org/x/crypto/sha3.Sum256": "SHA3_256", "golang.org/x/crypto/sha3.Sum384": "SHA3_384", "golang.org/x/crypto/sha3.Sum512": "SHA3_512",
}

// ApprovedSumFunc reports whether function, by full name, returns a digest
// of an approved hash as an array, such as crypto/sha256.Sum256.
func ApprovedSumFunc(function string) bool {
	_, ok := approvedSumFuncs[function]
	return ok
}

// FuncHash returns the crypto.Hash constant name, such as "SHA256", of the
// approved hash that function, by full name, constructs or sums, such as
// crypto/sha256.New or crypto/sha256.Sum256, or "" for another function.
func FuncHash(function string) string {
	if h, ok := approvedHashFuncs[function]; ok {
		return h
	}
	return approvedSumFuncs[function]
}

// NotApprovedHashFunc reports whether function, by full name, is a standard
// library hash constructor that isn't SHA-2 or SHA-3.
func NotApprovedHashFunc(function string) bool {
	return slices.Contains(notApprovedHashFuncs, function)
}

// ApprovedHashFunc reports whether function, by full name, constructs an
// approved hash.
func ApprovedHashFunc(function string) bool {
	_, ok := approvedHashFuncs[function]
	return ok
}

// importNotes are Security Policy requirements on the calling application
// that static analysis can't check, with the packages whose import brings
// them up and the module versions whose Security Policy has them.
var importNotes = []struct {
	pkgs, modules []string
	note          string
}{
	{
		// Security Policy 5247's §2.7 has nothing for ML-KEM, which §2.10
		// only lists as a KEM method.
		pkgs: []string{"crypto/mlkem", "crypto/hpke"}, modules: v126,
		note: "ML-KEM, directly or in HPKE: Security Policy 5581 (v1.26.0) §2.7 requires the application to choose a parameter set strong enough for its use (SP 800-227 RM2), confirm that the other party owns a static ML-KEM encapsulation key obtained from it (RM3), use an ephemeral key pair for one key establishment only and destroy it after use (RS6), and protect the channel's integrity (RM5). fipsy doesn't check these.",
	},
	{
		pkgs: []string{"crypto/pbkdf2", "golang.org/x/crypto/pbkdf2"}, modules: allModules,
		note: "PBKDF2: Security Policy 5581 (v1.26.0) §2.7 and 5247 (v1.0.0 and v1.0.1) §2.7 require keys derived from passwords to be used only in storage applications (IG D.N), and leave the password's length and character set to the application. fipsy doesn't check these.",
	},
	{
		// ML-DSA isn't in Security Policy 5247: with v1.0.0 and v1.0.1,
		// crypto/mldsa is a stub.
		pkgs: []string{"crypto/mldsa"}, modules: v126,
		note: "ML-DSA with an external μ (crypto.MLDSAMu): Security Policy 5581 (v1.26.0) §2.7 requires μ to come from a module whose SHAKE256 is CAVP certified, such as crypto/sha3 in the Go Cryptographic Module. fipsy doesn't check where μ comes from.",
	},
}

// ImportNotes returns the notes for the packages in imports, the import
// paths of the scanned packages' imports, with module version v. With v
// empty, because the target's module isn't known, every module's notes
// apply.
func ImportNotes(imports map[string]bool, v string) []string {
	var notes []string
	for _, n := range importNotes {
		if (v == "" || slices.Contains(n.modules, v)) && slices.ContainsFunc(n.pkgs, func(p string) bool { return imports[p] }) {
			notes = append(notes, n.note)
		}
	}
	return notes
}
