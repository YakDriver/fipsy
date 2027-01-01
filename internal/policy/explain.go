package policy

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
)

// Explanation is what fipsy explain says about a rule beyond its Rule or
// BuildRule.
type Explanation struct {
	// Covers says what the rule flags, approves, or checks.
	Covers string `json:"covers"`
	// Checks are the argument checks behind the rule: for an approved
	// service, those of its functions, and for another rule, those that
	// report it.
	Checks []Check `json:"checks,omitempty"`
	// NotApproved says what else keeps a use from being approved, for an
	// approved service.
	NotApproved []string `json:"not_approved,omitempty"`
	// Fix says what to change for a use or build the rule reports.
	Fix string `json:"fix,omitempty"`
}

// Check is a condition on an argument of one or more functions.
type Check struct {
	// Functions are full names, such as "crypto/hmac.New".
	Functions []string `json:"functions"`
	Argument  string   `json:"argument"`
	// Requires says what passes the check.
	Requires string `json:"requires"`
	// Fails are the rules for a value that fails the check, and Unknown the
	// rule for a value fipsy can't resolve, as every argument of a function
	// value is. Either is empty when such a use gets no finding, which
	// leaves it unassessed.
	Fails   []string `json:"fails,omitempty"`
	Unknown string   `json:"unknown,omitempty"`
	// Sources are primary sources for Requires, where the rule's source
	// doesn't show it, as for RSA signature hashes.
	Sources []string `json:"sources,omitempty"`
}

// WaiverRule is a problem with a waiver. It has no Rule, because it isn't
// about a use of cryptography.
type WaiverRule struct {
	ID          string `json:"id"`
	Description string `json:"description"`
	// Source documents waivers.
	Source string `json:"source"`
}

const waiversDoc = "https://yakdriver.github.io/fipsy/waivers.html#waiver-problems"

// WaiverRules are the problems with waivers. Each always fails a scan.
var WaiverRules = []WaiverRule{
	{RuleWaiverInvalid, "A //fipsy:waive comment fipsy can't read, such as one with an unknown category or no reason, which waives nothing; or a verified comment or block that matches a not-allowed or outside-module use, which it doesn't waive.", waiversDoc},
	{RuleWaiverUnused, "A waiver, a //fipsy:waive comment or a waiver block in fipsy.hcl, that matches no use.", waiversDoc},
	{RuleWaiverExpired, "A use that an expired waiver block matches. A block waives nothing after its expires day.", waiversDoc},
}

// RuleModuleRequired is the build check that policy.module in fipsy.hcl
// adds. It isn't in BuildRules, because only a configuration has it.
const RuleModuleRequired = "module-required"

// Explain returns the explanation of the rule, build check, or waiver
// problem with the given ID.
func Explain(id string) (Explanation, bool) {
	e, ok := explanations[id]
	if !ok {
		return Explanation{}, false
	}
	r, isRule := RuleByID(id)
	if !isRule {
		return e, true
	}
	if r.Class == ClassApproved {
		e.Checks = serviceChecks(r)
	} else {
		e.Checks = reportingChecks(id)
	}
	if e.Covers == "" {
		e.Covers = covers(r, e.Checks)
	}
	return e, true
}

// fullName returns the full name of the function sym of package pkg, as in
// a Rule's Functions: "(*crypto/sha3.SHA3).Write" for "(*SHA3).Write",
// "(crypto.Hash).New" for "Hash.New", and "crypto/hmac.New" for "New".
func fullName(pkg, sym string) string {
	if rest, ok := strings.CutPrefix(sym, "("); ok {
		recv, method, _ := strings.Cut(rest, ")")
		star := ""
		if r, ok := strings.CutPrefix(recv, "*"); ok {
			star, recv = "*", r
		}
		return "(" + star + pkg + "." + recv + ")" + method
	}
	if typ, method, ok := strings.Cut(sym, "."); ok {
		return "(" + pkg + "." + typ + ")." + method
	}
	return pkg + "." + sym
}

// covers describes the uses of a rule with a package and no other limit:
// every function of the package, or the approved service's. For another
// rule, it's the uses that checks report under it.
func covers(r Rule, checks []Check) string {
	var fns []string
	for _, c := range checks {
		for _, f := range c.Functions {
			if !slices.Contains(fns, f) {
				fns = append(fns, f)
			}
		}
	}
	reported := ""
	if len(fns) > 0 && r.Class != ClassApproved {
		reported = "Uses of " + list(fns, "or") + " that a check below reports under this rule."
	}
	if r.Package == "" {
		return reported
	}
	if reported != "" {
		reported = " " + strings.Replace(reported, "Uses of", "Also uses of", 1)
	}
	under := ""
	pkg := r.Package
	if root, ok := strings.CutSuffix(pkg, "/"); ok {
		pkg, under = root, " and the packages below it"
	}
	if len(r.Functions) == 0 {
		return "Every function of " + pkg + under + "." + reported
	}
	fns = make([]string, len(r.Functions))
	for i, f := range r.Functions {
		fns[i] = fullName(r.Package, f)
	}
	return "Uses of " + list(fns, "or") + " with module " + list(r.Modules, "or") + "."
}

// serviceChecks returns the checks of the approved service r's functions,
// each limited to them. A rule that doesn't cover all of r's modules is
// dropped: with them, a use it would report is unassessed.
func serviceChecks(r Rule) []Check {
	var fns []string
	for _, f := range r.Functions {
		fns = append(fns, fullName(r.Package, f))
	}
	var out []Check
	for _, c := range allChecks() {
		c.Functions = slices.DeleteFunc(slices.Clone(c.Functions), func(f string) bool { return !slices.Contains(fns, f) })
		if len(c.Functions) == 0 {
			continue
		}
		// A check whose every rule for a failing value is dropped decides
		// only approval, as for PBKDF2's key length with v1.0.x, so an
		// unresolved value gets no finding either.
		had := len(c.Fails) > 0
		c.Fails = slices.DeleteFunc(slices.Clone(c.Fails), func(id string) bool { return coveringAll(id, r.Modules) == "" })
		c.Unknown = coveringAll(c.Unknown, r.Modules)
		if had && len(c.Fails) == 0 {
			c.Unknown = ""
		}
		out = append(out, c)
	}
	return out
}

// coveringAll returns id when its rule covers every version in modules,
// and "" otherwise.
func coveringAll(id string, modules []string) string {
	if id == "" {
		return ""
	}
	r := ruleByID(id)
	if !slices.ContainsFunc(modules, func(v string) bool { return !r.Covers(v) }) {
		return id
	}
	return ""
}

// reportingChecks returns the checks that report rule id.
func reportingChecks(id string) []Check {
	var out []Check
	for _, c := range allChecks() {
		if slices.Contains(c.Fails, id) || c.Unknown == id {
			out = append(out, c)
		}
	}
	return out
}

// allChecks returns the argument checks: those of paramChecks, then
// checks.
func allChecks() []Check {
	var out []Check
	for _, pc := range paramChecks {
		for _, p := range pc.Params {
			fails := []string{p.Rule}
			if p.Kind == ParamBytes {
				fails = append(fails, secretRules...)
			}
			out = append(out, Check{
				Functions: []string{pc.Function}, Argument: p.Name, Requires: paramRequires(p),
				Fails: fails, Unknown: pc.Unknown,
			})
		}
	}
	return append(out, checks...)
}

func paramRequires(p Param) string {
	switch p.Kind {
	case ParamHash:
		return hashConstructor
	case ParamBytes:
		return fmt.Sprintf("At least %s bytes (%s bits), with a length fipsy can resolve: an array, make with a size it can resolve, a conversion of a constant string, a slice literal, a slice of one of these with bounds it can resolve, nil, or a local variable assigned one of these once. ", number(p.Min), number(8*p.Min)) + originRequires
	}
	return fmt.Sprintf("At least %s, as a value fipsy can resolve: a constant, len of a value whose length it can resolve, or a local variable assigned one of these once.", number(p.Min))
}

// number writes n with commas, as in 8,192.
func number(n int) string {
	s := strconv.Itoa(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

// list joins items as in "a, b, or c".
func list(items []string, conj string) string {
	switch len(items) {
	case 0:
		return ""
	case 1:
		return items[0]
	case 2:
		return items[0] + " " + conj + " " + items[1]
	}
	return strings.Join(items[:len(items)-1], ", ") + ", " + conj + " " + items[len(items)-1]
}

func calls(fns []string) []string {
	out := make([]string, len(fns))
	for i, f := range fns {
		out[i] = f + "()"
	}
	return out
}

func hashes(names []string) []string {
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = "crypto." + n
	}
	return out
}

func bitSizes(bits []int) []string {
	out := make([]string, len(bits))
	for i, b := range bits {
		out[i] = number(b)
	}
	return out
}

const hashConstructor = "A constructor of SHA-2 or SHA-3 in the module: a function such as crypto/sha256.New, a method value such as crypto.SHA256.New where (crypto.Hash).New returns the module's implementation (see hash-new-5581), a function literal that returns one's result, or a local variable that holds one of these. A constructor that another rule reports, such as crypto/sha1.New, gets that rule."

// acvpRegistrations are Go's ACVP capability registrations for modules
// v1.26.0 and v1.0.x, which list the RSA signature hashes CAVP tested.
var acvpRegistrations = []string{
	"https://github.com/golang/go/blob/go1.27.5/src/crypto/internal/fips140test/acvp_capabilities_fips140v1.26.json",
	"https://github.com/golang/go/blob/go1.27.5/src/crypto/internal/fips140test/acvp_capabilities_fips140v1.0.json",
}

// Function lists shared by checks.
var (
	rsaKeyUsers = []string{
		"crypto/rsa.SignPKCS1v15", "crypto/rsa.VerifyPKCS1v15", "crypto/rsa.SignPSS", "crypto/rsa.VerifyPSS",
		"(*crypto/rsa.PrivateKey).Sign", "crypto/rsa.EncryptOAEP", "crypto/rsa.EncryptOAEPWithOptions",
		"crypto/rsa.DecryptOAEP", "(*crypto/rsa.PrivateKey).Decrypt",
	}
	ecdsaSigners   = []string{"crypto/ecdsa.SignASN1", "crypto/ecdsa.Sign", "crypto/ecdsa.VerifyASN1", "crypto/ecdsa.Verify", "(*crypto/ecdsa.PrivateKey).Sign"}
	gcmMakers      = []string{"crypto/cipher.NewGCM", "crypto/cipher.NewGCMWithNonceSize", "crypto/cipher.NewGCMWithTagSize"}
	keyedRandom    = []string{"crypto/rsa.GenerateKey", "crypto/rsa.GenerateMultiPrimeKey", "crypto/ecdsa.GenerateKey", "crypto/ecdsa.SignASN1", "crypto/ecdsa.Sign", "(crypto/ecdh.Curve).GenerateKey"}
	alwaysRandom   = []string{"crypto/rsa.SignPSS", "crypto/rsa.EncryptOAEP", "crypto/rsa.EncryptOAEPWithOptions"}
	ed25519Keygens = []string{"crypto/ed25519.GenerateKey", "golang.org/x/crypto/ed25519.GenerateKey"}
)

const (
	traced     = ", directly or through local variables assigned once"
	tracedKey  = ", directly or through local variables assigned once whose uses leave the key as it was made"
	customRand = "Ignored in programs that leave cryptocustomrand off. Otherwise Go reads it, and it must be crypto/rand.Reader in programs where nothing can replace that variable."
)

// hashPackageRules returns the rules of the crypto.Hash constants that
// aren't SHA-2 or SHA-3, which (crypto.Hash).New on one gets.
func hashPackageRules() []string {
	var ids []string
	for _, name := range slices.Sorted(maps.Keys(hashPackages)) {
		if r, ok := RuleFor(hashPackages[name], "New", nil); ok && !slices.Contains(ids, r.ID) {
			ids = append(ids, r.ID)
		}
	}
	return ids
}

// secretRules are the rules for where a key, secret, or salt comes from,
// and originRequires says what passes them.
var secretRules = []string{"key-math-rand", "key-constant"}

const originRequires = "Not written by math/rand or math/rand/v2 (key-math-rand): fipsy looks for math/rand.Read, Read on a *rand.Rand or *rand.ChaCha8, io.ReadFull, io.ReadAtLeast, or Read on an interface that holds one, and assignments to an element whose value calls those packages, through the variables, slices, and conversions it follows and the slices of the same memory that variables assigned once hold. A write anywhere in that memory counts. Not a constant (key-constant): a conversion of a constant string, or a slice or array literal of constants, such as [16]byte{}, that only len, cap, these key arguments, and array copies use. fipsy doesn't check where any other value comes from."

// checks are the argument checks other than paramChecks'. A check with
// neither Fails nor Unknown decides only approval.
var checks = []Check{
	{
		Functions: []string{"crypto/cipher.NewCBCEncrypter", "crypto/cipher.NewCBCDecrypter", "crypto/cipher.NewCTR", "crypto/cipher.NewGCM", "crypto/cipher.NewGCMWithNonceSize", "crypto/cipher.NewGCMWithTagSize"},
		Argument:  "block",
		Requires:  "A block from crypto/aes.NewCipher" + traced + ", with a key that NewCipher's key check accepts. A value of a concrete type is never the module's AES. A block from a constructor that another rule reports, such as crypto/des.NewCipher, isn't reported again.",
		Fails:     []string{"mode-non-aes"}, Unknown: "block-unknown",
	},
	{
		Functions: []string{"crypto/cipher.NewGCMWithRandomNonce"},
		Argument:  "block",
		Requires:  "A block from crypto/aes.NewCipher" + traced + ", with a key that NewCipher's key check accepts. NewGCMWithRandomNonce returns an error for any other block.",
	},
	{
		Functions: []string{"crypto/aes.NewCipher"},
		Argument:  "key",
		Requires:  "NewCipher makes a key schedule, not a service, so it's never approved, but a mode over its block is approved only with a key this check accepts. " + originRequires,
		Fails:     secretRules,
	},
	{
		Functions: gcmMakers,
		Argument:  "the AEAD",
		Requires:  "Only decrypts: a local variable assigned once holds it, nothing calls Seal on it, and nothing uses it but its methods and assignments to _. It's approved when Open is called on it. An AEAD that's never used gets no finding and isn't approved. Only NewGCM's default nonce and tag sizes can be approved.",
		Fails:     []string{"gcm-nonce"}, Unknown: "gcm-unknown",
	},
	{
		Functions: []string{"(crypto/cipher.Block).Encrypt", "(crypto/cipher.Block).Decrypt"},
		Argument:  "the block",
		Requires:  "Not AES. On a block from crypto/aes.NewCipher, these are ECB. On a block fipsy can't trace, including a value of a concrete type, which can embed an AES block, they're unknown.",
		Fails:     []string{"ecb"}, Unknown: "block-unknown",
	},
	{
		Functions: []string{"crypto/hpke.AES128GCM", "crypto/hpke.AES256GCM", "crypto/hpke.NewAEAD"},
		Argument:  "the AEAD",
		Requires:  "With module v1.0.0 or v1.0.1, only decrypts: it's passed only to crypto/hpke.Open or NewRecipient, directly or through a local variable. Seal and NewSender encrypt.",
		Fails:     []string{"hpke-gcm-nonce"}, Unknown: "hpke-gcm-unknown",
	},
	{
		Functions: []string{"crypto/hpke.NewAEAD", "crypto/hpke.NewKEM"},
		Argument:  "id",
		Requires:  "A constant fipsy can resolve. NewKEM with DHKEM(X25519) (0x0020) gets ecdh-x25519, NewAEAD with ChaCha20-Poly1305 (0x0003) gets hpke-chacha20poly1305, and NewAEAD with AES-GCM is checked as crypto/hpke.AES128GCM is.",
		Fails:     []string{"ecdh-x25519", "hpke-chacha20poly1305"},
		Unknown:   "hpke-id-unknown",
	},
	{
		Functions: []string{"crypto/rsa.GenerateKey", "crypto/rsa.GenerateMultiPrimeKey"},
		Argument:  "bits",
		Requires:  "A constant " + list(bitSizes(RSAKeyBits), "or") + ", the sizes CAVP tested. Another even size of at least 2,048 bits gets no finding and isn't approved.",
		Fails:     []string{"rsa-key-size"}, Unknown: "rsa-unknown",
	},
	{
		Functions: []string{"crypto/rsa.GenerateMultiPrimeKey"},
		Argument:  "nprimes",
		Requires:  "A constant 2.",
		Fails:     []string{"rsa-multi-prime"}, Unknown: "rsa-unknown",
	},
	{
		Functions: rsaKeyUsers,
		Argument:  "the key",
		Requires:  "A key from crypto/rsa.GenerateKey, or GenerateMultiPrimeKey with two primes, with a size in the bits check" + tracedKey + ", or its PublicKey field or Public method. To sign, the key generation's random source must also pass its random check, because Table 8 doesn't allow a signature with a key a non-approved DRBG made. fipsy can't see the size of a key parsed or loaded at run time.",
		Unknown:   "rsa-unknown",
	},
	{
		Functions: []string{"crypto/rsa.SignPKCS1v15", "crypto/rsa.VerifyPKCS1v15", "crypto/rsa.SignPSS", "crypto/rsa.VerifyPSS"},
		Argument:  "hash",
		Requires:  "A crypto.Hash constant: " + list(hashes(RSASignatureHashes), "or") + ", the hashes CAVP tested. Table 6's hash-pair cell shows only SHA2-224, and Go's ACVP registrations for the modules list all four. Another SHA-2 or SHA-3 hash gets no finding and isn't approved. For PSS, (crypto.Hash).New must return the module's implementation of the hash (see hash-new-5581).",
		Fails:     []string{"rsa-hash"}, Unknown: "rsa-unknown",
		Sources: acvpRegistrations,
	},
	{
		Functions: []string{"crypto/rsa.SignPSS", "crypto/rsa.VerifyPSS", "(*crypto/rsa.PrivateKey).Sign"},
		Argument:  "opts, a *rsa.PSSOptions",
		Requires:  "A literal fipsy can read, whose SaltLength is the hash's size or rsa.PSSSaltLengthEqualsHash, the length CAVP tested. A longer salt is rsa-pss-salt. rsa.PSSSaltLengthAuto and nil options get no finding when signing and aren't approved, and verification with them is rsa-unknown, because it accepts any salt length. A nonzero opts.Hash in SignPSS replaces the hash argument.",
		Fails:     []string{"rsa-pss-salt"}, Unknown: "rsa-unknown",
	},
	{
		Functions: []string{"(*crypto/rsa.PrivateKey).Sign"},
		Argument:  "opts",
		Requires:  "A crypto.Hash constant, for PKCS #1 v1.5, that the hash check accepts, or a *rsa.PSSOptions that the opts check accepts, for PSS.",
		Fails:     []string{"rsa-hash"}, Unknown: "rsa-unknown",
	},
	{
		Functions: []string{"crypto/rsa.EncryptOAEP", "crypto/rsa.DecryptOAEP", "crypto/rsa.EncryptOAEPWithOptions", "(*crypto/rsa.PrivateKey).Decrypt"},
		Argument:  "hash and MGF1 hash",
		Requires:  "SHA-2 or SHA-3, as a hash.Hash or crypto.Hash fipsy can resolve. fipsy doesn't approve OAEP.",
		Fails:     []string{"rsa-hash"}, Unknown: "rsa-unknown",
	},
	{
		Functions: []string{"(*crypto/rsa.PrivateKey).Decrypt"},
		Argument:  "opts",
		Requires:  "An *rsa.OAEPOptions, for OAEP. nil or an *rsa.PKCS1v15DecryptOptions is PKCS #1 v1.5 decryption.",
		Fails:     []string{"rsa-pkcs1v15-encryption"}, Unknown: "rsa-unknown",
	},
	{
		Functions: keyedRandom,
		Argument:  "random",
		Requires:  customRand,
		Fails:     []string{"rand-custom"}, Unknown: "rand-unknown",
	},
	{
		Functions: alwaysRandom,
		Argument:  "random",
		Requires:  "crypto/rand.Reader, in programs where nothing can replace that variable. Go reads it whatever cryptocustomrand is.",
		Fails:     []string{"rand-custom"}, Unknown: "rand-unknown",
	},
	{
		Functions: []string{"(*crypto/rsa.PrivateKey).Sign"},
		Argument:  "random, for PSS",
		Requires:  "crypto/rand.Reader, in programs where nothing can replace that variable. Go reads it whatever cryptocustomrand is. PKCS #1 v1.5 ignores it.",
		Fails:     []string{"rand-custom"}, Unknown: "rand-unknown",
	},
	{
		Functions: ed25519Keygens,
		Argument:  "random",
		Requires:  "crypto/rand.Reader, in programs where nothing can replace that variable, or nil, which is the module's DRBG in programs that leave cryptocustomrand off and crypto/rand.Reader otherwise. Go reads it whatever cryptocustomrand is.",
		Fails:     []string{"rand-custom"}, Unknown: "rand-unknown",
	},
	{
		Functions: []string{"crypto/ecdsa.GenerateKey"},
		Argument:  "curve",
		Requires:  "A call of " + list(calls(ECDSACurves), "or") + traced + ".",
	},
	{
		Functions: ecdsaSigners,
		Argument:  "the key",
		Requires:  "A key from crypto/ecdsa.GenerateKey on a curve the curve check accepts" + tracedKey + ", or its PublicKey field or Public method. To sign, the key generation's random source must also pass its random check, because Table 8 doesn't allow a signature with a key a non-approved DRBG made.",
	},
	{
		Functions: ecdsaSigners,
		Argument:  "digest",
		Requires:  "The whole output of SHA-2 or SHA-3 in the module: an array from a function such as crypto/sha256.Sum256, sliced whole, or h.Sum(nil) where h is from a constructor such as crypto/sha256.New and only hash.Hash's methods use it, through local variables that only these functions read.",
	},
	{
		Functions: []string{"(*crypto/ecdsa.PrivateKey).Sign"},
		Argument:  "random",
		Requires:  "For a hedged signature, crypto/rand.Reader where every program keeps it, or a value of a concrete type, which Go ignores in programs that leave cryptocustomrand off. For a deterministic signature (RFC 6979), a literal nil.",
		Fails:     []string{"rand-custom"}, Unknown: "rand-unknown",
	},
	{
		Functions: []string{"(*crypto/ecdsa.PrivateKey).Sign"},
		Argument:  "opts",
		Requires:  "nil or a crypto.Hash constant for SHA-2 or SHA-3. A deterministic signature needs the hash that made the digest, and (crypto.Hash).New must return the module's implementation of it (see hash-new-5581).",
		Fails:     []string{"ecdsa-hash"}, Unknown: "ecdsa-unknown",
	},
	{
		Functions: []string{"(crypto/ed25519.PrivateKey).Sign", "crypto/ed25519.VerifyWithOptions"},
		Argument:  "opts",
		Requires:  "Pure Ed25519 or Ed25519ph. PrivateKey.Sign takes a crypto.Hash that's zero or crypto.SHA512. Either function takes an *ed25519.Options literal whose Hash is zero or crypto.SHA512 with an omitted or empty Context, or crypto.SHA512 with a constant Context. A Context without a Hash is Ed25519ctx. Another hash isn't approved, and nil options panic.",
		Fails:     []string{"ed25519ctx"}, Unknown: "ed25519-unknown",
	},
	{
		Functions: []string{"crypto/mldsa.GenerateKey"},
		Argument:  "params",
		Requires:  "A call of " + list(calls(MLDSAParameters), "or") + traced + ".",
	},
	{
		Functions: []string{"(*crypto/mldsa.PrivateKey).Sign", "(*crypto/mldsa.PrivateKey).SignDeterministic"},
		Argument:  "opts",
		Requires:  "nil, crypto.Hash(0), or an *mldsa.Options, whose context may be empty, for a message, or crypto.MLDSAMu for an external μ. Signing reads the module's DRBG whatever io.Reader it's given.",
	},
	{
		Functions: []string{"(crypto/ecdh.Curve).GenerateKey"},
		Argument:  "the curve",
		Requires:  "A call of " + list(calls(ECDHCurves), "or") + traced + ". On a curve that another rule reports, such as crypto/ecdh.X25519, GenerateKey isn't reported again.",
	},
	{
		Functions: []string{"(*crypto/ecdh.PrivateKey).ECDH"},
		Argument:  "the private key",
		Requires:  "A key from (ecdh.Curve).GenerateKey, on a curve and with a random source that its checks accept" + tracedKey + ". Table 8 doesn't allow a shared secret from a key a non-approved DRBG made, so a key from NewPrivateKey isn't approved.",
	},
	{
		Functions: []string{"crypto/sha3.SumSHAKE128", "crypto/sha3.SumSHAKE256"},
		Argument:  "length",
		Requires:  fmt.Sprintf("%d to %s bytes, the lengths CAVP tested, as a value fipsy can resolve: a constant, len of a value whose length it can resolve, or a local variable assigned one of these once.", XOFMinBytes, number(XOFMaxBytes)),
	},
	{
		Functions: []string{"golang.org/x/crypto/sha3.ShakeSum128", "golang.org/x/crypto/sha3.ShakeSum256"},
		Argument:  "hash, the output",
		Requires:  fmt.Sprintf("%d to %s bytes long, the lengths CAVP tested, with a length fipsy can resolve.", XOFMinBytes, number(XOFMaxBytes)),
	},
	{
		Functions: []string{"(*crypto/sha3.SHAKE).Read"},
		Argument:  "p, and the SHAKE",
		Requires:  fmt.Sprintf("p is %d to %s bytes long, and this Read is the SHAKE's only one. The SHAKE is a call of %s, or a local variable assigned one that nothing but Write, Reset, BlockSize, and this Read uses. For a variable, the Read can't repeat: it's in no loop whose body doesn't declare the variable, and in no function literal or go statement that starts after the declaration, no use of the variable is in one, and the function that declares it has no goto.", XOFMinBytes, number(XOFMaxBytes), list(XOFConstructors, "or")),
	},
	{
		Functions: []string{"(crypto.Hash).New"},
		Argument:  "the hash",
		Requires:  "A crypto.Hash constant for SHA-2 or SHA-3. Another constant gets its algorithm's rule, such as md5 for crypto.MD5.",
		Fails:     hashPackageRules(),
		Unknown:   "hash-unknown",
	},
}

// Conditions that keep an approved service's use from being approved,
// beyond its checks.
const (
	naModule   = moduleUnknown
	naValue    = "A function with argument checks is used as a value, such as f := hmac.New, so fipsy doesn't see its arguments. A call through an interface is approved only when the checks trace the value that chose the algorithm."
	naPrograms = "For a check that depends on cryptocustomrand, crypto/rand.Reader, or the hash registry, fipsy doesn't know every program that links the package. fipsy-vet doesn't see programs, and an importer of a library's exported API can set cryptocustomrand=1, replace crypto/rand.Reader, or register a hash."
	naReader   = "Where Go reads the random source, as the random check says, a package outside the standard library that a program links assigns to crypto/rand.Reader, takes its address, or names it in a //go:linkname directive or assembly."
	naHash     = "(crypto.Hash).New may not return the module's implementation: " + registry
	naHashPSS  = "For RSA-PSS, which takes its hash from (crypto.Hash).New, that may not be the module's implementation: " + registry
	naHashDet  = "For a deterministic ECDSA signature, which takes its hash from (crypto.Hash).New, that may not be the module's implementation: " + registry
	registry   = "a package outside the standard library that a program links registers the hash, or may (hash-registered), or can change the registry through a //go:linkname directive or assembly naming crypto, a .syso file, or the plugin package. The package must also import the standard library package that registers the hash (crypto/sha256, crypto/sha512, or crypto/sha3), directly or not, so that it registers first."
	naUnread   = "For a check that depends on crypto/rand.Reader or the hash registry, the build has -overlay, -asmflags, -toolexec, -linkshared, or -buildmode=plugin or shared, so fipsy can't read all of a program's source."
	naTest     = "For a function that uses the module's DRBG, a test binary that links the package also links testing/cryptotest, whose SetGlobalRandom can replace the DRBG's output. Only module v1.26.0 allows that."
	naXHKDF    = "golang.org/x/crypto is older than v0.51.0, or its version isn't known, so x-hkdf reports the use."
	naXPBKDF2  = "golang.org/x/crypto is older than v0.51.0, or its version isn't known, so x-pbkdf2 reports the use."
	naXSHA3    = "golang.org/x/crypto is older than v0.44.0, or its version isn't known, so x-sha3 reports the use."
	naXEd25519 = "golang.org/x/crypto is older than commit ea8f1a30c443 (June 2019), or its version isn't known, so x-ed25519 reports the use."
)

// Fixes shared by rules.
const (
	fixHash    = "Use SHA-256 (crypto/sha256) or another SHA-2 or SHA-3 hash. If the use isn't for security, such as a checksum a protocol requires, waive it as non-security or protocol."
	fixCipher  = "Use AES (crypto/aes) with an approved mode, such as cipher.NewGCMWithRandomNonce. If a protocol or stored data requires this cipher, waive the use as protocol or legacy."
	fixAEAD    = "Use AES-GCM: cipher.NewGCMWithRandomNonce over a block from crypto/aes.NewCipher. If a protocol requires this algorithm, waive the use as protocol."
	fixKDF     = "Use crypto/pbkdf2 for passwords, with SHA-2 or SHA-3, a salt of at least 16 bytes, at least 1,000 iterations, and a key of at least 14 bytes, or crypto/hkdf for keys. If stored data requires this function, waive the use as legacy."
	fixX25519  = "Use ECDH on crypto/ecdh.P256, P384, or P521, or ML-KEM (crypto/mlkem). If a protocol requires X25519, waive the use as protocol."
	fixLibrary = "Use the standard library's cryptography, which is the module's, or waive the use with the reason the library is needed. A waiver records the decision. It doesn't make the library's cryptography approved."
	fixTLS     = "Nothing in a program's own code can import a vendor/ package. crypto/tls links these for cipher suites it doesn't negotiate in FIPS 140-3 mode, which fips-mode-off checks. fipsy binary lists linked functions without failing."
	waiveSeen  = "If the value is right but fipsy can't see it, waive the use as verified, with the evidence in the reason."
	fixUnknown = "Make the deciding value one fipsy can resolve: a constant, or a local variable assigned once, passed directly. " + waiveSeen
)

// explanations holds every rule's explanation, by ID. Explain fills in
// Covers for a rule with a package and no other limit, and Checks from
// paramChecks and checks.
var explanations = func() map[string]Explanation {
	m := map[string]Explanation{
		"des":  {Fix: fixCipher},
		"dsa":  {Fix: "Use ECDSA (crypto/ecdsa), Ed25519 (crypto/ed25519), or RSA (crypto/rsa) signatures, or, with module v1.26.0, ML-DSA (crypto/mldsa). If existing signatures require DSA, waive the use as legacy."},
		"md5":  {Fix: fixHash},
		"rc4":  {Fix: fixAEAD},
		"sha1": {Fix: fixHash},
		"ecdh-x25519": {
			Covers: "Functions of crypto/ecdh whose names contain X25519, such as crypto/ecdh.X25519, and crypto/hpke.NewKEM with DHKEM(X25519).",
			Fix:    fixX25519,
		},
		"hpke-chacha20poly1305": {
			Covers: "Functions of crypto/hpke whose names contain ChaCha20, such as crypto/hpke.ChaCha20Poly1305, and crypto/hpke.NewAEAD with its ID.",
			Fix:    "Use crypto/hpke.AES128GCM or AES256GCM. With module v1.0.0 or v1.0.1, HPKE's AES-GCM can only decrypt in approved mode.",
		},
		"rand-prime": {
			Covers: "crypto/rand.Prime.",
			Fix:    "Generate RSA keys with crypto/rsa.GenerateKey. The module has no other approved prime generation.",
		},
		"tls-chacha20poly1305": {Fix: fixTLS},
		"tls-chacha20":         {Fix: fixTLS},
		"tls-poly1305":         {Fix: fixTLS},
		"argon2":               {Fix: fixKDF},
		"bcrypt":               {Fix: fixKDF},
		"blake2b":              {Fix: fixHash},
		"blake2s":              {Fix: fixHash},
		"blowfish":             {Fix: fixCipher},
		"bn256":                {Fix: "The module has no pairing-based cryptography. Waive the use with the reason it's needed."},
		"cast5":                {Fix: fixCipher},
		"chacha20":             {Fix: fixAEAD},
		"chacha20poly1305":     {Fix: fixAEAD},
		"curve25519":           {Fix: fixX25519},
		"x-poly1305-internal":  {Fix: "Use HMAC (crypto/hmac) with SHA-2 or SHA-3, or AES-GCM. If a protocol requires Poly1305, waive the use as protocol."},
		"md4":                  {Fix: fixHash},
		"nacl":                 {Fix: "Use AES-GCM for secret-key encryption and ECDH on P-256, P-384, or P-521 or ML-KEM for key agreement, or HPKE (crypto/hpke) with approved algorithms. If a protocol requires NaCl, waive the use as protocol."},
		"x-openpgp":            {Fix: fixLibrary},
		"pkcs12":               {Fix: "Store keys in another format, such as PKCS #8 (crypto/x509.MarshalPKCS8PrivateKey) encrypted with AES-GCM. If existing files require PKCS #12, waive the use as legacy."},
		"poly1305":             {Fix: "Use HMAC (crypto/hmac) with SHA-2 or SHA-3, or AES-GCM. If a protocol requires Poly1305, waive the use as protocol."},
		"ripemd160":            {Fix: fixHash},
		"salsa20":              {Fix: fixAEAD},
		"scrypt":               {Fix: fixKDF},
		"tea":                  {Fix: fixCipher},
		"twofish":              {Fix: fixCipher},
		"xtea":                 {Fix: fixCipher},
		"xts":                  {Fix: "Use AES-GCM or AES-CTR with an approved MAC. The module doesn't implement XTS. If stored data requires XTS, waive the use as legacy."},
		"x-hkdf": {
			Covers: "Every function of golang.org/x/crypto/hkdf, except Extract from golang.org/x/crypto v0.51.0, which forwards to crypto/hkdf.",
			Fix:    "Use crypto/hkdf. With golang.org/x/crypto v0.51.0 or later, Extract forwards to it, but Expand and New don't.",
		},
		"x-pbkdf2": {
			Covers: "golang.org/x/crypto/pbkdf2.Key before golang.org/x/crypto v0.51.0, from which it forwards to crypto/pbkdf2.",
			Fix:    "Use crypto/pbkdf2.Key, or golang.org/x/crypto v0.51.0 or later.",
		},
		"x-sha3": {
			Covers: "Every function of golang.org/x/crypto/sha3, except, from golang.org/x/crypto v0.44.0, the SHA-3 and SHAKE functions, which forward to crypto/sha3. The legacy Keccak hashes never forward.",
			Fix:    "Use crypto/sha3, or golang.org/x/crypto v0.44.0 or later. If a protocol requires legacy Keccak, waive the use as protocol.",
		},
		"x-ed25519": {
			Covers: "Every function of golang.org/x/crypto/ed25519 and the packages below it before golang.org/x/crypto commit ea8f1a30c443 (June 2019), from which they forward to crypto/ed25519.",
			Fix:    "Use crypto/ed25519, or a newer golang.org/x/crypto.",
		},
		"mldsa-unavailable": {
			Covers: "crypto/mldsa.GenerateKey, NewPrivateKey, NewPublicKey, and Verify, with module v1.0.0 or v1.0.1.",
			Fix:    "Build with GOFIPS140=v1.26.0, whose module has ML-DSA, or use ECDSA or Ed25519.",
		},
		"protonmail-go-crypto": {Fix: fixLibrary},
		"circl":                {Fix: fixLibrary},
		"mldsa-module-unknown": {
			Covers: "crypto/mldsa.GenerateKey, NewPrivateKey, NewPublicKey, and Verify, when the target's module isn't known.",
			Fix:    "Set the module: build with GOFIPS140=v1.26.0 for fipsy scan, or set target.gofips140 or policy.module in fipsy.hcl for fipsy-vet.",
		},
		"hash-unknown": {
			Covers: "(crypto.Hash).New on a value that isn't a crypto.Hash constant fipsy can resolve.",
			Fix:    "Call New on a constant, such as crypto.SHA256.New(), or call the constructor, such as crypto/sha256.New(). " + waiveSeen,
		},
		"register-hash": {
			Covers: "crypto.RegisterHash in the scanned source.",
			Fix:    "Don't register a hash: call its constructor, such as crypto/sha256.New, where it's needed. If the registration is right, waive the use as verified, with the evidence in the reason.",
		},
		"hash-registered": {
			Covers: "(crypto.Hash).New on a SHA-3 constant, and a SHA-3 crypto.Hash that RSA-PSS, RSA-OAEP, or a deterministic ECDSA signature runs through it, when golang.org/x/crypto/sha3 before v0.44.0, whose init registers its own SHA-3, may be in the build.",
			Fix:    "Update golang.org/x/crypto to v0.44.0 or later, or call crypto/sha3's constructors.",
		},
		"gcm-nonce": {
			Covers: "An AEAD from crypto/cipher.NewGCM, NewGCMWithNonceSize, or NewGCMWithTagSize that Seal uses.",
			Fix:    "Encrypt with cipher.NewGCMWithRandomNonce, which generates nonces in the module. Keep NewGCM for AEADs that only decrypt.",
		},
		"gcm-unknown": {
			Covers: "An AEAD from crypto/cipher.NewGCM, NewGCMWithNonceSize, or NewGCMWithTagSize that may encrypt: it leaves the function, isn't held by a local variable assigned once, or is used other than by its methods.",
			Fix:    "Encrypt with cipher.NewGCMWithRandomNonce. For an AEAD that only decrypts, keep it in a local variable and call only Open on it. If it only decrypts in a way fipsy can't see, waive the use as verified, with the evidence in the reason.",
		},
		"cfb": {
			Covers: "crypto/cipher.NewCFBEncrypter and NewCFBDecrypter.",
			Fix:    "Use AES-GCM (cipher.NewGCMWithRandomNonce), or AES-CTR or AES-CBC with an approved MAC. If stored data requires CFB, waive decryption as legacy.",
		},
		"ofb": {
			Covers: "crypto/cipher.NewOFB.",
			Fix:    "Use AES-GCM (cipher.NewGCMWithRandomNonce), or AES-CTR with an approved MAC. If stored data requires OFB, waive decryption as legacy.",
		},
		"mode-non-aes": {
			Covers: "crypto/cipher.NewCBCEncrypter, NewCBCDecrypter, NewCTR, NewGCM, NewGCMWithNonceSize, and NewGCMWithTagSize over a block that isn't from crypto/aes.NewCipher.",
			Fix:    "Make the block with crypto/aes.NewCipher.",
		},
		"block-unknown": {
			Covers: "A mode, or a block's Encrypt or Decrypt, over a cipher.Block that fipsy can't trace to crypto/aes.NewCipher or to another block.",
			Fix:    "Pass the block from crypto/aes.NewCipher directly, or through a local variable assigned once. Don't call Encrypt or Decrypt on an AES block: use a mode. If the block is AES under a mode, waive the use as verified, with the evidence in the reason.",
		},
		"ecb": {
			Covers: "Encrypt or Decrypt called on a block from crypto/aes.NewCipher.",
			Fix:    "Use a mode: cipher.NewGCMWithRandomNonce, NewCTR, or NewCBCEncrypter and NewCBCDecrypter.",
		},
		"hpke-gcm-nonce": {
			Covers: "crypto/hpke.AES128GCM and AES256GCM, and NewAEAD with their IDs, whose AEAD crypto/hpke.Seal or NewSender uses, with module v1.0.0 or v1.0.1.",
			Fix:    "Build with GOFIPS140=v1.26.0, whose HPKE encrypts with AES-GCM in approved mode, or use HPKE only to decrypt.",
		},
		"hpke-gcm-unknown": {
			Covers: "crypto/hpke.AES128GCM and AES256GCM, and NewAEAD with their IDs, whose AEAD fipsy can't follow to crypto/hpke.Open or NewRecipient, with module v1.0.0 or v1.0.1.",
			Fix:    "Build with GOFIPS140=v1.26.0, or pass the AEAD directly, or through a local variable, to crypto/hpke.Open or NewRecipient only.",
		},
		"hpke-gcm-module-unknown": {
			Covers: "crypto/hpke.AES128GCM and AES256GCM, and NewAEAD with their IDs, when the target's module isn't known.",
			Fix:    "Set the module: build with GOFIPS140=v1.26.0 for fipsy scan, or set target.gofips140 or policy.module in fipsy.hcl for fipsy-vet.",
		},
		"hpke-id-unknown":   {Fix: "Pass a constant ID, such as 0x0002 for AES-256-GCM, or call the constructor, such as crypto/hpke.AES256GCM, instead."},
		"hmac-key":          {Fix: "Use a key of at least 14 bytes (112 bits)."},
		"hmac-hash":         {Fix: "Use a SHA-2 or SHA-3 constructor, such as crypto/sha256.New."},
		"hmac-unknown":      {Fix: fixUnknown},
		"hkdf-secret":       {Fix: "Use a secret of at least 14 bytes (112 bits)."},
		"hkdf-hash":         {Fix: "Use a SHA-2 or SHA-3 constructor, such as crypto/sha256.New."},
		"hkdf-unknown":      {Fix: fixUnknown},
		"pbkdf2-salt":       {Fix: "Use a salt of at least 16 bytes (128 bits), such as one from crypto/rand.Read."},
		"pbkdf2-hash":       {Fix: "Use a SHA-2 or SHA-3 constructor, such as crypto/sha256.New."},
		"pbkdf2-key":        {Fix: "Derive a key of at least 14 bytes (112 bits)."},
		"pbkdf2-iterations": {Fix: "Use at least 1,000 iterations. SP 800-132 recommends as many as the application can afford."},
		"pbkdf2-unknown":    {Fix: fixUnknown},
		"rsa-key-size":      {Fix: "Generate keys of 2,048, 3,072, or 4,096 bits, the sizes CAVP tested."},
		"rsa-multi-prime":   {Fix: "Generate keys with crypto/rsa.GenerateKey, or GenerateMultiPrimeKey with two primes."},
		"rsa-hash":          {Fix: "Use SHA2-224, SHA2-256, SHA2-384, or SHA2-512, as crypto.SHA256 or the like."},
		"rsa-pss-salt":      {Fix: "Set PSSOptions.SaltLength to rsa.PSSSaltLengthEqualsHash."},
		"rsa-pkcs1v15-encryption": {
			Covers: "crypto/rsa.EncryptPKCS1v15, DecryptPKCS1v15, and DecryptPKCS1v15SessionKey, and (*rsa.PrivateKey).Decrypt with nil or *rsa.PKCS1v15DecryptOptions.",
			Fix:    "Use RSA-OAEP (crypto/rsa.EncryptOAEP) with SHA-2 or SHA-3, ML-KEM, or ECDH. If a protocol or stored data requires PKCS #1 v1.5 encryption, waive the use as protocol or legacy.",
		},
		"rsa-unknown":     {Fix: "Generate the key in the same function with crypto/rsa.GenerateKey, and pass constant hashes and *rsa.PSSOptions literals. fipsy can't see the size of a key parsed or loaded at run time, so such a key stays rsa-unknown: waive the use as verified, with how the key's size is assured."},
		"ecdsa-hash":      {Fix: "Use a SHA-2 or SHA-3 crypto.Hash, such as crypto.SHA256."},
		"ecdsa-unknown":   {Fix: "Pass a constant crypto.Hash, such as crypto.SHA256, or nil. " + waiveSeen},
		"ed25519ctx":      {Fix: "Sign with pure Ed25519 (no options context) or Ed25519ph (Hash: crypto.SHA512)."},
		"ed25519-unknown": {Fix: "Pass an *ed25519.Options literal, or a constant crypto.Hash. " + waiveSeen},
		"key-math-rand":   {Fix: "Fill a key or secret with crypto/rand.Read, or derive it from another key with crypto/hkdf. Fill a PBKDF2 salt, or at least 16 bytes of it, with crypto/rand.Read."},
		"key-constant":    {Fix: "Generate a key with crypto/rand.Read, derive it from another key with crypto/hkdf, or load it at run time from where it's stored. Make a new PBKDF2 salt for each password, with at least 16 bytes from crypto/rand.Read. If the constant is a test vector, as in a known-answer test, waive the use as non-security."},
		"rand-custom":     {Fix: "Pass crypto/rand.Reader, or nil where the function accepts it. A program that leaves cryptocustomrand off, as Go does by default, ignores the source for most of these functions."},
		"rand-unknown":    {Fix: "Pass crypto/rand.Reader directly. With fipsy-vet, or for a library's exported API, fipsy doesn't know whether a program sets cryptocustomrand=1: scan the programs with fipsy scan."},
		"hash-implementation": {
			Covers: "A method of a type outside the standard library that implements hash.Hash, unless the rule exempts the type.",
			Fix:    "Use a SHA-2 or SHA-3 hash, or HMAC with one, from the standard library. If the type is a checksum or isn't for security, waive the use as non-security.",
		},
		"cipher-implementation": {
			Covers: "A method of a type outside the standard library that implements cipher.Block, cipher.Stream, cipher.BlockMode, or cipher.AEAD, unless the rule exempts the type.",
			Fix:    "Use AES from crypto/aes with a mode from crypto/cipher. If the type only wraps the module's cipher, waive the use as verified, with the evidence in the reason.",
		},
		"c-crypto": {
			Covers: "C symbols whose names start with " + list(cPrefixes, "or") + ", in a binary.",
			Fix:    "Find the package that links OpenSSL or BoringSSL with cgo, and use the standard library's cryptography instead. fipsy binary lists linked symbols without failing.",
		},
		"unassessed": {
			Covers: "A use of a function of crypto, a package below it, or golang.org/x/crypto that no other rule classifies.",
			Fix:    "Nothing is required: an unassessed use fails a scan only when fail_on includes unassessed. For one that can be approved, see the approved services in fipsy rules and their checks in fipsy explain.",
		},
		"tls": {
			Covers: "A use of a function of crypto/tls.",
			Fix:    "Nothing is required: a TLS use fails a scan only when fail_on includes unassessed. Build every program to run in FIPS 140-3 mode by default without fips140ems=0, which the build checks show, so crypto/tls negotiates only what defaults_fips140.go allows, and don't override either at run time with GODEBUG, which fipsy can't see. Don't set Encrypted Client Hello, which crypto/tls doesn't filter. Use certificate keys of at least 2048 bits for RSA or on P-256, P-384, or P-521 for ECDSA. Leave tls.Config.Rand nil, since crypto/tls reads it for session ticket keys and RSA-PSS salts, and don't set KeyLogWriter, which writes the session's secrets out.",
		},
		"pem-encryption": {
			Covers: "crypto/x509.DecryptPEMBlock and EncryptPEMBlock.",
			Fix:    "Store a private key as unencrypted PKCS #8 with access controls, or encrypt it with AES-GCM (cipher.NewGCMWithRandomNonce) under a key from PBKDF2 with SHA-256. If stored keys need legacy PEM encryption, waive DecryptPEMBlock as legacy.",
		},

		"gofips140-unset": {
			Covers: "GOFIPS140, from the go environment for fipsy scan or the build info for fipsy binary.",
			Fix:    "Build with GOFIPS140 set to a certified module, such as v1.26.0. fipsy scan takes it from --gofips140, target.gofips140 in fipsy.hcl, or the go environment.",
		},
		"gofips140-latest": {
			Covers: "GOFIPS140.",
			Fix:    "Build with GOFIPS140 set to a certified module, such as v1.26.0.",
		},
		"gofips140-unknown": {
			Covers: "GOFIPS140.",
			Fix:    "Build with a module version fipsy knows, which fipsy rules --module lists, or update fipsy if a newer module is certified.",
		},
		"module-snapshot": {
			Covers: "GOFIPS140, compared with the module's validated snapshot.",
			Fix:    "Build with GOFIPS140 set to the snapshot the finding names.",
		},
		"module-status": {
			Covers: "The CMVP status of the module GOFIPS140 selects, from fipsy's policy data.",
			Fix:    "Build with a module whose certificate is Active, such as v1.26.0.",
		},
		"module-not-newest": {
			Covers: "The module GOFIPS140 selects, compared with the newest certified module for GOOS/GOARCH.",
			Fix:    "Build with the newest certified module, which the finding names, when the program can move to it.",
		},
		"fips-mode-off": {
			Covers: "fips140 in DefaultGODEBUG, which the go command sets from godebug lines in go.mod or go.work, //go:debug directives, and the Go version.",
			Fix:    "Add `godebug fips140=on` to go.mod, or `//go:debug fips140=on` before the main package's package clause.",
		},
		"fips-mode-only": {
			Covers: "fips140 in DefaultGODEBUG.",
			Fix:    "Use fips140=on in production. fips140=only makes non-approved algorithms fail, for testing.",
		},
		"custom-rand": {
			Covers: "cryptocustomrand in DefaultGODEBUG.",
			Fix:    "Remove cryptocustomrand=1 unless the program needs crypto APIs to read a caller's random source. With it, the rand-custom and rand-unknown rules apply to more calls.",
		},
		"tls-ems-off": {
			Covers: "fips140ems in DefaultGODEBUG, which the go command sets from godebug lines in go.mod or go.work and //go:debug directives.",
			Fix:    "Remove fips140ems=0. If a peer can't do TLS 1.2 with Extended Master Secret, it needs TLS 1.3 or an upgrade: without it, the connection's keys don't come from an approved KDF.",
		},
		"boringcrypto": {
			Covers: "GOEXPERIMENT.",
			Fix:    "Build without GOEXPERIMENT=boringcrypto, and with GOFIPS140 set to a certified module.",
		},
		"platform": {
			Covers: "GOOS and GOARCH, compared with the platforms in the module's Security Policy.",
			Fix:    "Build for a platform the finding's module lists, which fipsy rules --module shows, or with a module that lists this platform.",
		},
		"wasm-startup": {
			Covers: "GOOS=js and GOARCH=wasm.",
			Fix:    "Pass the module and its source to run() at startup, as the Security Policy's §11.1 describes.",
		},
		RuleModuleRequired: {
			Covers: "GOFIPS140, compared with policy.module in fipsy.hcl.",
			Fix:    "Build with GOFIPS140 set to the module the policy requires, or change policy.module.",
		},

		RuleObservedApproved: {
			Covers: "Each panic in a fipsy run whose first frame outside the standard library is an approved use's line and function. A failure that the Security Policy allows, such as GCM decryption with the caller's nonces, is expected and isn't reported.",
			Fix:    "fipsy approved a use that fips140=only rejects. Check the use's arguments, and report it at https://github.com/YakDriver/fipsy/issues with the use and the panic.",
		},
		RuleObservedUnexplained: {
			Covers: "Each failure in a fipsy run, a panic whose call site no use is or an error, which has no stack, whose candidate uses are all approved or missing: uses of the failing package, or with an argument that names its algorithm, in the failing code's package or its dependencies. A panic in test code, an error that a test file's uses can explain, and a failure that the Security Policy allows aren't reported.",
			Fix:    "Find the call in the failure's test, and check whether fipsy scans its package and the build it's in. If it does, report the failure at https://github.com/YakDriver/fipsy/issues.",
		},

		RuleWaiverInvalid: {
			Covers: "Each //fipsy:waive comment in the owner's code: the main module, workspace modules, and submodules that a directory replaces. Each verified waiver block, at each not-allowed or outside-module use it matches.",
			Fix:    "Write the comment as //fipsy:waive <category> <reason>, with a category of " + list(WaiverCategories, "or") + ". A not-allowed or outside-module use isn't an approved service, so waive it with a category other than verified, or narrow the block's package or uses.",
		},
		RuleWaiverUnused: {
			Covers: "Each //fipsy:waive comment, and each waiver block in fipsy.hcl and its waiver files.",
			Fix:    "Remove the waiver, or fix its line, package, or uses. A comment applies to its line, or to the next line when it's on its own. fipsy-vet doesn't report unused blocks.",
		},
		RuleWaiverExpired: {
			Covers: "Each use that a waiver block whose expires day has passed matches. fipsy scan --date sets the day.",
			Fix:    "Fix the uses, or review the decision and set a new expires day.",
		},
	}

	service := func(e Explanation, ids ...string) {
		for _, id := range ids {
			x := e
			x.NotApproved = slices.Clone(e.NotApproved)
			if strings.HasSuffix(id, "-5247") {
				x.NotApproved = slices.DeleteFunc(x.NotApproved, func(s string) bool { return s == naTest })
			}
			m[id] = x
		}
	}
	service(Explanation{NotApproved: []string{naModule}}, "sha256-5581", "sha512-5581", "sha3-5581", "sha256-5247", "sha512-5247", "sha3-5247")
	service(Explanation{NotApproved: []string{naModule, naHash, naPrograms, naUnread}}, "hash-new-5581", "hash-new-5247")
	service(Explanation{NotApproved: []string{naModule, naValue}}, "hmac-5581", "hmac-5247", "hkdf-5581", "hkdf-5247", "pbkdf2-5581", "pbkdf2-5247", "shake-5581", "shake-5247", "ed25519-sig-5581", "ed25519-sig-5247")
	service(Explanation{NotApproved: []string{naModule, naValue, naXHKDF}}, "x-hkdf-5581", "x-hkdf-5247")
	service(Explanation{NotApproved: []string{naModule, naValue, naXPBKDF2}}, "x-pbkdf2-5581", "x-pbkdf2-5247")
	service(Explanation{NotApproved: []string{naModule, naValue, naXSHA3}}, "x-shake-5581", "x-shake-5247")
	service(Explanation{NotApproved: []string{naModule, naValue, naXEd25519}}, "x-ed25519-sig-5581", "x-ed25519-sig-5247")
	service(Explanation{NotApproved: []string{naModule, naValue, naTest}}, "aes-5581", "aes-5247", "mldsa-keygen-5581", "mldsa-sig-5581")
	service(Explanation{NotApproved: []string{naModule, naTest}}, "mlkem-5581", "mlkem-5247")
	random := []string{naModule, naValue, naReader, naPrograms, naUnread, naTest}
	service(Explanation{NotApproved: random}, "rsa-keygen-5581", "rsa-keygen-5247", "ecdsa-keygen-5581", "ecdsa-keygen-5247", "ed25519-keygen-5581", "ed25519-keygen-5247", "ecdh-5581", "ecdh-5247")
	service(Explanation{NotApproved: append(slices.Clone(random), naXEd25519)}, "x-ed25519-keygen-5581", "x-ed25519-keygen-5247")
	service(Explanation{NotApproved: []string{naModule, naValue, naReader, naHashPSS, naPrograms, naUnread, naTest}}, "rsa-sig-5581", "rsa-sig-5247")
	service(Explanation{NotApproved: []string{naModule, naValue, naReader, naHashDet, naPrograms, naUnread, naTest}}, "ecdsa-sig-5581", "ecdsa-sig-5247")
	return m
}()
