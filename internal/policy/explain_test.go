package policy_test

import (
	"go/importer"
	"go/token"
	"slices"
	"strings"
	"testing"

	"github.com/YakDriver/fipsy/internal/policy"
)

// explainIDs returns every ID that Explain covers: the rules, the build
// checks, module-required, the waiver problems, and the run checks.
func explainIDs() []string {
	var ids []string
	for _, r := range policy.Rules() {
		ids = append(ids, r.ID)
	}
	for _, b := range policy.AllBuildRules() {
		ids = append(ids, b.ID)
	}
	ids = append(ids, policy.RuleModuleRequired)
	for _, w := range policy.WaiverRules {
		ids = append(ids, w.ID)
	}
	for _, r := range policy.RunRules {
		ids = append(ids, r.ID)
	}
	return ids
}

// TestExplain checks that every rule has what fipsy explain needs: what it
// covers, a fix for anything that reports, and, for an approved service,
// what keeps a use from being approved. Every rule a check names exists.
func TestExplain(t *testing.T) {
	t.Parallel()

	for _, id := range explainIDs() {
		e, ok := policy.Explain(id)
		if !ok {
			t.Errorf("%s: no explanation", id)
			continue
		}
		if e.Covers == "" {
			t.Errorf("%s: no covers", id)
		}
		r, isRule := policy.RuleByID(id)
		switch {
		case isRule && r.Class == policy.ClassApproved:
			if e.Fix != "" || len(e.NotApproved) == 0 {
				t.Errorf("%s: fix %q and not approved %q, want no fix and the conditions", id, e.Fix, e.NotApproved)
			}
		case e.Fix == "" || len(e.NotApproved) > 0:
			t.Errorf("%s: fix %q and not approved %q, want a fix and no conditions", id, e.Fix, e.NotApproved)
		}
		for _, c := range e.Checks {
			if len(c.Functions) == 0 || c.Argument == "" || c.Requires == "" {
				t.Errorf("%s: check %+v is missing a field", id, c)
			}
			for _, rule := range append(slices.Clone(c.Fails), c.Unknown) {
				if _, ok := policy.RuleByID(rule); rule != "" && !ok {
					t.Errorf("%s: check of %s names rule %q, which doesn't exist", id, c.Argument, rule)
				}
			}
			// A rule's own checks report it. An approved service's are its
			// functions' checks.
			if !isRule || r.Class == policy.ClassApproved {
				continue
			}
			if !slices.Contains(c.Fails, id) && c.Unknown != id {
				t.Errorf("%s: check of %s reports %q and %q, not the rule", id, c.Argument, c.Fails, c.Unknown)
			}
		}
	}
	if _, ok := policy.Explain("no-such-rule"); ok {
		t.Error(`Explain("no-such-rule") is ok`)
	}
}

// TestExplain_reported checks that every rule the analyzer reports for an
// argument has a check, so fipsy explain shows its threshold.
func TestExplain_reported(t *testing.T) {
	t.Parallel()

	for _, id := range []string{
		"hmac-key", "hmac-hash", "hmac-unknown", "hkdf-secret", "hkdf-hash", "hkdf-unknown",
		"pbkdf2-salt", "pbkdf2-hash", "pbkdf2-key", "pbkdf2-iterations", "pbkdf2-unknown",
		"gcm-nonce", "gcm-unknown", "mode-non-aes", "block-unknown", "ecb",
		"hpke-gcm-nonce", "hpke-gcm-unknown", "hpke-id-unknown",
		"rsa-key-size", "rsa-multi-prime", "rsa-hash", "rsa-pss-salt", "rsa-unknown",
		"ecdsa-hash", "ecdsa-unknown", "ed25519ctx", "ed25519-unknown", "rand-custom", "rand-unknown", "hash-unknown",
		"key-math-rand", "key-constant",
	} {
		if e, _ := policy.Explain(id); len(e.Checks) == 0 {
			t.Errorf("%s: no checks", id)
		}
	}
}

// TestExplain_functions checks that each check's functions are declared,
// so a typo can't drop a check from an approved service.
func TestExplain_functions(t *testing.T) {
	t.Parallel()

	imp := importer.ForCompiler(token.NewFileSet(), "source", nil)
	seen := map[string]bool{}
	for _, id := range explainIDs() {
		e, _ := policy.Explain(id)
		for _, c := range e.Checks {
			for _, f := range c.Functions {
				if seen[f] {
					continue
				}
				seen[f] = true
				pkg, sym := splitFullName(f)
				// fipsy doesn't depend on golang.org/x/crypto.
				if strings.HasPrefix(pkg, "golang.org/x/crypto/") {
					continue
				}
				p, err := imp.Import(pkg)
				if err != nil {
					t.Fatalf("%s: %v", f, err)
				}
				if !declared(p, sym) {
					t.Errorf("%s: %s isn't declared", id, f)
				}
			}
		}
	}
}

// splitFullName splits a full function name into its package path and its
// symbol name, as declared takes it: "(*crypto/rsa.PrivateKey).Sign" is
// "crypto/rsa" and "(*PrivateKey).Sign", and "(crypto.Hash).New" is
// "crypto" and "Hash.New".
func splitFullName(f string) (pkg, sym string) {
	if rest, ok := strings.CutPrefix(f, "("); ok {
		recv, method, _ := strings.Cut(rest, ")")
		star := strings.HasPrefix(recv, "*")
		recv = strings.TrimPrefix(recv, "*")
		i := strings.LastIndex(recv, ".")
		if star {
			return recv[:i], "(*" + recv[i+1:] + ")" + method
		}
		return recv[:i], recv[i+1:] + method
	}
	i := strings.LastIndex(f, ".")
	return f[:i], f[i+1:]
}

// TestExplain_services checks an approved service's checks: its own
// functions', with a threshold from the analyzer's data, and a rule that
// doesn't cover the service's modules left out.
func TestExplain_services(t *testing.T) {
	t.Parallel()

	check := func(id, fn, arg string) policy.Check {
		t.Helper()
		e, _ := policy.Explain(id)
		for _, c := range e.Checks {
			if c.Argument == arg && slices.Contains(c.Functions, fn) {
				return c
			}
		}
		t.Fatalf("%s: no check of %s of %s in %+v", id, arg, fn, e.Checks)
		return policy.Check{}
	}

	// PBKDF2's key length rule is Security Policy 5581's alone. With v1.0.x,
	// a short key isn't approved but isn't a finding.
	if c := check("pbkdf2-5581", "crypto/pbkdf2.Key", "key length"); !slices.Equal(c.Fails, []string{"pbkdf2-key"}) || !strings.Contains(c.Requires, "At least 14,") {
		t.Errorf("pbkdf2-5581 key length = %+v, want pbkdf2-key and at least 14", c)
	}
	// With v1.0.x, params reports neither a short nor an unresolved key
	// length.
	if c := check("pbkdf2-5247", "crypto/pbkdf2.Key", "key length"); len(c.Fails) != 0 || c.Unknown != "" {
		t.Errorf("pbkdf2-5247 key length = %+v, want no rules", c)
	}
	if c := check("pbkdf2-5247", "crypto/pbkdf2.Key", "salt"); !slices.Equal(c.Fails, []string{"pbkdf2-salt", "key-math-rand", "key-constant"}) || c.Unknown != "pbkdf2-unknown" {
		t.Errorf("pbkdf2-5247 salt = %+v, want pbkdf2-salt, key-math-rand, key-constant, and pbkdf2-unknown", c)
	}
	// hpkeID reports these for the IDs that select them.
	for _, id := range []string{"ecdh-x25519", "hpke-chacha20poly1305"} {
		if c := check(id, "crypto/hpke.NewKEM", "id"); !slices.Contains(c.Fails, id) {
			t.Errorf("%s: HPKE ID check fails %q", id, c.Fails)
		}
	}
	// A loop is allowed around the SHAKE's declaration, not between it and
	// the Read.
	if c := check("shake-5581", "(*crypto/sha3.SHAKE).Read", "p, and the SHAKE"); !strings.Contains(c.Requires, "in no loop whose body doesn't declare the variable") {
		t.Errorf("shake-5581 Read = %q", c.Requires)
	}
	// cryptoHash reports hash-registered for the hashes these run.
	if e, _ := policy.Explain("hash-registered"); !strings.Contains(e.Covers, "RSA-PSS, RSA-OAEP, or a deterministic ECDSA signature") {
		t.Errorf("hash-registered covers %q", e.Covers)
	}
	// (*rsa.PrivateKey).Decrypt's options choose PKCS #1 v1.5 decryption.
	if c := check("rsa-pkcs1v15-encryption", "(*crypto/rsa.PrivateKey).Decrypt", "opts"); !slices.Equal(c.Fails, []string{"rsa-pkcs1v15-encryption"}) {
		t.Errorf("rsa-pkcs1v15-encryption: Decrypt opts check fails %q", c.Fails)
	}
	// Ed25519 options pass with a SHA-512 or zero hash only.
	if c := check("ed25519-sig-5581", "crypto/ed25519.VerifyWithOptions", "opts"); !strings.Contains(c.Requires, "whose Hash is zero or crypto.SHA512 with an omitted or empty Context, or crypto.SHA512 with a constant Context") {
		t.Errorf("ed25519-sig-5581 opts = %q", c.Requires)
	}
	if c := check("rsa-keygen-5581", "crypto/rsa.GenerateKey", "bits"); !strings.Contains(c.Requires, "2,048, 3,072, or 4,096") {
		t.Errorf("rsa-keygen-5581 bits = %q, want the sizes from policy.RSAKeyBits", c.Requires)
	}
	if c := check("shake-5581", "crypto/sha3.SumSHAKE128", "length"); !strings.Contains(c.Requires, "2 to 8,192 bytes") {
		t.Errorf("shake-5581 length = %q, want 2 to 8,192 bytes", c.Requires)
	}
	c := check("aes-5581", "crypto/cipher.NewGCM", "the AEAD")
	if !slices.Equal(c.Functions, []string{"crypto/cipher.NewGCM"}) {
		t.Errorf("aes-5581 AEAD check functions = %q, want only NewGCM, the service's", c.Functions)
	}
	if e, _ := policy.Explain("sha256-5581"); len(e.Checks) != 0 || !strings.Contains(e.Covers, "crypto/sha256.Sum256") {
		t.Errorf("sha256-5581 = %+v, want no checks and Sum256 covered", e)
	}
	if e, _ := policy.Explain("sha3-5581"); !strings.Contains(e.Covers, "(*crypto/sha3.SHA3).Write") {
		t.Errorf("sha3-5581 covers %q, want (*crypto/sha3.SHA3).Write", e.Covers)
	}
	if e, _ := policy.Explain("hash-new-5581"); !strings.Contains(e.Covers, "(crypto.Hash).New") {
		t.Errorf("hash-new-5581 covers %q, want (crypto.Hash).New", e.Covers)
	}
	// A condition that only some functions depend on says which.
	rsa, _ := policy.Explain("rsa-sig-5581")
	ecdsa, _ := policy.Explain("ecdsa-sig-5581")
	if !slices.ContainsFunc(rsa.NotApproved, func(s string) bool { return strings.HasPrefix(s, "For RSA-PSS,") }) ||
		!slices.ContainsFunc(ecdsa.NotApproved, func(s string) bool { return strings.HasPrefix(s, "For a deterministic ECDSA signature,") }) {
		t.Errorf("hash registry conditions: RSA %q, ECDSA %q, want them scoped to PSS and deterministic signatures", rsa.NotApproved, ecdsa.NotApproved)
	}
	// The DRBG of module v1.0.x can't be replaced by a test.
	e26, _ := policy.Explain("rsa-keygen-5581")
	e10, _ := policy.Explain("rsa-keygen-5247")
	if len(e26.NotApproved) != len(e10.NotApproved)+1 {
		t.Errorf("rsa-keygen not approved: v1.26.0 %q, v1.0.x %q, want one more for v1.26.0's testing/cryptotest", e26.NotApproved, e10.NotApproved)
	}
}

// TestExplain_covers checks Covers for a package rule, a rule over a
// package and the packages below it, and a rule without a package.
func TestExplain_covers(t *testing.T) {
	t.Parallel()

	for id, want := range map[string]string{
		"md5":          "Every function of crypto/md5. Also uses of (crypto.Hash).New that a check below reports under this rule.",
		"cfb":          "crypto/cipher.NewCFBEncrypter and NewCFBDecrypter.",
		"nacl":         "Every function of golang.org/x/crypto/nacl and the packages below it.",
		"hmac-key":     "Uses of crypto/hmac.New that a check below reports under this rule.",
		"rsa-pss-salt": "Uses of crypto/rsa.SignPSS, crypto/rsa.VerifyPSS, or (*crypto/rsa.PrivateKey).Sign that a check below reports under this rule.",
	} {
		if e, _ := policy.Explain(id); e.Covers != want {
			t.Errorf("%s covers %q, want %q", id, e.Covers, want)
		}
	}
}
