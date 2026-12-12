package policy_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/YakDriver/fipsy/internal/policy"
)

// TestRules checks the table: unique IDs, a known class, a reason, a primary
// source, and known module versions.
func TestRules(t *testing.T) {
	t.Parallel()

	versions := []string{"v1.0.0", "v1.0.1", "v1.26.0"}
	seen := map[string]bool{}
	for _, r := range policy.Rules() {
		if r.ID == "" || seen[r.ID] {
			t.Errorf("rule ID %q is empty or repeated", r.ID)
		}
		seen[r.ID] = true
		if !slices.Contains([]string{policy.ClassNotAllowed, policy.ClassOutsideModule, policy.ClassUnknown}, r.Class) {
			t.Errorf("%s: class %q", r.ID, r.Class)
		}
		if r.Reason == "" || !strings.HasPrefix(r.Source, "https://") {
			t.Errorf("%s: reason %q, source %q", r.ID, r.Reason, r.Source)
		}
		if len(r.Modules) == 0 || slices.ContainsFunc(r.Modules, func(v string) bool { return !slices.Contains(versions, v) }) {
			t.Errorf("%s: modules %q, want versions among %q", r.ID, r.Modules, versions)
		}
		// A rule that gives way when the module isn't known gives way to an
		// unknown rule.
		if u, ok := r.ForModule(""); !ok || u.ID != r.ID && u.Class != policy.ClassUnknown {
			t.Errorf("%s: with no module, %q (%s), %t; want itself or an unknown rule", r.ID, u.ID, u.Class, ok)
		}
	}
}

func TestRule_ForModule(t *testing.T) {
	t.Parallel()

	tests := []struct {
		rule, module string
		want         string
	}{
		{rule: "mldsa-unavailable", module: "v1.0.0", want: "mldsa-unavailable"},
		{rule: "mldsa-unavailable", module: "v1.0.1", want: "mldsa-unavailable"},
		{rule: "mldsa-unavailable", module: "v1.26.0", want: ""},
		{rule: "mldsa-unavailable", module: "", want: "mldsa-module-unknown"},
		{rule: "hpke-gcm-nonce", module: "v1.0.0", want: "hpke-gcm-nonce"},
		{rule: "hpke-gcm-nonce", module: "v1.26.0", want: ""},
		{rule: "hpke-gcm-nonce", module: "", want: "hpke-gcm-module-unknown"},
		{rule: "hpke-gcm-unknown", module: "v1.26.0", want: ""},
		{rule: "hpke-gcm-unknown", module: "", want: "hpke-gcm-unknown"},
		{rule: "md5", module: "v1.26.0", want: "md5"},
		{rule: "md5", module: "", want: "md5"},
		{rule: "pbkdf2-iterations", module: "v1.0.0", want: ""},
		{rule: "pbkdf2-iterations", module: "", want: "pbkdf2-iterations"},
	}
	for _, tt := range tests {
		t.Run(tt.rule+"@"+tt.module, func(t *testing.T) {
			t.Parallel()

			r, ok := policy.RuleByID(tt.rule)
			if !ok {
				t.Fatalf("no rule %s", tt.rule)
			}
			got, ok := r.ForModule(tt.module)
			if ok != (tt.want != "") || ok && got.ID != tt.want {
				t.Errorf("ForModule(%q) = %q, %t; want %q", tt.module, got.ID, ok, tt.want)
			}
		})
	}
}

func TestRuleFor(t *testing.T) {
	t.Parallel()

	tests := []struct {
		pkg, fn string
		want    string
	}{
		{pkg: "crypto/md5", fn: "Sum", want: "md5"},
		{pkg: "crypto/rc4", fn: "(*Cipher).XORKeyStream", want: "rc4"},
		{pkg: "crypto/ecdh", fn: "X25519", want: "ecdh-x25519"},
		{pkg: "crypto/ecdh", fn: "P256", want: ""},
		{pkg: "crypto/hpke", fn: "ChaCha20Poly1305", want: "hpke-chacha20poly1305"},
		{pkg: "crypto/hpke", fn: "MLKEM768X25519", want: ""},
		{pkg: "crypto/hpke", fn: "AES128GCM", want: ""},
		{pkg: "crypto/mldsa", fn: "GenerateKey", want: "mldsa-unavailable"},
		{pkg: "crypto/mldsa", fn: "NewPrivateKey", want: "mldsa-unavailable"},
		{pkg: "crypto/mldsa", fn: "NewPublicKey", want: "mldsa-unavailable"},
		{pkg: "crypto/mldsa", fn: "Verify", want: "mldsa-unavailable"},
		// Key methods can't run without a key. Parameters and options do
		// nothing.
		{pkg: "crypto/mldsa", fn: "(*PrivateKey).Sign", want: ""},
		{pkg: "crypto/mldsa", fn: "(*PrivateKey).SignDeterministic", want: ""},
		{pkg: "crypto/mldsa", fn: "(*PublicKey).Bytes", want: ""},
		{pkg: "crypto/mldsa", fn: "MLDSA65", want: ""},
		{pkg: "crypto/mldsa", fn: "Parameters.SignatureSize", want: ""},
		{pkg: "crypto/mldsa", fn: "(*Options).HashFunc", want: ""},
		{pkg: "crypto/mlkem", fn: "GenerateKey768", want: ""},
		{pkg: "crypto/rand", fn: "Prime", want: "rand-prime"},
		{pkg: "crypto/rand", fn: "Read", want: ""},
		{pkg: "crypto/sha256", fn: "Sum256", want: ""},
		{pkg: "golang.org/x/crypto/nacl", fn: "F", want: "nacl"},
		{pkg: "golang.org/x/crypto/nacl/box", fn: "Seal", want: "nacl"},
		{pkg: "golang.org/x/crypto/naclx", fn: "F", want: ""},
		// Without a version, x/crypto/ed25519 may predate forwarding.
		{pkg: "golang.org/x/crypto/ed25519", fn: "Sign", want: "x-ed25519"},
		{pkg: "golang.org/x/crypto/ssh", fn: "Dial", want: ""},
		{pkg: "", fn: "F", want: ""},
	}
	for _, tt := range tests {
		t.Run(tt.pkg+"."+tt.fn, func(t *testing.T) {
			t.Parallel()

			r, ok := policy.RuleFor(tt.pkg, tt.fn, nil)
			if ok != (tt.want != "") || r.ID != tt.want {
				t.Errorf("RuleFor(%q, %q) = %q, %t; want %q", tt.pkg, tt.fn, r.ID, ok, tt.want)
			}
		})
	}
}

func TestHashRule(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		deps map[string]string
		pkgs map[string]bool
		want string
	}{
		{name: "SHA256", want: ""},
		{name: "SHA512_256", want: ""},
		{name: "SHA3_512", deps: map[string]string{"golang.org/x/crypto": "v0.59.0"}, want: ""},
		{name: "MD5", want: "md5"},
		{name: "MD5SHA1", want: "md5"},
		{name: "SHA1", want: "sha1"},
		{name: "MD4", want: "md4"},
		{name: "RIPEMD160", want: "ripemd160"},
		{name: "BLAKE2s_256", want: "blake2s"},
		{name: "BLAKE2b_384", want: "blake2b"},
		{name: "maxHash", want: "hash-unknown"},
		{name: "", want: "hash-unknown"},
	}
	// SHA-3 depends on whether an older x/crypto/sha3 registers its own.
	sha3 := map[string]bool{"golang.org/x/crypto/sha3": true}
	old := map[string]string{"golang.org/x/crypto": "v0.43.0"}
	current := map[string]string{"golang.org/x/crypto": "v0.44.0"}
	tests = append(tests, []struct {
		name string
		deps map[string]string
		pkgs map[string]bool
		want string
	}{
		{name: "SHA3_256", deps: old, pkgs: map[string]bool{}, want: ""},
		{name: "SHA3_256", deps: old, pkgs: sha3, want: "hash-registered"},
		{name: "SHA3_512", deps: old, pkgs: sha3, want: "hash-registered"},
		{name: "SHA3_256", deps: current, pkgs: sha3, want: ""},
		{name: "SHA3_256", pkgs: sha3, want: "hash-registered"},
		{name: "SHA3_256", deps: current, want: ""},
		{name: "SHA3_256", want: "hash-registered"},
		{name: "SHA256", deps: old, pkgs: sha3, want: ""},
	}...)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			r, ok := policy.HashRule(tt.name, tt.deps, tt.pkgs)
			if ok != (tt.want != "") || r.ID != tt.want {
				t.Errorf("HashRule(%q, %v, %v) = %q, %t; want %q", tt.name, tt.deps, tt.pkgs, r.ID, ok, tt.want)
			}
		})
	}
}

func TestSourceRules(t *testing.T) {
	t.Parallel()

	for _, v := range append(policy.ModuleVersions(), "") {
		rules := policy.SourceRules(v)
		seen := map[string]bool{}
		for _, r := range rules {
			if seen[r.ID] {
				t.Errorf("%q: %s twice", v, r.ID)
			}
			seen[r.ID] = true
		}
		// Every rule is in the list as itself or as its unknown rule, or
		// doesn't cover v.
		for _, r := range policy.Rules() {
			u, ok := r.ForModule(v)
			if r.ID == "c-crypto" {
				ok = false // Binaries only.
			}
			if ok != seen[u.ID] {
				t.Errorf("%q: %s gives %s, %t, but the list has it: %t", v, r.ID, u.ID, ok, seen[u.ID])
			}
		}
	}
	has := func(v, id string) bool {
		return slices.ContainsFunc(policy.SourceRules(v), func(r policy.Rule) bool { return r.ID == id })
	}
	switch {
	case !has("v1.0.0", "mldsa-unavailable"), has("v1.26.0", "mldsa-unavailable"), has("", "mldsa-unavailable"):
		t.Error("mldsa-unavailable should be in v1.0.0's rules only")
	case !has("", "mldsa-module-unknown"):
		t.Error("with no module, mldsa-module-unknown should be listed")
	case has("v1.0.0", "pbkdf2-iterations"), !has("v1.26.0", "pbkdf2-iterations"):
		t.Error("pbkdf2-iterations should be in v1.26.0's rules only")
	}
}

func TestLinkedRules(t *testing.T) {
	t.Parallel()

	rules := policy.LinkedRules()
	ids := map[string]bool{}
	for _, r := range rules {
		ids[r.ID] = true
		if r.Class != policy.ClassOutsideModule {
			t.Errorf("%s: class %s", r.ID, r.Class)
		}
	}
	// Every rule ClassifyLinked can report is listed.
	got := policy.ClassifyLinked([]string{"crypto/md5.Sum", "crypto/ecdh.X25519", "crypto/mldsa.NewPublicKey", "golang.org/x/crypto/nacl/box.Seal"}, []string{"EVP_DigestInit"}, nil)
	for _, l := range got {
		if !ids[l.Rule] {
			t.Errorf("linked rule %s isn't in LinkedRules", l.Rule)
		}
	}
	if !ids["c-crypto"] || ids["mldsa-unavailable"] || ids["hash-unknown"] {
		t.Errorf("LinkedRules = %v", ids)
	}
}
