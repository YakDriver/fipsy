package policy_test

import (
	"go/build"
	"go/importer"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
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
		if !slices.Contains(policy.Classes, r.Class) {
			t.Errorf("%s: class %q", r.ID, r.Class)
		}
		if r.Reason == "" || !strings.HasPrefix(r.Source, "https://") {
			t.Errorf("%s: reason %q, source %q", r.ID, r.Reason, r.Source)
		}
		if len(r.Modules) == 0 || slices.ContainsFunc(r.Modules, func(v string) bool { return !slices.Contains(versions, v) }) {
			t.Errorf("%s: modules %q, want versions among %q", r.ID, r.Modules, versions)
		}
		// A rule that gives way when the module isn't known gives way to an
		// unknown rule, or, for an approved service, to unassessed: with
		// the module unknown, nothing is approved.
		u, ok := r.ForModule("")
		want := policy.ClassUnknown
		if r.Class == policy.ClassApproved {
			want = policy.ClassUnassessed
		}
		if !ok || u.ID != r.ID && u.Class != want || u.Class == policy.ClassApproved {
			t.Errorf("%s: with no module, %q (%s), %t; want itself or a rule of class %s", r.ID, u.ID, u.Class, ok, want)
		}
	}
}

func TestApprovedRule(t *testing.T) {
	t.Parallel()

	tests := []struct {
		pkg, fn, module string
		want            string
	}{
		{pkg: "crypto/sha256", fn: "Sum256", module: "v1.26.0", want: "sha256-5581"},
		{pkg: "crypto/sha256", fn: "Sum256", module: "v1.0.0", want: "sha256-5247"},
		{pkg: "crypto/sha256", fn: "Sum256", module: "v1.0.1", want: "sha256-5247"},
		{pkg: "crypto/sha512", fn: "New512_224", module: "v1.26.0", want: "sha512-5581"},
		{pkg: "crypto/sha3", fn: "(*SHA3).Write", module: "v1.26.0", want: "sha3-5581"},
		{pkg: "crypto/hmac", fn: "New", module: "v1.0.0", want: "hmac-5247"},
		// With the module unknown, nothing is approved.
		{pkg: "crypto/sha256", fn: "Sum256", module: ""},
		{pkg: "crypto/sha3", fn: "SumSHAKE128", module: "v1.26.0", want: "shake-5581"},
		{pkg: "crypto/sha3", fn: "(*SHAKE).MarshalBinary", module: "v1.26.0"},
		{pkg: "crypto/sha3", fn: "(*SHA3).MarshalBinary", module: "v1.26.0"},
		{pkg: "crypto/hmac", fn: "Equal", module: "v1.26.0"},
		{pkg: "golang.org/x/crypto/sha3", fn: "New256", module: "v1.26.0"},
	}
	for _, tt := range tests {
		r, ok := policy.ApprovedRule(tt.pkg, tt.fn, tt.module)
		if ok != (tt.want != "") || r.ID != tt.want || ok && r.Class != policy.ClassApproved {
			t.Errorf("ApprovedRule(%q, %q, %q) = %q (%s), %t; want %q", tt.pkg, tt.fn, tt.module, r.ID, r.Class, ok, tt.want)
		}
	}
}

// TestApprovedRule_functions checks that every function an approved
// service names exists in the standard library this fipsy was built with,
// so a typo can't hide a row.
func TestApprovedRule_functions(t *testing.T) {
	t.Parallel()

	imp := importer.ForCompiler(token.NewFileSet(), "source", nil)
	for _, r := range policy.Rules() {
		if r.Class != policy.ClassApproved {
			continue
		}
		if len(r.Functions) == 0 {
			t.Errorf("%s: no functions", r.ID)
		}
		// fipsy doesn't depend on golang.org/x/crypto. An approved function
		// there has to forward to the standard library at a late version,
		// and not at an early one.
		if strings.HasPrefix(r.Package, "golang.org/x/crypto/") {
			for _, fn := range r.Functions {
				_, late := policy.RuleFor(r.Package, fn, map[string]string{"golang.org/x/crypto": "v9.9.9"})
				_, early := policy.RuleFor(r.Package, fn, map[string]string{"golang.org/x/crypto": "v0.0.0-20000101000000-000000000000"})
				if late || !early {
					t.Errorf("%s: %s.%s doesn't forward to the standard library", r.ID, r.Package, fn)
				}
			}
			continue
		}
		pkg, err := imp.Import(r.Package)
		if err != nil {
			t.Fatalf("%s: %v", r.ID, err)
		}
		for _, fn := range r.Functions {
			if !declared(pkg, fn) {
				t.Errorf("%s: %s.%s isn't declared", r.ID, r.Package, fn)
			}
		}
	}
}

// declared reports whether pkg has the exported function fn, by symbol
// name: "Sum256" or "(*SHA3).Write".
func declared(pkg *types.Package, fn string) bool {
	recv, method, isMethod := strings.Cut(fn, ").")
	if !isMethod {
		// A method with a value receiver, such as "PrivateKey.Sign".
		recv, method, isMethod = strings.Cut(fn, ".")
	}
	if !isMethod {
		f, ok := pkg.Scope().Lookup(fn).(*types.Func)
		return ok && f.Exported()
	}
	name := strings.TrimPrefix(recv, "(*")
	tn, ok := pkg.Scope().Lookup(name).(*types.TypeName)
	if !ok {
		return false
	}
	// An interface's methods aren't in its pointer's method set.
	t := tn.Type()
	if !types.IsInterface(t) {
		t = types.NewPointer(t)
	}
	obj, _, _ := types.LookupFieldOrMethod(t, true, pkg, method)
	f, ok := obj.(*types.Func)
	return ok && f.Exported()
}

func TestWaiverBlock(t *testing.T) {
	t.Parallel()

	u := policy.Use{Package: "a/b", Function: "crypto/md5.Sum"}
	tests := []struct {
		block policy.WaiverBlock
		want  bool
	}{
		{policy.WaiverBlock{Package: "a/b"}, true},
		{policy.WaiverBlock{Package: "a"}, false},
		{policy.WaiverBlock{Uses: []string{"crypto/sha1.Sum", "crypto/md5.Sum"}}, true},
		{policy.WaiverBlock{Uses: []string{"crypto/md5.New"}}, false},
		{policy.WaiverBlock{Package: "a/b", Uses: []string{"crypto/md5.Sum"}}, true},
		{policy.WaiverBlock{Package: "a/c", Uses: []string{"crypto/md5.Sum"}}, false},
	}
	for _, tt := range tests {
		if got := tt.block.Matches(u); got != tt.want {
			t.Errorf("%+v matches %+v: %t, want %t", tt.block, u, got, tt.want)
		}
	}
	// The expiry date is the last day the waiver applies.
	w := policy.WaiverBlock{Expires: "2026-12-14"}
	for date, want := range map[string]bool{"2026-12-13": false, "2026-12-14": false, "2026-12-15": true, "": false} {
		if got := w.Expired(date); got != want {
			t.Errorf("expires 2026-12-14, on %q: expired %t, want %t", date, got, want)
		}
	}
	if (policy.WaiverBlock{}).Expired("2099-01-01") {
		t.Error("a block with no expiry expired")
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

// TestForwards checks which golang.org/x/crypto functions forward to the
// standard library, and that RuleFor agrees for calls to them.
func TestForwards(t *testing.T) {
	t.Parallel()

	current := map[string]string{"golang.org/x/crypto": "v0.59.0"}
	old := map[string]string{"golang.org/x/crypto": "v0.50.0"}
	// Another module could provide golang.org/x/crypto/sha3, at a version
	// fipsy doesn't know.
	nested := map[string]string{"golang.org/x/crypto": "v0.59.0", "golang.org/x/crypto/sha3": "v1.0.0"}
	tests := []struct {
		pkg, fn  string
		deps     map[string]string
		want     bool
		wantRule string
	}{
		{pkg: "golang.org/x/crypto/hkdf", fn: "Extract", deps: current, want: true},
		{pkg: "golang.org/x/crypto/hkdf", fn: "Extract.func1", deps: current, want: true},
		{pkg: "golang.org/x/crypto/hkdf", fn: "Extract", deps: old, wantRule: "x-hkdf"},
		{pkg: "golang.org/x/crypto/hkdf", fn: "Extract", wantRule: "x-hkdf"},
		{pkg: "golang.org/x/crypto/hkdf", fn: "Expand", deps: current, wantRule: "x-hkdf"},
		{pkg: "golang.org/x/crypto/sha3", fn: "New256", deps: current, want: true},
		{pkg: "golang.org/x/crypto/sha3", fn: "(*shakeWrapper).Read", deps: current, want: true},
		{pkg: "golang.org/x/crypto/sha3", fn: "NewLegacyKeccak256", deps: current, wantRule: "x-sha3"},
		{pkg: "golang.org/x/crypto/sha3", fn: "New256", deps: nested, wantRule: "x-sha3"},
		{pkg: "golang.org/x/crypto/ed25519", fn: "GenerateKey", deps: current, want: true},
		// The rule covers the packages below x/crypto/ed25519, but only the
		// package itself forwards.
		{pkg: "golang.org/x/crypto/ed25519/example", fn: "F", deps: current},
		{pkg: "crypto/hkdf", fn: "Extract", deps: current},
	}
	for _, tt := range tests {
		t.Run(tt.pkg+"."+tt.fn, func(t *testing.T) {
			t.Parallel()

			if got := policy.Forwards(tt.pkg, tt.fn, tt.deps); got != tt.want {
				t.Errorf("Forwards(%q, %q, %v) = %t, want %t", tt.pkg, tt.fn, tt.deps, got, tt.want)
			}
			if tt.wantRule == "" {
				return
			}
			if r, ok := policy.RuleFor(tt.pkg, tt.fn, tt.deps); !ok || r.ID != tt.wantRule {
				t.Errorf("RuleFor(%q, %q, %v) = %q, %t; want %q", tt.pkg, tt.fn, tt.deps, r.ID, ok, tt.wantRule)
			}
		})
	}
}

// TestApprovedHashRegistrar checks that the standard library package named
// for each approved hash registers it, in the source this fipsy was built
// with.
func TestApprovedHashRegistrar(t *testing.T) {
	t.Parallel()

	for _, name := range policy.ApprovedHashes() {
		pkg := policy.ApprovedHashRegistrar(name)
		if pkg == "" {
			t.Errorf("%s: no registrar", name)
			continue
		}
		bp, err := build.Import(pkg, "", 0)
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, file := range bp.GoFiles {
			f := filepath.Join(bp.Dir, file)
			src, err := os.ReadFile(f) //nolint:gosec // G304: a file of the standard library package.
			if err != nil {
				t.Fatal(err)
			}
			found = found || strings.Contains(string(src), "crypto.RegisterHash(crypto."+name+",")
		}
		if !found {
			t.Errorf("%s: %s doesn't register it", name, pkg)
		}
	}
}

func TestHashRule(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		deps    map[string]string
		allDeps bool
		pkgs    map[string]bool
		want    string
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
	none := map[string]string{"example.com/m": ""}
	tests = append(tests, []struct {
		name    string
		deps    map[string]string
		allDeps bool
		pkgs    map[string]bool
		want    string
	}{
		{name: "SHA3_256", deps: old, pkgs: map[string]bool{}, want: ""},
		{name: "SHA3_256", deps: old, pkgs: sha3, want: "hash-registered"},
		{name: "SHA3_512", deps: old, pkgs: sha3, want: "hash-registered"},
		{name: "SHA3_256", deps: current, pkgs: sha3, want: ""},
		{name: "SHA3_256", pkgs: sha3, want: "hash-registered"},
		{name: "SHA3_256", deps: current, want: ""},
		{name: "SHA3_256", want: "hash-registered"},
		{name: "SHA256", deps: old, pkgs: sha3, want: ""},
		// With every module listed, one that isn't listed isn't in the
		// build. Without, it may be.
		{name: "SHA3_256", deps: none, allDeps: true, want: ""},
		{name: "SHA3_256", deps: none, want: "hash-registered"},
		{name: "SHA3_256", deps: old, allDeps: true, want: "hash-registered"},
		{name: "SHA3_256", deps: none, allDeps: true, pkgs: sha3, want: "hash-registered"},
		// Another module can provide golang.org/x/crypto/sha3, at a
		// version fipsy doesn't know, even beside a current x/crypto.
		{name: "SHA3_256", deps: map[string]string{"golang.org/x/crypto/sha3": ""}, allDeps: true, want: "hash-registered"},
		{name: "SHA3_256", deps: map[string]string{"golang.org/x/crypto": "v0.59.0", "golang.org/x/crypto/sha3": "v1.0.0"}, allDeps: true, want: "hash-registered"},
		{name: "SHA3_256", deps: map[string]string{"golang.org/x/crypto": "v0.59.0", "golang.org/x/crypto/sha3": "v1.0.0"}, pkgs: sha3, want: "hash-registered"},
		{name: "SHA3_256", deps: map[string]string{"golang.org/x": "v1.0.0"}, allDeps: true, want: "hash-registered"},
		{name: "SHA3_256", deps: map[string]string{"golang.org/x/cryptography": "v1.0.0"}, allDeps: true, want: ""},
	}...)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			r, ok := policy.HashRule(tt.name, tt.deps, tt.allDeps, tt.pkgs)
			if ok != (tt.want != "") || r.ID != tt.want {
				t.Errorf("HashRule(%q, %v, %t, %v) = %q, %t; want %q", tt.name, tt.deps, tt.allDeps, tt.pkgs, r.ID, ok, tt.want)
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
	case !has("", "mldsa-module-unknown"), !has("", "hpke-gcm-module-unknown"):
		t.Error("with no module, mldsa-module-unknown and hpke-gcm-module-unknown should be listed")
	case has("v1.26.0", "mldsa-module-unknown"), has("v1.0.0", "hpke-gcm-module-unknown"):
		t.Error("with a known module, the rules for an unknown one can't apply")
	case !has("v1.26.0", "unassessed"), !has("", "unassessed"):
		t.Error("unassessed should always be listed")
	case has("v1.0.0", "pbkdf2-iterations"), !has("v1.26.0", "pbkdf2-iterations"):
		t.Error("pbkdf2-iterations should be in v1.26.0's rules only")
	case !has("v1.26.0", "sha256-5581"), has("v1.26.0", "sha256-5247"), !has("v1.0.1", "sha256-5247"), has("", "sha256-5581"), has("", "sha256-5247"):
		t.Error("sha256-5581 should be in v1.26.0's rules only, and sha256-5247 in v1.0.0's and v1.0.1's")
	}
	// With no module, nothing is approved.
	if slices.ContainsFunc(policy.SourceRules(""), func(r policy.Rule) bool { return r.Class == policy.ClassApproved }) {
		t.Error("an approved service is in the rules for no module")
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

func TestImplements(t *testing.T) {
	t.Parallel()

	tests := []struct {
		pkg  string
		want bool
	}{
		{pkg: "golang.org/x/crypto/cast5", want: true},
		{pkg: "github.com/ProtonMail/go-crypto/openpgp/packet", want: true},
		{pkg: "github.com/cloudflare/circl/sign/ed448", want: true},
		// Some of its functions forward to the standard library.
		{pkg: "golang.org/x/crypto/hkdf", want: false},
		// A protocol whose uses of cryptography are its own.
		{pkg: "golang.org/x/crypto/ssh", want: false},
		{pkg: "crypto/md5", want: true},
		{pkg: "crypto/sha256", want: false},
		{pkg: "example.com/app", want: false},
	}
	for _, tt := range tests {
		t.Run(tt.pkg, func(t *testing.T) {
			t.Parallel()

			if got := policy.Implements(tt.pkg); got != tt.want {
				t.Errorf("Implements(%q) = %t, want %t", tt.pkg, got, tt.want)
			}
		})
	}
}

func TestInterfaceRule(t *testing.T) {
	t.Parallel()

	tests := []struct {
		iface, typ string
		want       string
	}{
		{iface: "hash.Hash", typ: "example.com/p.digest", want: "hash-implementation"},
		{iface: "crypto/cipher.Block", typ: "example.com/p.block", want: "cipher-implementation"},
		{iface: "crypto/cipher.AEAD", typ: "example.com/p.aead", want: "cipher-implementation"},
		{iface: "hash.Hash", typ: "github.com/cespare/xxhash/v2.Digest"},
		{iface: "hash.Hash", typ: "github.com/klauspost/compress/zstd/internal/xxhash.Digest"},
		{iface: "hash.Hash", typ: "github.com/ulikunitz/xz.crc32Hash"},
		{iface: "hash.Hash", typ: "github.com/ulikunitz/xz.crc64Hash"},
		{iface: "hash.Hash", typ: "github.com/ulikunitz/xz.noneHash"},
		{iface: "hash.Hash", typ: "github.com/aliyun/aliyun-oss-go-sdk/oss.digest"},
		// An exemption names one type, not its package or module.
		{iface: "hash.Hash", typ: "github.com/klauspost/compress/zstd/internal/xxhash.digest", want: "hash-implementation"},
		{iface: "hash.Hash", typ: "github.com/klauspost/compress/zstd.Digest", want: "hash-implementation"},
		{iface: "hash.Hash", typ: "github.com/ulikunitz/xz.sha256Hash", want: "hash-implementation"},
		{iface: "hash.Hash", typ: "github.com/aliyun/aliyun-oss-go-sdk/oss.md5Digest", want: "hash-implementation"},
		{iface: "hash.Hash", typ: "github.com/Azure/go-ntlmssp/internal/md4.digest", want: "hash-implementation"},
		{iface: "hash.Hash", typ: "golang.org/x/crypto/ssh.truncatingMAC"},
		{iface: "crypto/cipher.Stream", typ: "golang.org/x/crypto/ssh.noneCipher"},
		// An exemption is for its own rule's interfaces only.
		{iface: "crypto/cipher.Stream", typ: "github.com/cespare/xxhash/v2.Digest", want: "cipher-implementation"},
		{iface: "io.Writer", typ: "example.com/p.digest"},
	}
	for _, tt := range tests {
		t.Run(tt.iface+" "+tt.typ, func(t *testing.T) {
			t.Parallel()

			r, ok := policy.InterfaceRule(tt.iface, tt.typ)
			if ok != (tt.want != "") || r.ID != tt.want {
				t.Errorf("InterfaceRule(%q, %q) = %q, %t, want %q", tt.iface, tt.typ, r.ID, ok, tt.want)
			}
			if ok && r.Class != policy.ClassUnknown {
				t.Errorf("class = %s, want unknown", r.Class)
			}
		})
	}
}

func TestClassified(t *testing.T) {
	t.Parallel()

	for pkg, want := range map[string]bool{
		"golang.org/x/crypto/blake2b":                       true,
		"golang.org/x/crypto/sha3":                          true,
		"github.com/cloudflare/circl/sign/ed448":            true,
		"golang.org/x/crypto/ssh":                           false,
		"github.com/cespare/xxhash/v2":                      false,
		"example.com/app":                                   false,
		"golang.org/x/crypto/ed25519/internal/edwards25519": true,
	} {
		if got := policy.Classified(pkg); got != want {
			t.Errorf("Classified(%q) = %t, want %t", pkg, got, want)
		}
	}
}

func TestOmitted(t *testing.T) {
	t.Parallel()

	tests := []struct {
		from, pkg, fn string
		want          string
	}{
		{from: "golang.org/x/crypto/ssh", pkg: "golang.org/x/crypto/ssh", fn: "Marshal", want: policy.OmittedInternal},
		{from: "golang.org/x/crypto/cryptobyte", pkg: "golang.org/x/crypto/cryptobyte", fn: "(*String).ReadASN1", want: policy.OmittedInternal},
		// A reference into the package, or across packages, is a use.
		{from: "example.com/app", pkg: "golang.org/x/crypto/ssh", fn: "Marshal"},
		{from: "golang.org/x/crypto/ssh", pkg: "golang.org/x/crypto/cryptobyte", fn: "(*String).ReadASN1"},
		{from: "golang.org/x/crypto/ssh", pkg: "crypto/hmac", fn: "New"},
		// Only golang.org/x/crypto's packages.
		{from: "crypto/tls", pkg: "crypto/tls", fn: "Client"},
		{from: "golang.org/x/cryptofake", pkg: "golang.org/x/cryptofake", fn: "F"},
		{from: "example.com/app", pkg: "crypto/fips140", fn: "Enabled", want: policy.OmittedStatus},
		{from: "example.com/app", pkg: "crypto/fips140", fn: "Enforced", want: policy.OmittedStatus},
		{from: "golang.org/x/crypto/ssh", pkg: "crypto/fips140", fn: "Version", want: policy.OmittedStatus},
		{from: "example.com/app", pkg: "crypto/fips140", fn: "WithoutEnforcement"},
		// A function a rule covers, for any module, is a use.
		{from: "golang.org/x/crypto/sha3", pkg: "golang.org/x/crypto/sha3", fn: "ShakeSum128"},
		{from: "golang.org/x/crypto/md4", pkg: "golang.org/x/crypto/md4", fn: "New"},
	}
	deps := map[string]string{"golang.org/x/crypto": "v0.59.0"}
	for _, tt := range tests {
		got, ok := policy.Omitted(tt.from, tt.pkg, tt.fn, deps)
		if got != tt.want || ok != (tt.want != "") {
			t.Errorf("Omitted(%q, %q, %q) = %q, %t, want %q", tt.from, tt.pkg, tt.fn, got, ok, tt.want)
		}
	}
}

// TestUnresolvedReason checks the reason for a use whose deciding values
// are partly unresolved: each name once, values that are also unresolved
// left out of the known ones, and the rule's own reason for a function
// value, a name the rule doesn't describe, or a rule without such values.
// Every deciding value of the argument checks and the RSA checks has a
// description.
func TestUnresolvedReason(t *testing.T) {
	t.Parallel()

	rule := func(id string) policy.Rule {
		r, ok := policy.RuleByID(id)
		if !ok {
			t.Fatalf("no rule %s", id)
		}
		return r
	}
	hmacUnknown := rule("hmac-unknown")
	tests := []struct {
		name       string
		r          policy.Rule
		unresolved []string
		known      []policy.Known
		reason     string
		names      []string
	}{
		{
			name: "once", r: hmacUnknown, unresolved: []string{"key", "key"},
			known:  []policy.Known{{Name: "hash", Value: "sha256.New"}, {Name: "key", Value: "32"}, {Name: "hash", Value: "sha256.New"}},
			reason: "A value that decides whether this HMAC is allowed isn't known statically: the key length (at least 14 bytes). Known and allowed: the hash (sha256.New).",
			names:  []string{"key"},
		},
		{name: "functionValue", r: hmacUnknown, unresolved: []string{"arguments"}, reason: hmacUnknown.Reason, names: []string{"arguments"}},
		{name: "undescribed", r: hmacUnknown, unresolved: []string{"key", "context"}, reason: hmacUnknown.Reason},
		{name: "otherRule", r: rule("ecdsa-unknown"), unresolved: []string{"opts"}, reason: rule("ecdsa-unknown").Reason},
		{name: "none", r: hmacUnknown, reason: hmacUnknown.Reason},
	}
	for _, tt := range tests {
		reason, names := policy.UnresolvedReason(tt.r, tt.unresolved, tt.known)
		if reason != tt.reason || !slices.Equal(names, tt.names) {
			t.Errorf("%s: got %q, %q; want %q, %q", tt.name, reason, names, tt.reason, tt.names)
		}
	}

	described := func(id, name string) {
		t.Helper()
		if _, names := policy.UnresolvedReason(rule(id), []string{name}, nil); !slices.Equal(names, []string{name}) {
			t.Errorf("%s has no description of %q", id, name)
		}
	}
	for _, fn := range []string{"crypto/hmac.New", "crypto/hkdf.Key", "crypto/hkdf.Extract", "crypto/hkdf.Expand", "crypto/pbkdf2.Key", "golang.org/x/crypto/hkdf.Extract", "golang.org/x/crypto/pbkdf2.Key"} {
		c, ok := policy.ParamCheckFor(fn)
		if !ok {
			t.Fatalf("no check for %s", fn)
		}
		for _, p := range c.Params {
			described(c.Unknown, p.Name)
		}
	}
	// The names that the analyzer's RSA checks give an unresolved value.
	for _, name := range []string{"key", "bits", "primes", "hash", "opts.Hash", "MGF hash", "salt length", "PSS options", "PSS signing options", "PSS signer options", "OAEP options", "signer options", "decrypter options"} {
		described("rsa-unknown", name)
	}
}
