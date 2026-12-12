package policy_test

import (
	"slices"
	"testing"

	"github.com/YakDriver/fipsy/internal/policy"
)

func TestClassifyLinked(t *testing.T) {
	t.Parallel()

	funcs := []string{
		"crypto/md5.Sum",
		"crypto/md5.(*digest).Write",
		"crypto/md5.Sum", // duplicate names appear for inlined copies
		"crypto/sha256.Sum256",
		"crypto/ecdh.(*nistCurve).GenerateKey",
		"crypto/ecdh.(*x25519Curve).GenerateKey",
		"crypto/ecdh.X25519",
		"vendor/golang.org/x/crypto/chacha20poly1305.New",
		"golang.org/x/crypto/chacha20poly1305.New",
		"golang.org/x/crypto/ssh.Dial",
		"golang.org/x/crypto/nacl/box.Seal",
		"golang.org/x/crypto/openpgp.Encrypt",
		"golang.org/x/crypto/pkcs12.Decode",
		"github.com/cloudflare/circl/sign/bls.KeyGen[github.com/cloudflare/circl/sign/bls.G1]",
		"github.com/ProtonMail/go-crypto/openpgp.Encrypt",
		"github.com/cloudflare/circl/kem/mlkem/mlkem768.(*PublicKey).EncryptTo",
		// crypto/x509 links ML-DSA to parse certificates. Whether it runs
		// depends on the module, which linked evidence doesn't show.
		"crypto/mldsa.NewPublicKey",
		"type:.eq.crypto/md5.digest",
		"go:buildid",
		"main.main",
	}
	cSyms := []string{
		"_EVP_DigestInit",                  // Mach-O
		"EVP_EncryptInit@OPENSSL_3.0.0",    // ELF, versioned
		"EVP_EncryptInit_ex:libcrypto.dll", // PE
		"malloc",
		"crypto/md5.Sum", // a Go symbol in the symbol table
	}
	deps := map[string]string{
		"golang.org/x/crypto":             "v0.59.0",
		"github.com/ProtonMail/go-crypto": "v1.5.2",
		"github.com/cloudflare/circl":     "v1.6.5",
	}

	got := policy.ClassifyLinked(funcs, cSyms, deps)
	want := []struct {
		pkg, module string
		funcs       []string
	}{
		{"C", "", []string{"EVP_DigestInit", "EVP_EncryptInit", "EVP_EncryptInit_ex"}},
		{"crypto/ecdh", "std", []string{"(*x25519Curve).GenerateKey", "X25519"}},
		{"crypto/md5", "std", []string{"(*digest).Write", "Sum"}},
		{"github.com/ProtonMail/go-crypto/openpgp", "github.com/ProtonMail/go-crypto@v1.5.2", []string{"Encrypt"}},
		{"github.com/cloudflare/circl/kem/mlkem/mlkem768", "github.com/cloudflare/circl@v1.6.5", []string{"(*PublicKey).EncryptTo"}},
		{"github.com/cloudflare/circl/sign/bls", "github.com/cloudflare/circl@v1.6.5", []string{"KeyGen[github.com/cloudflare/circl/sign/bls.G1]"}},
		{"golang.org/x/crypto/chacha20poly1305", "golang.org/x/crypto@v0.59.0", []string{"New"}},
		{"golang.org/x/crypto/nacl/box", "golang.org/x/crypto@v0.59.0", []string{"Seal"}},
		{"golang.org/x/crypto/openpgp", "golang.org/x/crypto@v0.59.0", []string{"Encrypt"}},
		{"golang.org/x/crypto/pkcs12", "golang.org/x/crypto@v0.59.0", []string{"Decode"}},
		{"vendor/golang.org/x/crypto/chacha20poly1305", "std", []string{"New"}},
	}
	if len(got) != len(want) {
		var pkgs []string
		for _, l := range got {
			pkgs = append(pkgs, l.Package)
		}
		t.Fatalf("packages = %q, want %d", pkgs, len(want))
	}
	for i, w := range want {
		g := got[i]
		if g.Package != w.pkg || g.Module != w.module || !slices.Equal(g.Functions, w.funcs) {
			t.Errorf("linked[%d] = %s %s %q, want %s %s %q", i, g.Package, g.Module, g.Functions, w.pkg, w.module, w.funcs)
		}
		if g.Rule == "" || g.Reason == "" || g.Source == "" || !slices.Equal(g.Evidence, []string{policy.EvidenceLinked}) {
			t.Errorf("linked[%d] %s: rule %q, reason %q, source %q, evidence %q", i, g.Package, g.Rule, g.Reason, g.Source, g.Evidence)
		}
	}

	// Same input in another order gives the same result.
	rev := slices.Clone(funcs)
	slices.Reverse(rev)
	again := policy.ClassifyLinked(rev, cSyms, deps)
	if len(again) != len(got) {
		t.Fatalf("reordered input: %d packages, want %d", len(again), len(got))
	}
	for i := range got {
		if again[i].Package != got[i].Package || !slices.Equal(again[i].Functions, got[i].Functions) {
			t.Errorf("reordered input: linked[%d] = %+v, want %+v", i, again[i], got[i])
		}
	}
}

// TestClassifyLinked_wrappers checks x/crypto packages that forward to the
// standard library from some version on. Before it, they implement the
// algorithm outside the module.
func TestClassifyLinked_wrappers(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		fn      string
		version string
		want    bool
	}{
		{name: "hkdf Extract before forwarding", fn: "golang.org/x/crypto/hkdf.Extract", version: "v0.50.0", want: true},
		{name: "hkdf Extract forwarding", fn: "golang.org/x/crypto/hkdf.Extract", version: "v0.51.0", want: false},
		{name: "hkdf Extract later", fn: "golang.org/x/crypto/hkdf.Extract", version: "v0.59.0", want: false},
		{name: "hkdf Expand never forwards", fn: "golang.org/x/crypto/hkdf.Expand", version: "v0.59.0", want: true},
		{name: "hkdf reader never forwards", fn: "golang.org/x/crypto/hkdf.(*hkdfReader).Read", version: "v0.59.0", want: true},
		{name: "hkdf prerelease of forwarding version", fn: "golang.org/x/crypto/hkdf.Extract", version: "v0.51.0-rc.1", want: true},
		{name: "hkdf pseudo-version after forwarding", fn: "golang.org/x/crypto/hkdf.Extract", version: "v0.51.1-0.20261201000000-abcdefabcdef", want: false},
		{name: "hkdf unknown version", fn: "golang.org/x/crypto/hkdf.Extract", version: "", want: true},
		{name: "hkdf unparsable version", fn: "golang.org/x/crypto/hkdf.Extract", version: "devel", want: true},
		{name: "hkdf local replacement", fn: "golang.org/x/crypto/hkdf.Extract", version: "=> ../crypto", want: true},
		{name: "pbkdf2 before forwarding", fn: "golang.org/x/crypto/pbkdf2.Key", version: "v0.43.0", want: true},
		{name: "pbkdf2 forwarding", fn: "golang.org/x/crypto/pbkdf2.Key", version: "v0.51.0", want: false},
		{name: "sha3 before forwarding", fn: "golang.org/x/crypto/sha3.New256", version: "v0.43.0", want: true},
		{name: "sha3 forwarding", fn: "golang.org/x/crypto/sha3.New256", version: "v0.44.0", want: false},
		{name: "sha3 shake wrapper forwarding", fn: "golang.org/x/crypto/sha3.(*shakeWrapper).Read", version: "v0.59.0", want: false},
		{name: "sha3 promoted shake method forwarding", fn: "golang.org/x/crypto/sha3.(*shakeWrapper).Write", version: "v0.44.0", want: false},
		{name: "sha3 cSHAKE closure forwarding", fn: "golang.org/x/crypto/sha3.NewCShake128.func1", version: "v0.44.0", want: false},
		{name: "sha3 cSHAKE closure before forwarding", fn: "golang.org/x/crypto/sha3.NewCShake128.func1", version: "v0.43.0", want: true},
		{name: "sha3 name sharing a forwarding prefix", fn: "golang.org/x/crypto/sha3.New256Legacy", version: "v0.59.0", want: true},
		{name: "legacy Keccak never forwards", fn: "golang.org/x/crypto/sha3.NewLegacyKeccak256", version: "v0.59.0", want: true},
		{name: "Keccak permutation never forwards", fn: "golang.org/x/crypto/sha3.(*state).permute", version: "v0.59.0", want: true},
		{name: "major version above", fn: "golang.org/x/crypto/sha3.New256", version: "v1.0.0", want: false},
		{name: "ed25519 before forwarding", fn: "golang.org/x/crypto/ed25519.Sign", version: "v0.0.0-20190611184440-5c40567a22f8", want: true},
		{name: "ed25519 internal package before forwarding", fn: "golang.org/x/crypto/ed25519/internal/edwards25519.GeAdd", version: "v0.0.0-20190611184440-5c40567a22f8", want: true},
		{name: "ed25519 forwarding commit", fn: "golang.org/x/crypto/ed25519.Sign", version: "v0.0.0-20190618222545-ea8f1a30c443", want: false},
		{name: "ed25519 later pseudo-version", fn: "golang.org/x/crypto/ed25519.Sign", version: "v0.0.0-20200622213623-75b288015ac9", want: false},
		{name: "ed25519 release", fn: "golang.org/x/crypto/ed25519.Sign", version: "v0.1.0", want: false},
		{name: "ed25519 unknown version", fn: "golang.org/x/crypto/ed25519.Sign", version: "", want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			deps := map[string]string{"golang.org/x/crypto": tt.version}
			got := policy.ClassifyLinked([]string{tt.fn}, nil, deps)
			if (len(got) == 1) != tt.want {
				t.Errorf("ClassifyLinked(%s at %q) = %+v, want listed: %t", tt.fn, tt.version, got, tt.want)
			}
		})
	}
}

func TestClassifyLinked_replacedModule(t *testing.T) {
	t.Parallel()

	deps := map[string]string{"golang.org/x/crypto": "=> ../crypto"}
	got := policy.ClassifyLinked([]string{"golang.org/x/crypto/hkdf.Extract"}, nil, deps)
	if len(got) != 1 || got[0].Module != "golang.org/x/crypto => ../crypto" {
		t.Errorf("ClassifyLinked = %+v, want hkdf in golang.org/x/crypto => ../crypto", got)
	}
}
