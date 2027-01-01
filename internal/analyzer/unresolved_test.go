package analyzer_test

import (
	"path/filepath"
	"slices"
	"testing"

	"github.com/YakDriver/fipsy/internal/analyzer"
	"github.com/YakDriver/fipsy/internal/policy"
	"golang.org/x/tools/go/analysis/analysistest"
)

// TestUnresolved checks the use of each case's rule in
// testdata/src/unresolved: the deciding values fipsy couldn't resolve, and
// a message that names them, and the values that resolved to allowed ones.
func TestUnresolved(t *testing.T) {
	t.Parallel()

	reason := func(id string) string {
		r, ok := policy.RuleByID(id)
		if !ok {
			t.Fatalf("no rule %s", id)
		}
		return r.Reason
	}
	want := map[string]struct {
		rule       string
		unresolved []string
		message    string
	}{
		"hmacKey": {"hmac-unknown", []string{"key"},
			"A value that decides whether this HMAC is allowed isn't known statically: the key length (at least 14 bytes). Known and allowed: the hash (sha256.New)."},
		"hmacHash": {"hmac-unknown", []string{"hash"},
			"A value that decides whether this HMAC is allowed isn't known statically: the hash (SHA-2 or SHA-3). Known and allowed: the key length (32 bytes)."},
		"hmacNone": {"hmac-unknown", []string{"hash", "key"},
			"Values that decide whether this HMAC is allowed aren't known statically: the hash (SHA-2 or SHA-3) and the key length (at least 14 bytes)."},
		"hmacLiteral": {"hmac-unknown", []string{"key"},
			"A value that decides whether this HMAC is allowed isn't known statically: the key length (at least 14 bytes). Known and allowed: the hash (a function literal that returns sha256.New())."},
		// A constant key's length isn't listed as allowed: key-constant
		// reports the key.
		"hmacConstantKey": {"hmac-unknown", []string{"hash"},
			"A value that decides whether this HMAC is allowed isn't known statically: the hash (SHA-2 or SHA-3)."},
		"hmacValue": {"hmac-unknown", []string{"arguments"}, reason("hmac-unknown")},
		"hkdfSecret": {"hkdf-unknown", []string{"secret"},
			"A value that decides whether this HKDF is allowed isn't known statically: the secret length (at least 14 bytes). Known and allowed: the hash (sha256.New)."},
		"hkdfExpand": {"hkdf-unknown", []string{"hash", "pseudorandom key"},
			"Values that decide whether this HKDF is allowed aren't known statically: the hash (SHA-2 or SHA-3) and the pseudorandom key length (at least 14 bytes)."},
		"pbkdf2Two": {"pbkdf2-unknown", []string{"salt", "iterations"},
			"Values that decide whether this PBKDF2 is allowed aren't known statically: the salt length (at least 16 bytes) and the iteration count (at least 1,000). Known and allowed: the hash (sha256.New) and the key length (32 bytes)."},
		"rsaKey": {"rsa-unknown", []string{"key"},
			"A value that decides whether this RSA operation is allowed isn't known statically: the key size (at least 2048 bits, and even). fipsy can't see the size of a key parsed or loaded at run time. Known and allowed: the hash (crypto.SHA256)."},
		"rsaBits": {"rsa-unknown", []string{"bits"},
			"A value that decides whether this RSA operation is allowed isn't known statically: the key size (at least 2048 bits, and even)."},
		// The hash runs through (crypto.Hash).New, and with no programs,
		// no program is known to keep its registration, so it isn't
		// known to be allowed.
		"rsaPSSVerify": {"rsa-unknown", []string{"PSS options"},
			"A value that decides whether this RSA operation is allowed isn't known statically: the PSS options' salt length (at most the hash size)."},
		"rsaPSSSign": {"rsa-unknown", []string{"PSS signing options"},
			"A value that decides whether this RSA operation is allowed isn't known statically: the PSS options' salt length and hash (a salt length of at most the hash size, and a hash of zero, which uses the hash argument, or of SHA-2 or SHA-3)."},
		"rsaPSSSigner": {"rsa-unknown", []string{"PSS signer options"},
			"A value that decides whether this RSA operation is allowed isn't known statically: the PSS options' salt length and hash (a salt length of at most the hash size, and SHA-2 or SHA-3)."},
		"rsaOAEP": {"rsa-unknown", []string{"OAEP options"},
			"A value that decides whether this RSA operation is allowed isn't known statically: the OAEP options' hashes (a hash of SHA-2 or SHA-3, and an MGF1 hash of zero, which reuses it, or of SHA-2 or SHA-3)."},
		"rsaSigner": {"rsa-unknown", []string{"signer options"},
			"A value that decides whether this RSA operation is allowed isn't known statically: the signer options (PSS or PKCS #1 v1.5 with SHA-2 or SHA-3, and a PSS salt length of at most the hash size)."},
		"rsaDecrypter": {"rsa-unknown", []string{"decrypter options"},
			"A value that decides whether this RSA operation is allowed isn't known statically: the decrypter options (OAEP with SHA-2 or SHA-3, since PKCS #1 v1.5 encryption isn't allowed)."},
		"ecdsaOther": {"ecdsa-unknown", nil, reason("ecdsa-unknown")},
		"notAllowed": {"hmac-key", nil, reason("hmac-key")},
	}

	src := filepath.Join(analysistest.TestData(), "src", "unresolved", "unresolved.go")
	lines := caseLines(t, src)
	results := analysistest.Run(silent{}, analysistest.TestData(), analyzer.New(analyzer.Config{Module: "v1.26.0"}), "unresolved")
	if len(results) != 1 || results[0].Err != nil {
		t.Fatalf("analyzing: %+v", results)
	}
	got := map[string]policy.Use{}
	for _, u := range results[0].Result.(analyzer.Result).Uses {
		if name, ok := lines[u.Line]; ok && u.Rule == want[name].rule {
			got[name] = u
		}
	}
	for name, w := range want {
		u, ok := got[name]
		if !ok {
			t.Errorf("%s: no %s use", name, w.rule)
			continue
		}
		if !slices.Equal(u.Unresolved, w.unresolved) {
			t.Errorf("%s: unresolved %q, want %q", name, u.Unresolved, w.unresolved)
		}
		if u.Message != w.message {
			t.Errorf("%s: message\n%s\nwant\n%s", name, u.Message, w.message)
		}
	}
	for line, name := range lines {
		if _, ok := want[name]; !ok {
			t.Errorf("line %d: case %s has no want", line, name)
		}
	}
}
