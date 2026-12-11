package analyzer_test

import (
	"net/url"
	"strings"
	"testing"

	"github.com/YakDriver/fipsy/internal/analyzer"
	"golang.org/x/tools/go/analysis/analysistest"
)

// callFixtures exercise the argument rules: cipher modes, GCM nonces, ECB,
// the HMAC, HKDF, and PBKDF2 parameters, and the public-key parameters and
// random sources. The forwards fixture in
// fixtures covers the x/crypto functions that forward.
var callFixtures = []struct {
	name string
	pkg  string
	cfg  analyzer.Config
}{
	{name: "cipher modes", pkg: "modes"},
	{name: "HMAC, HKDF, and PBKDF2", pkg: "kdfs", cfg: analyzer.Config{Module: "v1.26.0"}},
	{name: "PBKDF2 under module v1.0.0", pkg: "kdfsv100", cfg: analyzer.Config{Module: "v1.0.0"}},
	{name: "RSA, ECDSA, Ed25519, and ECDH", pkg: "pubkey", cfg: analyzer.Config{CustomRand: map[string]bool{"pubkey": false}}},
	{name: "random sources with cryptocustomrand=1", pkg: "pubkeyrand", cfg: analyzer.Config{CustomRand: map[string]bool{"pubkeyrand": true}}},
	{name: "random sources in no scanned program", pkg: "randunknown"},
	{
		name: "SHA-3 with an old x/crypto/sha3 in the build", pkg: "pubkeysha3",
		cfg: analyzer.Config{
			Deps:       map[string]string{"golang.org/x/crypto": "v0.43.0"},
			Packages:   map[string]bool{"golang.org/x/crypto/sha3": true},
			CustomRand: map[string]bool{"pubkeysha3": false},
		},
	},
}

func TestAnalyzer_calls(t *testing.T) {
	t.Parallel()

	for _, tt := range callFixtures {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			analysistest.Run(t, analysistest.TestData(), analyzer.New(tt.cfg), tt.pkg)
		})
	}
}

// TestAnalyzer_diagnosticURLs checks that each diagnostic links to a URL,
// with no section text appended, and that the message names the section.
func TestAnalyzer_diagnosticURLs(t *testing.T) {
	t.Parallel()

	results := analysistest.Run(t, analysistest.TestData(), analyzer.New(analyzer.Config{Module: "v1.26.0"}), "kdfs")
	var sections int
	for _, r := range results {
		for _, d := range r.Diagnostics {
			u, err := url.Parse(d.URL)
			if err != nil || u.Scheme != "https" || strings.ContainsAny(d.URL, " %") {
				t.Errorf("%s: URL %q isn't a plain https URL", d.Category, d.URL)
			}
			if strings.HasSuffix(d.Message, " See Table 8.") || strings.HasSuffix(d.Message, " See §2.7.") {
				sections++
			}
		}
	}
	if sections == 0 {
		t.Error("no diagnostic names its Security Policy section")
	}
}
