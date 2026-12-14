package analyzer_test

import (
	"fmt"
	"net/url"
	"slices"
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
	{name: "ML-DSA under module v1.0.0", pkg: "mldsav100", cfg: analyzer.Config{Module: "v1.0.0"}},
	{name: "ML-DSA under module v1.0.1", pkg: "mldsav100", cfg: analyzer.Config{Module: "v1.0.1"}},
	{name: "ML-DSA under module v1.26.0", pkg: "mldsav126", cfg: analyzer.Config{Module: "v1.26.0"}},
	{name: "ML-DSA with an unknown module", pkg: "mldsaunknown"},
	{name: "HPKE under module v1.0.0", pkg: "hpkev100", cfg: analyzer.Config{Module: "v1.0.0"}},
	{name: "HPKE under module v1.0.1", pkg: "hpkev100", cfg: analyzer.Config{Module: "v1.0.1"}},
	{name: "HPKE under module v1.26.0", pkg: "hpkev126", cfg: analyzer.Config{Module: "v1.26.0"}},
	{name: "HPKE with an unknown module", pkg: "hpkeunknown"},
	{name: "inline waivers", pkg: "waivers"},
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

// TestAnalyzer_waivedUses checks that waived uses stay in the result, with
// their waiver, and that waiver problems are in it too.
func TestAnalyzer_waivedUses(t *testing.T) {
	t.Parallel()

	results := analysistest.Run(t, analysistest.TestData(), analyzer.New(analyzer.Config{}), "waivers")
	res := results[0].Result.(analyzer.Result)
	var waived []string
	for _, u := range res.Uses {
		if w := u.Waived; w != nil {
			waived = append(waived, fmt.Sprintf("%s %s:%d", u.Function, w.Category, w.Line))
		}
	}
	want := []string{
		"crypto/md5.Sum non-security:13",
		"crypto/sha1.Sum protocol:14",
		"crypto/hmac.New legacy:17",
		"crypto/sha1.New legacy:17",
		"crypto/md5.New accepted-risk:18",
		"crypto/md5.Sum non-security:24",
	}
	if !slices.Equal(waived, want) {
		t.Errorf("waived uses = %q, want %q", waived, want)
	}
	var rules []string
	for _, w := range res.Waivers {
		rules = append(rules, w.Rule)
	}
	if want := []string{"waiver-invalid", "waiver-unused", "waiver-unused"}; !slices.Equal(rules, want) {
		t.Errorf("waiver findings = %q, want %q", rules, want)
	}
}

// TestAnalyzer_failOn checks that only classes in FailOn get diagnostics,
// and that the result keeps every use.
func TestAnalyzer_failOn(t *testing.T) {
	t.Parallel()

	tests := []struct {
		failOn []string
		want   []string
	}{
		{failOn: nil, want: []string{"not-allowed", "outside-module", "unknown"}},
		{failOn: []string{"unknown"}, want: []string{"unknown"}},
		{failOn: []string{}, want: nil},
	}
	for _, tt := range tests {
		cfg := analyzer.Config{Module: "v1.26.0", FailOn: tt.failOn}
		results := analysistest.Run(silent{}, analysistest.TestData(), analyzer.New(cfg), "kdfs")
		classes := map[string]string{}
		for _, u := range results[0].Result.(analyzer.Result).Uses {
			classes[u.Rule] = u.Class
		}
		var got []string
		for _, d := range results[0].Diagnostics {
			if c := classes[d.Category]; !slices.Contains(got, c) {
				got = append(got, c)
			}
		}
		slices.Sort(got)
		if !slices.Equal(got, tt.want) || len(classes) == 0 {
			t.Errorf("FailOn %q: diagnostics for %q, want %q (%d rules in the result)", tt.failOn, got, tt.want, len(classes))
		}
	}
}
