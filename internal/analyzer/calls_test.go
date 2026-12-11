package analyzer_test

import (
	"testing"

	"github.com/YakDriver/fipsy/internal/analyzer"
	"golang.org/x/tools/go/analysis/analysistest"
)

// callFixtures exercise the argument rules: cipher modes, GCM nonces, ECB,
// and the HMAC, HKDF, and PBKDF2 parameters. The forwards fixture in
// fixtures covers the x/crypto functions that forward.
var callFixtures = []struct {
	name string
	pkg  string
	cfg  analyzer.Config
}{
	{name: "cipher modes", pkg: "modes"},
	{name: "HMAC, HKDF, and PBKDF2", pkg: "kdfs", cfg: analyzer.Config{Module: "v1.26.0"}},
	{name: "PBKDF2 under module v1.0.0", pkg: "kdfsv100", cfg: analyzer.Config{Module: "v1.0.0"}},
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
