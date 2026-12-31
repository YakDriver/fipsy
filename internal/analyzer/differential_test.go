package analyzer_test

import (
	"bufio"
	"bytes"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/YakDriver/fipsy/internal/analyzer"
	"github.com/YakDriver/fipsy/internal/policy"
	"golang.org/x/tools/go/analysis/analysistest"
)

// difference is a case where fips140=only and the static class disagree
// by design. rule's Only field says why. The case has to report exactly
// rules and end with result, ok or rejected, so the exception can't hide
// another rule or a change in fips140=only.
type difference struct {
	rule   string
	rules  []string
	result string
}

// differences returns the differences for module version module.
func differences(module string) map[string]difference {
	d := map[string]difference{
		// The Security Policy allows GCM with caller nonces for decryption,
		// and fips140=only rejects the constructor.
		"gcmDecryptOnly":      {rule: "gcm-nonce", result: "rejected"},
		"ecb":                 {rule: "ecb", rules: []string{"ecb"}, result: "ok"},
		"ecdsaSignRandomSHA1": {rule: "ecdsa-hash", rules: []string{"ecdsa-hash"}, result: "ok"},
		// fips140=only doesn't check where a key comes from.
		"hmacMathRandKey": {rule: "key-math-rand", rules: []string{"key-math-rand"}, result: "ok"},
	}
	switch module {
	case "v1.26.0":
		// Under 1,000 iterations, only Security Policy 5581 rejects PBKDF2.
		d["pbkdf2FewIterations"] = difference{rule: "pbkdf2-iterations", rules: []string{"pbkdf2-iterations"}, result: "ok"}
	case "v1.0.0":
		// Security Policy 5247 has no PBKDF2 key length rule, and
		// fips140=only applies one anyway.
		d["pbkdf2ShortKey"] = difference{rule: "pbkdf2-key", result: "rejected"}
		// The Security Policy allows HPKE's AES-GCM for decryption, and
		// fips140=only rejects it with v1.0.x.
		d["hpkeOpenAES"] = difference{rule: "hpke-gcm-nonce", result: "rejected"}
	}
	return d
}

// requiredUses lists, by module version, cases whose rejection has to be
// reported on a given function. Another use in the same case would satisfy
// the comparison by itself.
var requiredUses = map[string]map[string]string{
	"v1.0.0": {
		"mldsaVerify":                 "crypto/mldsa.Verify",
		"hpkeNewAEADAES":              "crypto/hpke.NewAEAD",
		"hpkeNewAEADChaCha20Poly1305": "crypto/hpke.NewAEAD",
		"hpkeNewKEMX25519":            "crypto/hpke.NewKEM",
	},
	"v1.26.0": {
		"hpkeNewAEADChaCha20Poly1305": "crypto/hpke.NewAEAD",
		"hpkeNewKEMX25519":            "crypto/hpke.NewKEM",
	},
}

// approvedUses lists cases whose use of a function has to be approved, so
// that the comparison covers the approval: a case whose use is unassessed
// says nothing about it.
var approvedUses = map[string]string{
	"hashNew":                "(crypto.Hash).New",
	"rsaVerifyPSS":           "crypto/rsa.VerifyPSS",
	"ecdsaSignDeterministic": "(*crypto/ecdsa.PrivateKey).Sign",
}

// modules are the module versions the program is built against.
var modules = []string{"v1.26.0", "v1.0.0"}

// notCompared are rules that the differential program doesn't exercise,
// with the reason. Rules of class unknown aren't compared either: fipsy
// can't decide them, so there's no class to compare.
var notCompared = map[string]string{
	"tls-chacha20poly1305": "linked only, inside crypto/tls",
	"tls-chacha20":         "linked only, inside crypto/tls",
	"tls-poly1305":         "linked only, inside crypto/tls",
	"c-crypto":             "linked only, C symbols in a binary",
	"unassessed":           "not a finding, so fips140=only may run or reject the use",
	"tls":                  "not a finding, and a handshake needs a peer",
}

// moduleRule reports whether a rule covers code outside the standard
// library, which the program would need real modules for. The analyzer
// tests use stubs, to stay offline.
func moduleRule(r policy.Rule) bool {
	return strings.HasPrefix(r.Package, "golang.org/x/crypto/") || strings.HasPrefix(r.Package, "github.com/")
}

// TestDifferential builds testdata/src/differential with GOFIPS140 set to
// each module version, runs it under GODEBUG=fips140=only with
// cryptocustomrand off and on, and checks that each case's result agrees
// with the analyzer's class for it: cases whose uses are all approved run,
// and cases with a not-allowed or outside-module use fail with an error or a
// panic.
func TestDifferential(t *testing.T) {
	t.Parallel()

	src := filepath.Join(analysistest.TestData(), "src", "differential", "main.go")
	cases := caseFuncs(t, src)
	// A name that's no longer a case would be skipped without notice.
	for name := range approvedUses {
		if _, ok := cases[name]; !ok {
			t.Errorf("approvedUses: no case %s", name)
		}
	}
	seen := map[string]bool{}
	for _, module := range modules {
		for name := range requiredUses[module] {
			if _, ok := cases[name]; !ok {
				t.Errorf("requiredUses[%s]: no case %s", module, name)
			}
		}
		bin := filepath.Join(t.TempDir(), "differential-"+module)
		build := exec.Command("go", "build", "-o", bin, src)
		build.Env = append(os.Environ(), "GOFIPS140="+module, "GOTOOLCHAIN=local", "GOPROXY=off", "GOFLAGS=")
		if out, err := build.CombinedOutput(); err != nil {
			t.Fatalf("go build with GOFIPS140=%s: %v\n%s", module, err, out)
		}
		differences := differences(module)
		for _, customRand := range []bool{false, true} {
			// Not parallel: the subtests share seen.
			t.Run(fmt.Sprintf("%s/cryptocustomrand=%t", module, customRand), func(t *testing.T) {
				static := staticUses(t, cases, module, customRand)
				runtime := runCases(t, bin, customRand)
				for _, name := range slices.Sorted(maps.Keys(cases)) {
					uses := static[name]
					got, ok := runtime[name]
					if !ok {
						t.Errorf("%s: the program didn't run it", name)
						continue
					}
					// An approved use isn't a finding, so a case whose
					// other uses are all approved has to run.
					var rules []string
					for _, u := range uses {
						seen[u.Rule] = true
						if u.Class == policy.ClassApproved {
							continue
						}
						rules = append(rules, u.Rule)
						if u.Class == policy.ClassUnknown {
							t.Errorf("%s: %s is unknown; a case has to resolve statically", name, u.Rule)
						}
					}
					if f, ok := requiredUses[module][name]; ok && !slices.ContainsFunc(uses, func(u policy.Use) bool { return u.Function == f }) {
						t.Errorf("%s: no use reported on %s; got %+v", name, f, uses)
					}
					if f, ok := approvedUses[name]; ok && !slices.ContainsFunc(uses, func(u policy.Use) bool { return u.Function == f && u.Class == policy.ClassApproved }) {
						t.Errorf("%s: %s isn't approved; got %+v", name, f, uses)
					}
					if got.result != "ok" && !strings.Contains(got.msg, policy.OnlyMarker) && !strings.Contains(got.msg, policy.UnavailableMarker) {
						t.Errorf("%s: %s for another reason than fips140=only: %s", name, got.result, got.msg)
						continue
					}
					outcome := "ok"
					if got.result != "ok" {
						outcome = "rejected"
					}
					d, listed := differences[name]
					// fipsy run doesn't report the rejections listed here, and
					// only those, when fipsy reports nothing else for the use.
					if outcome == "rejected" && len(rules) == 0 {
						expected, _ := policy.ExpectedRejection(module, got.msg)
						switch {
						case listed && !slices.Contains(expected, d.rule):
							t.Errorf("%s: policy.ExpectedRejection(%s, %q) = %q, want %s", name, module, got.msg, expected, d.rule)
						case !listed && expected != nil:
							t.Errorf("%s: policy.ExpectedRejection(%s, %q) = %q, but it isn't a difference", name, module, got.msg, expected)
						}
					}
					switch {
					case listed && (!slices.Equal(rules, d.rules) || outcome != d.result):
						t.Errorf("%s: listed as a difference (%s) with %q and %s, got %q and %s (%s)", name, d.rule, d.rules, d.result, rules, outcome, got.msg)
					case !listed && (len(rules) > 0) != (outcome == "rejected"):
						t.Errorf("%s: fips140=only %s (%s), fipsy reports %q", name, got.result, got.msg, rules)
					}
				}
			})
		}
		for name, d := range differences {
			if _, ok := cases[name]; !ok {
				t.Errorf("difference %s: no such case", name)
			}
			if r, ok := policy.RuleByID(d.rule); !ok || r.Only == "" {
				t.Errorf("difference %s: rule %s has no Only field to explain it", name, d.rule)
			}
			if (len(d.rules) > 0) == (d.result == "rejected") {
				t.Errorf("difference %s: %q and %s agree, so it isn't a difference", name, d.rules, d.result)
			}
		}
	}
	for _, r := range policy.Rules() {
		_, skip := notCompared[r.ID]
		switch compared := seen[r.ID]; {
		case r.Class == policy.ClassUnknown || moduleRule(r):
			if compared {
				t.Errorf("rule %s is compared, but it's unknown or outside the standard library", r.ID)
			}
		case skip && compared:
			t.Errorf("rule %s is in notCompared, but a case exercises it", r.ID)
		case !skip && !compared:
			t.Errorf("no case exercises rule %s", r.ID)
		}
	}
}

// caseFuncs returns the line ranges of the program's case functions: every
// top-level function but main, run, and the helpers.
func caseFuncs(t *testing.T, src string) map[string][2]int {
	t.Helper()

	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, src, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string][2]int{}
	for _, d := range f.Decls {
		fn, ok := d.(*ast.FuncDecl)
		if !ok || fn.Recv != nil || slices.Contains([]string{"main", "run", "customReader"}, fn.Name.Name) {
			continue
		}
		cases[fn.Name.Name] = [2]int{fset.Position(fn.Pos()).Line, fset.Position(fn.End()).Line}
	}
	return cases
}

// silent is an analysistest.Testing that ignores errors: the program has no
// // want comments, and the test compares the uses itself.
type silent struct{}

func (silent) Errorf(string, ...any) {}

// staticUses returns the analyzer's uses in each case.
func staticUses(t *testing.T, cases map[string][2]int, module string, customRand bool) map[string][]policy.Use {
	t.Helper()

	// The program links only the standard library, so it keeps
	// crypto/rand.Reader and registers no hash of its own.
	kept := map[string]bool{}
	for _, h := range policy.ApprovedHashes() {
		kept[h] = true
	}
	cfg := analyzer.Config{
		Module: module, CustomRand: map[string]bool{"differential": customRand},
		ReaderKept: map[string]bool{"differential": true}, HashKept: map[string]map[string]bool{"differential": kept},
	}
	results := analysistest.Run(silent{}, analysistest.TestData(), analyzer.New(cfg), "differential")
	if len(results) != 1 || results[0].Err != nil {
		t.Fatalf("analyzing the program: %+v", results)
	}
	uses := map[string][]policy.Use{}
	for _, u := range results[0].Result.(analyzer.Result).Uses {
		// An unassessed use isn't a finding, so it says nothing about
		// whether fips140=only rejects the case. The harness has some too,
		// such as crypto/fips140.Enforced.
		if u.Class == policy.ClassUnassessed {
			continue
		}
		name := ""
		for n, r := range cases {
			if r[0] <= u.Line && u.Line <= r[1] {
				name = n
			}
		}
		if name == "" {
			t.Errorf("use outside any case: %+v", u)
			continue
		}
		uses[name] = append(uses[name], u)
	}
	return uses
}

type result struct{ result, msg string }

// runCases runs the program under fips140=only and returns each case's
// result.
func runCases(t *testing.T, bin string, customRand bool) map[string]result {
	t.Helper()

	cr := "0"
	if customRand {
		cr = "1"
	}
	cmd := exec.Command(bin)
	cmd.Env = append(os.Environ(), "GODEBUG=fips140=only,cryptocustomrand="+cr)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("running the program: %v\n%s", err, out)
	}
	s := bufio.NewScanner(bytes.NewReader(out))
	if !s.Scan() || s.Text() != "enforced true" {
		t.Fatalf("fips140=only isn't enforced: %q", s.Text())
	}
	results := map[string]result{}
	for s.Scan() {
		name, rest, _ := strings.Cut(s.Text(), " ")
		r, msg, _ := strings.Cut(rest, " ")
		results[name] = result{r, msg}
	}
	return results
}
