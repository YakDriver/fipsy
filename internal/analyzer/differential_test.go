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

// differences returns the cases where fips140=only and the static class
// for module version module disagree by design. Each names the rule whose
// Only field says why. A listed case that stops differing fails too, so a
// Go release that changes fips140=only shows up here.
func differences(module string) map[string]string {
	d := map[string]string{
		// The Security Policy allows GCM with caller nonces for decryption,
		// and fips140=only rejects the constructor.
		"gcmDecryptOnly":      "gcm-nonce",
		"ecb":                 "ecb",
		"ecdsaSignRandomSHA1": "ecdsa-hash",
	}
	switch module {
	case "v1.26.0":
		// Under 1,000 iterations, only Security Policy 5581 rejects PBKDF2.
		d["pbkdf2FewIterations"] = "pbkdf2-iterations"
	case "v1.0.0":
		// Security Policy 5247 has no PBKDF2 key length rule, and
		// fips140=only applies one anyway.
		d["pbkdf2ShortKey"] = "pbkdf2-key"
	}
	return d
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
// with the analyzer's class for it: approved cases run, and cases with a
// not-allowed or outside-module use fail with an error or a panic.
func TestDifferential(t *testing.T) {
	t.Parallel()

	src := filepath.Join(analysistest.TestData(), "src", "differential", "main.go")
	cases := caseFuncs(t, src)
	seen := map[string]bool{}
	for _, module := range modules {
		bin := filepath.Join(t.TempDir(), "differential-"+module)
		build := exec.Command("go", "build", "-o", bin, src)
		build.Env = append(os.Environ(), "GOFIPS140="+module, "GOTOOLCHAIN=local", "GOPROXY=off", "GOFLAGS=")
		if out, err := build.CombinedOutput(); err != nil {
			t.Fatalf("go build with GOFIPS140=%s: %v\n%s", module, err, out)
		}
		differences := differences(module)
		for _, customRand := range []bool{false, true} {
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
					var rules []string
					for _, u := range uses {
						rules = append(rules, u.Rule)
						seen[u.Rule] = true
						if u.Class == policy.ClassUnknown {
							t.Errorf("%s: %s is unknown; a case has to resolve statically", name, u.Rule)
						}
					}
					flagged, rejected := len(uses) > 0, got.result != "ok"
					rule, listed := differences[name]
					switch {
					case flagged == rejected && listed:
						t.Errorf("%s: listed as a difference (%s), but fips140=only and fipsy agree: %s, %q", name, rule, got.result, rules)
					case flagged != rejected && !listed:
						t.Errorf("%s: fips140=only %s (%s), fipsy reports %q", name, got.result, got.msg, rules)
					}
				}
			})
		}
		for name, id := range differences {
			if r, ok := policy.RuleByID(id); !ok || r.Only == "" {
				t.Errorf("difference %s: rule %s has no Only field to explain it", name, id)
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

	cfg := analyzer.Config{Module: module, CustomRand: map[string]bool{"differential": customRand}}
	results := analysistest.Run(silent{}, analysistest.TestData(), analyzer.New(cfg), "differential")
	if len(results) != 1 || results[0].Err != nil {
		t.Fatalf("analyzing the program: %+v", results)
	}
	uses := map[string][]policy.Use{}
	for _, u := range results[0].Result.([]policy.Use) {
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
