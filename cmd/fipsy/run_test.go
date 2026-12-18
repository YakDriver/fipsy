package main

import (
	"bytes"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/YakDriver/fipsy/internal/policy"
)

// runFixture is the module whose tests fail under fips140=only in each way
// fipsy run attributes.
var runFixture = filepath.Join("testdata", "run")

// runReport runs fipsy run with args on the fixture, and decodes its JSON
// report. The fixture's uses fail the scan, so --fail-on= leaves only the
// run checks to decide the exit code.
func runReport(t *testing.T, args ...string) (scanReport, int, string) {
	t.Helper()

	var stdout, stderr bytes.Buffer
	args = slices.Concat([]string{"run", "-C", runFixture, "--gofips140", "v1.26.0", "--fail-on=", "--date", "2026-12-14"}, args)
	code := exitCode(run(args, &stdout, &stderr), &stderr)
	var r scanReport
	if code != 2 {
		if err := json.Unmarshal(stdout.Bytes(), &r); err != nil {
			t.Fatalf("stdout isn't JSON: %v\n%s", err, stdout.String())
		}
	}
	return r, code, stderr.String()
}

// useAt returns the report's use at file and line with function fn.
func useAt(t *testing.T, r scanReport, file string, line int, fn string) policy.Use {
	t.Helper()

	i := slices.IndexFunc(r.Uses, func(u policy.Use) bool { return u.File == file && u.Line == line && u.Function == fn })
	if i < 0 {
		t.Fatalf("no use of %s at %s:%d in %+v", fn, file, line, r.Uses)
	}
	return r.Uses[i]
}

// failureIn returns the run's failure of kind in pkg.
func failureIn(t *testing.T, r scanReport, pkg, kind string) runFailure {
	t.Helper()

	i := slices.IndexFunc(r.Run.Failures, func(f runFailure) bool { return f.Package == pkg && f.Kind == kind })
	if i < 0 {
		t.Fatalf("no %s in %s: %+v", kind, pkg, r.Run.Failures)
	}
	return r.Run.Failures[i]
}

// TestRun_command runs the fixture's tests under fips140=only and checks
// what fipsy run attributes: a panic at its use, an error with candidates,
// test code's failures, and coverage. Reading the saved stream gives the
// same failures.
func TestRun_command(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	cover, stream := filepath.Join(dir, "c.out"), filepath.Join(dir, "stream.json")
	r, code, stderr := runReport(t, "--coverprofile", cover, "--save", stream, "--", "go", "test", "-json", "-coverprofile="+cover, "./...")
	if code != 0 {
		t.Fatalf("exit code %d, want 0: no run check fails\n%s", code, stderr)
	}
	res := r.Run
	if res.Mode != "command" || !res.Verified || res.GODEBUG == "" || !strings.HasSuffix(res.GODEBUG, "fips140=only") {
		t.Errorf("mode %q, verified %t, GODEBUG %q", res.Mode, res.Verified, res.GODEBUG)
	}
	wantPkgs := []runPackage{
		{Package: "example.com/run/app", Result: runFail},
		{Package: "example.com/run/panics", Result: runPanic},
		{Package: "example.com/run/testonly", Result: runPanic},
	}
	if !reflect.DeepEqual(res.Packages, wantPkgs) {
		t.Errorf("packages = %+v, want %+v", res.Packages, wantPkgs)
	}
	if !slices.Equal(r.Criteria.Run, policy.RunRules) {
		t.Errorf("run criteria = %+v", r.Criteria.Run)
	}

	// The panic's call site is the HMAC's use, which gets observed evidence.
	p := failureIn(t, r, "example.com/run/panics", failurePanic)
	hmacUse := useAt(t, r, "panics/panics.go", 11, "crypto/hmac.New")
	if p.Use == nil || *p.Use != refOf(hmacUse) || !p.InBuild || len(p.Findings) != 0 || !slices.Equal(p.Tests, []string{"TestPanics"}) {
		t.Errorf("panic = %+v, want at %+v", p, refOf(hmacUse))
	}
	if o := hmacUse.Observed; o == nil || o.Result != policy.ObservedFailed || !slices.Equal(o.Tests, []string{"example.com/run/panics.TestPanics"}) ||
		!slices.Contains(hmacUse.Evidence, policy.EvidenceObserved) {
		t.Errorf("HMAC use = %+v, observed %+v", hmacUse, o)
	}

	// The error has no stack, so it has candidates: the SHA-1 uses that ran.
	e := failureIn(t, r, "example.com/run/app", failureError)
	var cands []int
	for _, c := range e.Candidates {
		cands = append(cands, c.Line)
	}
	if e.File != "app/app_test.go" || e.Line != 11 || e.Use != nil || !slices.Equal(cands, []int{11, 17}) || len(e.Findings) != 0 {
		t.Errorf("error = %+v, want candidates at lines 11 and 17", e)
	}

	// Test code's panic and error count against no use.
	for _, kind := range []string{failurePanic, failureError} {
		if f := failureIn(t, r, "example.com/run/testonly", kind); f.InBuild || len(f.Findings) != 0 {
			t.Errorf("testonly %s = %+v, want not in the build", kind, f)
		}
	}

	// app's binary finished, so its coverage shows what ran and what
	// didn't. panics' didn't.
	for _, tt := range []struct {
		file string
		line int
		fn   string
		want string
	}{
		{"app/app.go", 22, "crypto/sha256.Sum256", policy.ObservedReached},
		{"app/app.go", 17, "crypto/sha1.New", policy.ObservedReached},
		{"app/app.go", 28, "crypto/sha1.Sum", policy.ObservedNotReached},
		{"panics/panics.go", 11, "crypto/sha1.New", policy.ObservedUnknown},
	} {
		if u := useAt(t, r, tt.file, tt.line, tt.fn); u.Observed == nil || u.Observed.Result != tt.want {
			t.Errorf("%s:%d %s observed %+v, want %s", tt.file, tt.line, tt.fn, u.Observed, tt.want)
		}
	}
	approved := r.ObservedSummary[slices.IndexFunc(r.ObservedSummary, func(c observedCount) bool { return c.Class == policy.ClassApproved })]
	if approved != (observedCount{Class: policy.ClassApproved, Reached: 1}) {
		t.Errorf("approved observed = %+v", approved)
	}

	from, code, stderr := runReport(t, "--coverprofile", cover, "--from", stream)
	if code != 0 {
		t.Fatalf("--from: exit code %d\n%s", code, stderr)
	}
	if from.Run.Verified || !reflect.DeepEqual(from.Run.Failures, res.Failures) || !reflect.DeepEqual(from.Uses, r.Uses) {
		t.Errorf("--from of the saved stream differs:\n%+v\nwant\n%+v", from.Run.Failures, res.Failures)
	}
}

// TestRun_disagree reads a saved stream with each disagreement: a panic at
// an approved use, an error no use explains, and a rejection the Security
// Policy allows, which isn't one.
func TestRun_disagree(t *testing.T) {
	t.Parallel()

	r, code, stderr := runReport(t, "--coverprofile", filepath.Join(runFixture, "disagree.cover"), "--from", filepath.Join(runFixture, "disagree.json"))
	if code != 1 {
		t.Fatalf("exit code %d, want 1\n%s", code, stderr)
	}
	got := map[string][]string{}
	for _, f := range r.Run.Failures {
		got[f.Message] = f.Findings
	}
	want := map[string][]string{
		"crypto/sha256: use of SHA-256 is not allowed in FIPS 140-only mode":                                           {policy.RuleObservedApproved},
		"crypto/dsa: use of DSA is not allowed in FIPS 140-only mode":                                                  {policy.RuleObservedUnexplained},
		"crypto/cipher: use of GCM with arbitrary IVs is not allowed in FIPS 140-only mode, use NewGCMWithRandomNonce": {},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("findings by message = %q, want %q", got, want)
	}
	if f := failureIn(t, r, "example.com/run/app", failurePanic); f.Use == nil || f.Use.Class != policy.ClassApproved || f.File != "app/app.go" {
		t.Errorf("panic = %+v, want at the approved use", f)
	}
	if r.Run.Verified || r.Run.OtherFailures != 1 {
		t.Errorf("verified %t, other failures %d", r.Run.Verified, r.Run.OtherFailures)
	}
	// A panic ends app's binary, so a block it didn't count is unknown.
	if u := useAt(t, r, "app/app.go", 28, "crypto/sha1.Sum"); u.Observed.Result != policy.ObservedUnknown {
		t.Errorf("untested use observed %+v, want unknown", u.Observed)
	}
}

// TestRun_golden checks the text and Markdown reports of the saved stream
// against golden files. go test -run TestRun_golden -update rewrites them.
func TestRun_golden(t *testing.T) {
	t.Parallel()

	for _, f := range []format{formatText, formatMarkdown} {
		t.Run(string(f), func(t *testing.T) {
			t.Parallel()

			var stdout, stderr bytes.Buffer
			args := slices.Concat([]string{"run", "-C", runFixture, "--gofips140", "v1.26.0", "--fail-on=", "--date", "2026-12-14", "--format", string(f),
				"--coverprofile", filepath.Join(runFixture, "disagree.cover"), "--from", filepath.Join(runFixture, "disagree.json")}, validatedTarget)
			if code := exitCode(run(args, &stdout, &stderr), &stderr); code != 1 {
				t.Fatalf("exit code %d, want 1\n%s", code, stderr.String())
			}
			doc := stdout.String()
			for _, s := range []string{thisFipsy().String(), md(thisFipsy().String())} {
				doc = strings.ReplaceAll(doc, s, "FIPSY")
			}
			doc = strings.NewReplacer("- **CGO_ENABLED:** `1`", "- **CGO_ENABLED:** `0`", "CGO_ENABLED=1", "CGO_ENABLED=0").Replace(doc)
			golden := filepath.Join(runFixture, "disagree."+map[format]string{formatText: "txt", formatMarkdown: "md"}[f])
			if *update {
				if err := os.WriteFile(golden, []byte(doc), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(golden) //nolint:gosec // G304: a golden file in testdata.
			if err != nil {
				t.Fatal(err)
			}
			if doc != string(want) {
				t.Errorf("report differs from %s; rerun with -update and review the diff:\n%s", golden, doc)
			}
		})
	}
}

func TestRun_errors(t *testing.T) {
	t.Parallel()

	empty := filepath.Join(t.TempDir(), "empty.json")
	if err := os.WriteFile(empty, []byte("ok  \texample.com/run/app\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		args []string
		want string
	}{
		{"no command", nil, "run needs a command after -- or --from"},
		{"both", []string{"--from", empty, "--", "go", "test", "-json"}, "a command or --from, not both"},
		{"save without command", []string{"--from", empty, "--save", empty}, "--save needs a command"},
		{"no events", []string{"--from", empty}, "no go test -json events"},
		{"sarif", []string{"--format", "sarif", "--from", empty}, `unknown format "sarif"`},
		{"command not found", []string{"--", "fipsy-no-such-command"}, "running fipsy-no-such-command"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			_, code, stderr := runReport(t, tt.args...)
			if code != 2 || !strings.Contains(stderr, tt.want) {
				t.Errorf("exit code %d, stderr %q; want 2 and %q", code, stderr, tt.want)
			}
		})
	}
}

func TestFailureMessage(t *testing.T) {
	t.Parallel()

	tests := []struct {
		line, msg, pkg string
	}{
		{"    p_test.go:8: crypto/sha1: use of SHA-1 is not allowed in FIPS 140-only mode", "crypto/sha1: use of SHA-1 is not allowed in FIPS 140-only mode", "crypto/sha1"},
		{"panic: crypto/hmac: use of keys shorter than 112 bits is not allowed in FIPS 140-only mode [recovered, repanicked]", "crypto/hmac: use of keys shorter than 112 bits is not allowed in FIPS 140-only mode", "crypto/hmac"},
		{"open: decrypt: crypto/cipher: use of GCM with arbitrary IVs is not allowed in FIPS 140-only mode, use NewGCMWithRandomNonce", "crypto/cipher: use of GCM with arbitrary IVs is not allowed in FIPS 140-only mode, use NewGCMWithRandomNonce", "crypto/cipher"},
		{"mldsa: unavailable in FIPS 140-3 Go Cryptographic Module v1.0.0", "mldsa: unavailable in FIPS 140-3 Go Cryptographic Module v1.0.0", "crypto/mldsa"},
		{"chacha20poly1305: use of ChaCha20Poly1305 is not allowed in FIPS 140-only mode", "chacha20poly1305: use of ChaCha20Poly1305 is not allowed in FIPS 140-only mode", "golang.org/x/crypto/chacha20poly1305"},
		{"crypto/rsa: use of public exponent <= 2¹⁶ is not allowed in FIPS 140-only mode", "crypto/rsa: use of public exponent <= 2¹⁶ is not allowed in FIPS 140-only mode", "crypto/rsa"},
		{"Not allowed in FIPS 140-only mode", "Not allowed in FIPS 140-only mode", ""},
		{"--- FAIL: TestX (0.00s)", "", ""},
	}
	for _, tt := range tests {
		if msg, pkg := failureMessage(tt.line); msg != tt.msg || pkg != tt.pkg {
			t.Errorf("failureMessage(%q) = %q, %q, want %q, %q", tt.line, msg, pkg, tt.msg, tt.pkg)
		}
	}
}

// TestFailureMessage_goroot checks every fips140=only message in the
// standard library: its prefix has to name a package that exists, or the
// failure's candidates would come from no package.
func TestFailureMessage_goroot(t *testing.T) {
	t.Parallel()

	out, err := exec.Command("go", "env", "GOROOT").Output()
	if err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(strings.TrimSpace(string(out)), "src")
	n := 0
	err = filepath.WalkDir(src, func(path string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case d.IsDir() && (d.Name() == "testdata" || d.Name() == "cmd"):
			return filepath.SkipDir
		case d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go"):
			return nil
		}
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		ast.Inspect(f, func(node ast.Node) bool {
			lit, ok := node.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			s, err := strconv.Unquote(lit.Value)
			if err != nil {
				return true
			}
			msg, pkg := failureMessage(s)
			if msg == "" {
				return true
			}
			n++
			dirs := []string{filepath.Join(src, filepath.FromSlash(pkg)), filepath.Join(src, "vendor", filepath.FromSlash(pkg))}
			if pkg == "" || !slices.ContainsFunc(dirs, func(d string) bool { _, err := os.Stat(d); return err == nil }) {
				t.Errorf("%s: %q names package %q, which isn't in GOROOT", path, s, pkg)
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// Go 1.27.5 has 70, so far fewer means the walk missed them.
	if n < 50 {
		t.Errorf("found %d fips140=only messages, want at least 50", n)
	}
}

func TestStackFrames(t *testing.T) {
	t.Parallel()

	lines := func(s string) []testLine {
		var out []testLine
		for l := range strings.SplitSeq(s, "\n") {
			out = append(out, testLine{text: l})
		}
		return out
	}
	got := stackFrames(lines(`
goroutine 4 [running]:
panic({0x1?, 0x2?})
	/go/src/runtime/panic.go:859 +0x120
crypto/sha1.(*digest).Sum(0x1, {0x0, 0x0, 0x0})
	/go/src/crypto/sha1/sha1.go:165 +0x144
gopkg.in/yaml%2ev3.(*T).M(...)
	gopkg.in/yaml.v3@v3.0.1/t.go:10
example.com/p.F.func1()
	/src/p/p.go:12 +0x7c
created by example.com/p.F in goroutine 1
	/src/p/p.go:11 +0x3b8
`))
	want := []frame{
		{fn: "panic", file: "/go/src/runtime/panic.go", line: 859},
		{fn: "crypto/sha1.(*digest).Sum", file: "/go/src/crypto/sha1/sha1.go", line: 165},
		{fn: "gopkg.in/yaml%2ev3.(*T).M", file: "gopkg.in/yaml.v3@v3.0.1/t.go", line: 10},
		{fn: "example.com/p.F.func1", file: "/src/p/p.go", line: 12},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("stackFrames = %+v, want %+v", got, want)
	}
	if got := stackFrames(lines("no stack")); got != nil {
		t.Errorf("stackFrames with no goroutine = %+v", got)
	}
}

func TestFuncNames(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct{ fn, pkg, frame string }{
		{"crypto/md5.Sum", "crypto/md5", "crypto/md5.Sum"},
		{"(crypto.Hash).New", "crypto", "crypto.Hash.New"},
		{"(*crypto/sha1.digest).Write", "crypto/sha1", "crypto/sha1.(*digest).Write"},
		{"crypto/sha1.(*digest).Sum", "crypto/sha1", "crypto/sha1.(*digest).Sum"},
		{"gopkg.in/yaml%2ev3.Marshal", "gopkg.in/yaml.v3", "gopkg.in/yaml%2ev3.Marshal"},
		{"example.com/p.F[go.shape.int]", "example.com/p", "example.com/p.F[go.shape.int]"},
		{"panic", "panic", "panic"},
	} {
		if got := funcPackage(tt.fn); got != tt.pkg {
			t.Errorf("funcPackage(%q) = %q, want %q", tt.fn, got, tt.pkg)
		}
		if got := frameName(tt.fn); got != tt.frame {
			t.Errorf("frameName(%q) = %q, want %q", tt.fn, got, tt.frame)
		}
	}
	for _, tt := range []struct {
		use, fn string
		want    bool
	}{
		{"crypto/hmac.New", "crypto/hmac.New", true},
		{"crypto/sha1.New", "crypto/hmac.New", false},
		{"(hash.Hash).Sum", "crypto/sha1.(*digest).Sum", true},
		{"(hash.Hash).Write", "crypto/sha1.(*digest).Sum", false},
		{"(*gopkg.in/yaml.v3.T).M", "gopkg.in/yaml%2ev3.(*T).M", true},
	} {
		if got := sameFunc(tt.use, tt.fn); got != tt.want {
			t.Errorf("sameFunc(%q, %q) = %t, want %t", tt.use, tt.fn, got, tt.want)
		}
	}
}

func TestRunEnv(t *testing.T) {
	t.Parallel()

	tests := []struct {
		environ     []string
		gofips140   string
		want        []string
		wantGODEBUG string
	}{
		{[]string{"HOME=/h"}, "", []string{"HOME=/h", "GODEBUG=fips140=only"}, "fips140=only"},
		{[]string{"GODEBUG=fips140=on,x=1", "GOFIPS140=v1.0.0"}, "v1.26.0", []string{"GODEBUG=fips140=on,x=1,fips140=only", "GOFIPS140=v1.26.0"}, "fips140=on,x=1,fips140=only"},
		{[]string{"GODEBUG=", "GOFIPS140=v1.0.0"}, "", []string{"GOFIPS140=v1.0.0", "GODEBUG=fips140=only"}, "fips140=only"},
	}
	for _, tt := range tests {
		got, godebug := runEnv(tt.environ, tt.gofips140)
		if !slices.Equal(got, tt.want) || godebug != tt.wantGODEBUG {
			t.Errorf("runEnv(%q, %q) = %q, %q, want %q, %q", tt.environ, tt.gofips140, got, godebug, tt.want, tt.wantGODEBUG)
		}
	}
}

func TestCoverResult(t *testing.T) {
	t.Parallel()

	blocks := []coverBlock{{startLine: 10, startCol: 2, endLine: 15, endCol: 1, count: 0}, {startLine: 12, startCol: 5, endLine: 12, endCol: 20, count: 3}}
	for _, tt := range []struct {
		line, col int
		reliable  bool
		want      string
	}{
		{12, 6, true, policy.ObservedReached},
		{11, 3, true, policy.ObservedNotReached},
		{11, 3, false, policy.ObservedUnknown},
		{10, 1, true, policy.ObservedUnknown},
		{15, 1, true, policy.ObservedNotReached},
		{16, 1, true, policy.ObservedUnknown},
	} {
		if got := coverResult(blocks, tt.line, tt.col, tt.reliable); got != tt.want {
			t.Errorf("coverResult(%d:%d, %t) = %s, want %s", tt.line, tt.col, tt.reliable, got, tt.want)
		}
	}
}

func TestReadStream(t *testing.T) {
	t.Parallel()

	stream := `not JSON
{"Action":"output","Package":"a","Test":"TestA","Output":"part "}
{"Action":"output","Package":"a","Test":"TestA","Output":"one\npart two\n"}
{"Action":"fail","Package":"a","Test":"TestA"}
{"Action":"output","Package":"a","Output":"coverage: 50.0% of statements in ./...\n"}
{"Action":"fail","Package":"a"}
{"Action":"output","Package":"b","Test":"TestB","Output":"panic: boom\n"}
{"Action":"fail","Package":"b"}
{"Action":"fail","Package":"c","FailedBuild":"c"}
{"Action":"skip","Package":"d"}
{"Action":"output","Package":"e","Output":"no newline"}
`
	pkgs, err := readStream([]byte(stream))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for name, p := range pkgs {
		got[name] = p.result
	}
	want := map[string]string{"a": runFail, "b": runPanic, "c": runBuildFail, "d": runSkip, "e": ""}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("results = %q, want %q", got, want)
	}
	a := pkgs["a"]
	wantLines := []testLine{{"TestA", "part one"}, {"TestA", "part two"}, {"", "coverage: 50.0% of statements in ./..."}}
	if !reflect.DeepEqual(a.lines, wantLines) || !slices.Equal(a.failed, []string{"TestA"}) || !a.coverpkg || pkgs["b"].coverpkg {
		t.Errorf("a = %+v", a)
	}
	if !reflect.DeepEqual(pkgs["e"].lines, []testLine{{"", "no newline"}}) {
		t.Errorf("e lines = %+v", pkgs["e"].lines)
	}
}
