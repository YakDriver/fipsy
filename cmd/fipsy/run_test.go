package main

import (
	"bytes"
	"cmp"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/YakDriver/fipsy/internal/analyzer"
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
	if e.File != "app/app_test.go" || e.Line != 11 || e.Use != nil || !slices.Equal(cands, []int{13, 19}) || len(e.Findings) != 0 {
		t.Errorf("error = %+v, want candidates at lines 13 and 19", e)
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
		{"app/app.go", 24, "crypto/sha256.Sum256", policy.ObservedReached},
		{"app/app.go", 41, "crypto/cipher.NewGCM", policy.ObservedNotReached},
		{"app/app.go", 19, "crypto/sha1.New", policy.ObservedReached},
		{"app/app.go", 30, "crypto/sha1.Sum", policy.ObservedNotReached},
		{"panics/panics.go", 11, "crypto/sha1.New", policy.ObservedUnknown},
	} {
		if u := useAt(t, r, tt.file, tt.line, tt.fn); u.Observed == nil || u.Observed.Result != tt.want {
			t.Errorf("%s:%d %s observed %+v, want %s", tt.file, tt.line, tt.fn, u.Observed, tt.want)
		}
	}
	approved := r.ObservedSummary[slices.IndexFunc(r.ObservedSummary, func(c observedCount) bool { return c.Class == policy.ClassApproved })]
	if approved != (observedCount{Class: policy.ClassApproved, Reached: 1, NotReached: 1}) {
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

// TestRun_vendored checks that a panic in a vendored dependency matches its
// use: the stack names the file in vendor/, and the report names it within
// its module.
func TestRun_vendored(t *testing.T) {
	t.Parallel()

	dir := depModule(t, map[string]string{
		"main_test.go": "package main\n\nimport (\n\t\"testing\"\n\n\t\"example.com/dep\"\n)\n\nfunc TestSum(t *testing.T) { _ = dep.Sum{}.String() }\n",
	})
	vendorTree(t, dir)
	var stdout, stderr bytes.Buffer
	args := []string{"run", "-C", dir, "--gofips140", "v1.26.0", "--fail-on=", "--", "go", "test", "-json", "./..."}
	if code := exitCode(run(args, &stdout, &stderr), &stderr); code != 0 {
		t.Fatalf("exit code %d, want 0\n%s", code, stderr.String())
	}
	var r scanReport
	if err := json.Unmarshal(stdout.Bytes(), &r); err != nil {
		t.Fatalf("stdout isn't JSON: %v\n%s", err, stdout.String())
	}
	md5 := useAt(t, r, "example.com/dep@v0.1.0/dep.go", 10, "crypto/md5.Sum")
	if p := failureIn(t, r, "app", failurePanic); p.Use == nil || *p.Use != refOf(md5) {
		t.Errorf("panic = %+v, want at %+v", p, refOf(md5))
	}
	if o := md5.Observed; o == nil || o.Result != policy.ObservedFailed {
		t.Errorf("MD5 observed = %+v, want failed", o)
	}
}

// TestRun_ownerSubmodule checks that a failure in a submodule of the
// program owner's, which the report names relative to the scanned
// directory, is attributed to its use.
func TestRun_ownerSubmodule(t *testing.T) {
	t.Parallel()

	dir := writeTree(t, map[string]string{
		"go.mod":             "module app\n\ngo 1.27.5\n\nrequire app/backend v0.0.0\n\nreplace app/backend => ./backend\n",
		"main.go":            "package main\n\nimport \"app/backend\"\n\nfunc main() { backend.Sum() }\n",
		"main_test.go":       "package main\n\nimport (\n\t\"testing\"\n\n\t\"app/backend\"\n)\n\nfunc TestSum(t *testing.T) { backend.Sum() }\n",
		"backend/go.mod":     "module app/backend\n\ngo 1.27.5\n",
		"backend/backend.go": "package backend\n\nimport \"crypto/md5\"\n\nfunc Sum() [16]byte { return md5.Sum(nil) }\n",
	})
	var stdout, stderr bytes.Buffer
	args := []string{"run", "-C", dir, "--gofips140", "v1.26.0", "--fail-on=", "--", "go", "test", "-json", "./..."}
	if code := exitCode(run(args, &stdout, &stderr), &stderr); code != 0 {
		t.Fatalf("exit code %d, want 0\n%s", code, stderr.String())
	}
	var r scanReport
	if err := json.Unmarshal(stdout.Bytes(), &r); err != nil {
		t.Fatalf("stdout isn't JSON: %v\n%s", err, stdout.String())
	}
	md5 := useAt(t, r, "backend/backend.go", 5, "crypto/md5.Sum")
	if p := failureIn(t, r, "app", failurePanic); p.Use == nil || *p.Use != refOf(md5) {
		t.Errorf("panic = %+v, want at %+v", p, refOf(md5))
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
	if u := useAt(t, r, "app/app.go", 30, "crypto/sha1.Sum"); u.Observed.Result != policy.ObservedUnknown {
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
			doc = subjectRE.ReplaceAllString(doc, "SUBJECT")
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

	otherArch := "amd64"
	if runtime.GOARCH == "amd64" {
		otherArch = "arm64"
	}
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
		// Build constraints can give a line other arguments elsewhere.
		{"other platform", []string{"--goarch", otherArch, "--", "go", "version"}, "the tests would run on"},
		// A profile from an earlier run would show what didn't run now.
		{"stale profile", []string{"--coverprofile", empty, "--", "go", "version"}, "didn't write --coverprofile"},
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
}

func TestRunEnv(t *testing.T) {
	t.Parallel()

	tests := []struct {
		environ     []string
		gofips140   string
		goflags     string
		buildFlags  []string
		want        []string
		wantGODEBUG string
	}{
		{[]string{"HOME=/h"}, "", "", nil, []string{"HOME=/h", "GODEBUG=fips140=only"}, "fips140=only"},
		{[]string{"GODEBUG=fips140=on,x=1", "GOFIPS140=v1.0.0"}, "v1.26.0", "", nil, []string{"GODEBUG=fips140=on,x=1,fips140=only", "GOFIPS140=v1.26.0"}, "fips140=on,x=1,fips140=only"},
		{[]string{"GODEBUG=", "GOFIPS140=v1.0.0", "GOFLAGS=-mod=mod"}, "", "-mod=mod", nil, []string{"GOFIPS140=v1.0.0", "GOFLAGS=-mod=mod", "GODEBUG=fips140=only"}, "fips140=only"},
		// The scan's tags come last in GOFLAGS, where the last -tags wins.
		{[]string{"GOFLAGS=-tags=a -mod=mod"}, "", "-tags=a -mod=mod", []string{"-tags=b,c"}, []string{"GODEBUG=fips140=only", "GOFLAGS=-tags=a -mod=mod -tags=b,c"}, "fips140=only"},
		// GOFLAGS from the go env file isn't in the environment, and the
		// variable would replace it, so the effective value comes first.
		{nil, "", "-overlay=/o.json", []string{"-tags="}, []string{"GODEBUG=fips140=only", "GOFLAGS=-overlay=/o.json -tags="}, "fips140=only"},
	}
	for _, tt := range tests {
		got, godebug := runEnv(tt.environ, tt.gofips140, tt.goflags, tt.buildFlags)
		if !slices.Equal(got, tt.want) || godebug != tt.wantGODEBUG {
			t.Errorf("runEnv(%q, %q, %q, %q) = %q, %q, want %q, %q", tt.environ, tt.gofips140, tt.goflags, tt.buildFlags, got, godebug, tt.want, tt.wantGODEBUG)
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
{"Action":"output","Package":"e","Output":"\tcoverage: 0.0% of statements"}
{"Action":"pass","Package":"e"}
`
	pkgs, err := readStream([]byte(stream))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for name, p := range pkgs {
		got[name] = p.result
	}
	want := map[string]string{"a": runFail, "b": runPanic, "c": runBuildFail, "d": runSkip, "e": runPass}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("results = %q, want %q", got, want)
	}
	a := pkgs["a"]
	wantLines := []testLine{{"TestA", "part one"}, {"TestA", "part two"}, {"", "coverage: 50.0% of statements in ./..."}}
	if !reflect.DeepEqual(a.lines, wantLines) || !slices.Equal(a.failed, []string{"TestA"}) || !a.covered || !a.coverpkg {
		t.Errorf("a = %+v", a)
	}
	// A binary that exits early, as log.Fatal makes it, writes no coverage.
	if b := pkgs["b"]; b.covered || finished(b) {
		t.Errorf("b = %+v, want no coverage", b)
	}
	if e := pkgs["e"]; !reflect.DeepEqual(e.lines, []testLine{{"", "\tcoverage: 0.0% of statements"}}) || !finished(e) || e.coverpkg {
		t.Errorf("e = %+v", e)
	}

	// A stream cut short has a package with no result.
	if _, err := readStream([]byte(`{"Action":"start","Package":"a"}` + "\n")); err == nil || !strings.Contains(err.Error(), "no result for package a") {
		t.Errorf("readStream of a cut stream: %v", err)
	}
}

// testAttributor returns an attributor over uses, in a build of the main
// module example.com/m at /src/m, scanned from there, with its packages
// app, app/helper_test, a package whose path ends in _test, and
// internal/helper, a dependency the scan didn't match.
func testAttributor(uses ...policy.Use) *attributor {
	m := &listedModule{Path: "example.com/m", Main: true, Dir: "/src/m"}
	x := &listedModule{Path: "golang.org/x/crypto", Version: "v0.59.0", Dir: "/mod/golang.org/x/crypto@v0.59.0"}
	listing := []listedPackage{
		{
			ImportPath: "example.com/m/app", Dir: "/src/m/app", Module: m, Imports: []string{"crypto/hmac", "example.com/m/internal/helper", "golang.org/x/crypto/pbkdf2"},
		},
		{ImportPath: "example.com/m/helper_test", Dir: "/src/m/helper_test", Module: m},
		{ImportPath: "example.com/m/internal/helper", Dir: "/src/m/internal/helper", Module: m},
		{ImportPath: "example.com/m/testhelper", Dir: "/src/m/testhelper", Module: m},
		{ImportPath: "golang.org/x/crypto/pbkdf2", Dir: "/mod/golang.org/x/crypto@v0.59.0/pbkdf2", Module: x, Imports: []string{"crypto/pbkdf2"}},
		{ImportPath: "golang.org/x/crypto/sha3", Dir: "/mod/golang.org/x/crypto@v0.59.0/sha3", Module: x},
		{ImportPath: "crypto/hmac", Standard: true},
		{ImportPath: "crypto/pbkdf2", Standard: true},
	}
	r := scanReport{Uses: uses, Scope: scanScope{Packages: []string{"example.com/m/app", "example.com/m/helper_test", "golang.org/x/crypto/sha3"}}}
	cfg := analyzer.Config{Deps: map[string]string{"golang.org/x/crypto": "v0.59.0"}}
	a := newAttributor(scanResult{report: r, root: "/src/m", listing: listing, cfg: cfg}, "/go")
	a.cover = make([]string, len(uses))
	// app's tests import testhelper, outside the scanned build, which
	// imports internal/helper.
	a.testBinaries = map[string]map[string]bool{"example.com/m/app": {
		"example.com/m/app": true, "example.com/m/app_test": true, "example.com/m/testhelper": true, "example.com/m/internal/helper": true,
	}}
	return a
}

func TestLocate(t *testing.T) {
	t.Parallel()

	hmacAt := func(pkg, file string, line, col int, class string) policy.Use {
		return policy.Use{Function: "crypto/hmac.New", Package: pkg, File: file, Line: line, Column: col, Class: class, Rule: "r"}
	}
	stack := func(fn, file string, line int) []frame {
		return []frame{{fn: "crypto/hmac.New", file: "/go/src/crypto/hmac/hmac.go", line: 53}, {fn: fn, file: file, line: line}}
	}
	tests := []struct {
		name    string
		uses    []policy.Use
		frames  []frame
		inBuild bool
		use     bool
		cands   int
	}{
		{"one use", []policy.Use{hmacAt("example.com/m/app", "app/a.go", 10, 7, policy.ClassApproved)}, stack("example.com/m/app.F", "/src/m/app/a.go", 10), true, true, 0},
		// A stack has no column, so either call could have panicked.
		{"two on the line", []policy.Use{
			hmacAt("example.com/m/app", "app/a.go", 10, 7, policy.ClassApproved),
			hmacAt("example.com/m/app", "app/a.go", 10, 40, policy.ClassNotAllowed),
		}, stack("example.com/m/app.F", "/src/m/app/a.go", 10), true, false, 2},
		// A package whose path ends in _test isn't an external test.
		{"package named _test", []policy.Use{hmacAt("example.com/m/helper_test", "helper_test/h.go", 5, 2, policy.ClassApproved)}, stack("example.com/m/helper_test.F", "/src/m/helper_test/h.go", 5), true, true, 0},
		// A dependency in the main module is named within its module.
		{"main module dependency", []policy.Use{hmacAt("example.com/m/internal/helper", "example.com/m/internal/helper/h.go", 3, 2, policy.ClassApproved)}, stack("example.com/m/internal/helper.F", "/src/m/internal/helper/h.go", 3), true, true, 0},
		{"trimpath", []policy.Use{hmacAt("example.com/m/app", "app/a.go", 10, 7, policy.ClassApproved)}, stack("example.com/m/app.F", "example.com/m/app/a.go", 10), true, true, 0},
		{"external test", nil, stack("example.com/m/app_test.TestF", "/src/m/app/a_test.go", 8), false, false, 0},
		// One call can be two rules' uses.
		{"two rules", []policy.Use{
			hmacAt("example.com/m/app", "app/a.go", 10, 7, policy.ClassNotAllowed),
			hmacAt("example.com/m/app", "app/a.go", 10, 7, policy.ClassNotAllowed),
		}, stack("example.com/m/app.F", "/src/m/app/a.go", 10), true, true, 0},
		// A scanned package of another module is named relative to the
		// scanned directory, and -trimpath names it with its version.
		{"scanned module package", []policy.Use{{Function: "crypto/hmac.New", Package: "golang.org/x/crypto/sha3", File: "/mod/golang.org/x/crypto@v0.59.0/sha3/s.go", Line: 4, Column: 2}},
			stack("golang.org/x/crypto/sha3.F", "golang.org/x/crypto@v0.59.0/sha3/s.go", 4), true, true, 0},
		// x/crypto's pbkdf2.Key forwards to crypto/pbkdf2, so the call of
		// it is the use.
		{"forwarding", []policy.Use{{Function: "golang.org/x/crypto/pbkdf2.Key", Package: "example.com/m/app", File: "app/a.go", Line: 20, Column: 9, Class: policy.ClassApproved}}, []frame{
			{fn: "crypto/pbkdf2.Key[...]", file: "/go/src/crypto/pbkdf2/pbkdf2.go", line: 44},
			{fn: "golang.org/x/crypto/pbkdf2.Key", file: "/mod/golang.org/x/crypto@v0.59.0/pbkdf2/pbkdf2.go", line: 27},
			{fn: "example.com/m/app.F", file: "/src/m/app/a.go", line: 20},
		}, true, true, 0},
	}
	for _, tt := range tests {
		a := testAttributor(tt.uses...)
		f := runFailure{Package: "example.com/m/app", Kind: failurePanic, Message: "crypto/hmac: use of hash functions other than SHA-2 or SHA-3 is not allowed in FIPS 140-only mode"}
		a.locate(&f, tt.frames, "crypto/hmac", "")
		if f.InBuild != tt.inBuild || (f.Use != nil) != tt.use || len(f.Candidates) != tt.cands || f.Use != nil && len(f.Uses) != len(tt.uses) {
			t.Errorf("%s: in build %t, use %+v, uses %+v, candidates %+v; want %t, %t, %d", tt.name, f.InBuild, f.Use, f.Uses, f.Candidates, tt.inBuild, tt.use, tt.cands)
		}
	}

	// A method of another type with the same name isn't the call.
	a := testAttributor(policy.Use{Function: "(*crypto/rsa.PrivateKey).Sign", Package: "example.com/m/app", File: "app/a.go", Line: 4, Class: policy.ClassApproved})
	f := runFailure{Package: "example.com/m/app", Kind: failurePanic}
	a.locate(&f, []frame{{fn: "crypto/ecdsa.(*PrivateKey).Sign", file: "/go/src/crypto/ecdsa/ecdsa.go", line: 1}, {fn: "example.com/m/app.F", file: "/src/m/app/a.go", line: 4}}, "crypto/ecdsa", "")
	if f.Use != nil {
		t.Errorf("ecdsa's Sign matched rsa's: %+v", f.Use)
	}

	// In a module whose path has no dot, a frame outside GOROOT isn't the
	// standard library's.
	if a.standard(frame{fn: "app_test.TestX", file: "/src/app/a_test.go"}) || !a.standard(frame{fn: "testing.tRunner", file: "testing/testing.go"}) {
		t.Error("standard: a dotless module's absolute frame, or -trimpath's testing frame, is wrong")
	}
}

func TestJudge(t *testing.T) {
	t.Parallel()

	gcm := "crypto/cipher: use of GCM with arbitrary IVs is not allowed in FIPS 140-only mode, use NewGCMWithRandomNonce"
	newGCM := policy.Use{Function: "crypto/cipher.NewGCM", Package: "example.com/m/app", File: "app/a.go", Line: 3, Class: policy.ClassApproved, Rule: "aes-5581"}
	sha := policy.Use{Function: "crypto/sha1.New", Package: "example.com/m/app", File: "app/a_test.go", Line: 3, Class: policy.ClassNotAllowed}
	extTest := sha
	extTest.Package = "example.com/m/app_test"
	random := newGCM
	random.Function = "crypto/cipher.NewGCMWithRandomNonce"
	// internal/helper is linked only through a test-only package.
	helperSHA := policy.Use{Function: "crypto/sha1.New", Package: "example.com/m/internal/helper", File: "example.com/m/internal/helper/h.go", Line: 3, Class: policy.ClassNotAllowed}
	// Another package's tests aren't in app's test binary.
	otherTest := policy.Use{Function: "crypto/sha1.New", Package: "example.com/m/internal/helper", File: "example.com/m/internal/helper/h_test.go", Line: 3, Class: policy.ClassNotAllowed}
	// helper_test is a package in the build, so its own test's use is its.
	ownTest := policy.Use{Function: "crypto/sha1.New", Package: "example.com/m/helper_test", File: "helper_test/h_test.go", Line: 3, Class: policy.ClassNotAllowed}
	tests := []struct {
		name     string
		uses     []policy.Use
		testUses []policy.Use
		msg      string
		expected bool
		findings []string
		inBuild  bool
		pkg      string
	}{
		// The message alone doesn't show the Security Policy allows it.
		{"gcm without a use", nil, nil, gcm, false, []string{policy.RuleObservedUnexplained}, true, ""},
		{"gcm decryption", []policy.Use{newGCM}, nil, gcm, true, []string{}, true, ""},
		// NewGCMWithRandomNonce makes its own nonces, so it can't cause it.
		{"gcm random nonce", []policy.Use{random}, nil, gcm, false, []string{policy.RuleObservedUnexplained}, true, ""},
		// The test binary links the tests' imports.
		{"test import", []policy.Use{helperSHA}, nil, "crypto/sha1: use of SHA-1 is not allowed in FIPS 140-only mode", false, []string{}, true, ""},
		{"another package's test", []policy.Use{otherTest}, nil, "crypto/sha1: use of SHA-1 is not allowed in FIPS 140-only mode", false, []string{policy.RuleObservedUnexplained}, true, ""},
		{"package named _test", []policy.Use{}, []policy.Use{ownTest}, "crypto/sha1: use of SHA-1 is not allowed in FIPS 140-only mode", false, []string{}, false, "example.com/m/helper_test"},
		// A tested package outside the build counts against no use.
		{"outside the build", nil, nil, "crypto/sha1: use of SHA-1 is not allowed in FIPS 140-only mode", false, []string{}, false, "example.com/other"},
		{"test file", nil, []policy.Use{sha}, "crypto/sha1: use of SHA-1 is not allowed in FIPS 140-only mode", false, []string{}, false, ""},
		{"external test package", nil, []policy.Use{extTest}, "crypto/sha1: use of SHA-1 is not allowed in FIPS 140-only mode", false, []string{}, false, ""},
	}
	for _, tt := range tests {
		a := testAttributor(tt.uses...)
		a.s.report.Module = &policy.Module{Version: "v1.26.0"}
		a.testUses = tt.testUses
		f := runFailure{Package: cmp.Or(tt.pkg, "example.com/m/app"), Kind: failureError, Message: tt.msg, Findings: []string{}}
		_, pkg := failureMessage(tt.msg)
		a.locate(&f, nil, pkg, "")
		// attribute loads the test binary's graph only for a failure in
		// the build, because go list can't load one outside it.
		if f.tests != f.InBuild {
			t.Errorf("%s: tests %t, in build %t", tt.name, f.tests, f.InBuild)
		}
		if f.tests {
			a.candidates(&f, f.Package)
		}
		a.judge(&f)
		if (f.Expected != nil) != tt.expected || !slices.Equal(f.Findings, tt.findings) || f.InBuild != tt.inBuild {
			t.Errorf("%s: expected %q, findings %q, in build %t; want %t, %q, %t", tt.name, f.Expected, f.Findings, f.InBuild, tt.expected, tt.findings, tt.inBuild)
		}
	}
}

func TestAttribute_coverage(t *testing.T) {
	t.Parallel()

	helper := policy.Use{Function: "crypto/sha1.New", Package: "example.com/m/internal/helper", File: "example.com/m/internal/helper/h.go", Line: 5, Column: 2}
	profile := []byte("mode: set\nexample.com/m/internal/helper/h.go:4.2,6.1 1 0\n")
	panicked := &testPackage{result: runPanic, tested: true}
	noTests := &testPackage{result: runPass, covered: true}
	ownOnly := &testPackage{result: runPass, covered: true, tested: true}
	tests := []struct {
		name string
		pkgs map[string]*testPackage
		want string
	}{
		{"all finished", map[string]*testPackage{"example.com/m/internal/helper": noTests}, policy.ObservedNotReached},
		// With -coverpkg, a package can have blocks and no events.
		{"all finished, coverpkg", map[string]*testPackage{"example.com/m/app": ownOnly}, policy.ObservedNotReached},
		// With -coverpkg, the binary that panicked could have run it, and a
		// package with no tests doesn't show whether there was -coverpkg.
		{"coverpkg unknown", map[string]*testPackage{"example.com/m/app": panicked, "example.com/m/internal/helper": noTests}, policy.ObservedUnknown},
		{"no coverpkg", map[string]*testPackage{"example.com/m/app": panicked, "example.com/m/internal/helper": noTests, "example.com/m/testhelper": ownOnly}, policy.ObservedNotReached},
	}
	for _, tt := range tests {
		a := testAttributor(helper)
		var res runResult
		if err := a.attribute(&res, tt.pkgs, "", profile); err != nil {
			t.Fatal(err)
		}
		if got := a.s.report.Uses[0].Observed.Result; got != tt.want {
			t.Errorf("%s: %s, want %s", tt.name, got, tt.want)
		}
	}
}

func TestRunCommand_reproduce(t *testing.T) {
	t.Parallel()

	r := scanReport{Run: &runResult{Mode: "command", Command: []string{"go", "test", "-json", "./..."}, GODEBUG: "cryptocustomrand=1,fips140=only"}, Inputs: scanInputs{Patterns: []string{"./..."}}}
	got, err := r.command()
	if err != nil {
		t.Fatal(err)
	}
	// fipsy run adds fips140=only itself.
	if !strings.Contains(got, "GODEBUG=cryptocustomrand=1 fipsy run ") || !strings.HasSuffix(got, " ./... -- go test -json ./...") {
		t.Errorf("command = %q", got)
	}
}

// TestAttribute_tests checks that every rule's use of one call that
// panicked names the test.
func TestAttribute_tests(t *testing.T) {
	t.Parallel()

	key := policy.Use{Function: "crypto/hmac.New", Package: "example.com/m/app", File: "app/a.go", Line: 10, Column: 7, Rule: "hmac-key", Class: policy.ClassNotAllowed}
	hash := key
	hash.Rule = "hmac-hash"
	a := testAttributor(key, hash)
	var lines []testLine
	for _, l := range []string{
		"panic: crypto/hmac: use of hash functions other than SHA-2 or SHA-3 is not allowed in FIPS 140-only mode [recovered, repanicked]",
		"", "goroutine 4 [running]:",
		"crypto/hmac.New(0x1)", "\t/go/src/crypto/hmac/hmac.go:53 +0x144",
		"example.com/m/app.F()", "\t/src/m/app/a.go:10 +0x7c",
	} {
		lines = append(lines, testLine{test: "TestF", text: l})
	}
	var res runResult
	if err := a.attribute(&res, map[string]*testPackage{"example.com/m/app": {result: runPanic, tested: true, lines: lines}}, "", nil); err != nil {
		t.Fatal(err)
	}
	for _, u := range a.s.report.Uses {
		if u.Observed.Result != policy.ObservedFailed || !slices.Equal(u.Observed.Tests, []string{"example.com/m/app.TestF"}) {
			t.Errorf("%s: observed %+v", u.Rule, u.Observed)
		}
	}
}

// TestTestBinaries checks that each test binary's graph is its own: a
// package that only helper's tests import isn't in app's test binary.
func TestTestBinaries(t *testing.T) {
	t.Parallel()

	listing := []listedPackage{
		{ImportPath: "example.com/m/app.test", Imports: []string{"example.com/m/app [example.com/m/app.test]", "testing"}},
		{ImportPath: "example.com/m/app [example.com/m/app.test]", Imports: []string{"example.com/m/helper"}},
		{ImportPath: "example.com/m/helper"},
		{ImportPath: "example.com/m/helper.test", Imports: []string{"example.com/m/helper [example.com/m/helper.test]", "example.com/m/helper_test [example.com/m/helper.test]"}},
		{ImportPath: "example.com/m/helper [example.com/m/helper.test]"},
		{ImportPath: "example.com/m/helper_test [example.com/m/helper.test]", Imports: []string{"example.com/m/legacy"}},
		{ImportPath: "example.com/m/legacy"},
		{ImportPath: "testing"},
	}
	got := testBinaries(listing, []string{"example.com/m/app", "example.com/m/helper", "example.com/m/notests"})
	want := map[string]map[string]bool{
		"example.com/m/app":    {"example.com/m/app.test": true, "example.com/m/app": true, "example.com/m/helper": true, "testing": true},
		"example.com/m/helper": {"example.com/m/helper.test": true, "example.com/m/helper": true, "example.com/m/helper_test": true, "example.com/m/legacy": true},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("testBinaries = %v, want %v", got, want)
	}
}
