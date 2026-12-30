package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/YakDriver/fipsy/internal/policy"
)

var update = flag.Bool("update", false, "rewrite the Markdown golden files")

// markdownFixture is a module under testdata/markdown.
func markdownFixture(name string) string {
	return filepath.Join("testdata", "markdown", name)
}

// subjectRE matches a report's subject, which for a fixture depends on
// the checkout of fipsy that holds it, and on whether git is on PATH.
var subjectRE = regexp.MustCompile(`git [0-9a-f]{40,64} at [0-9TZ:-]+(, with changes the revision doesn't have)?|not a git checkout|` +
	`revision unknown: (git isn't on PATH, so fipsy can't tell whether the directory is in a checkout|git can't tell whether the directory is in a checkout|the directory is in a git checkout, but git (log fails there|log gives no commit time|status fails there))`)

// scanMarkdown runs fipsy scan with --format markdown on a fixture, and
// returns the report, with the fipsy line, which depends on how the test was
// built, replaced by FIPSY, and the subject by SUBJECT. CGO_ENABLED comes from the host, which tests
// can't set without giving up t.Parallel, and the fixtures have no cgo
// files, so it reads 0 either way.
func scanMarkdown(t *testing.T, dir string) (string, int) {
	t.Helper()

	var stdout, stderr bytes.Buffer
	args := slices.Concat([]string{"scan", "-C", dir, "--gofips140", "v1.26.0", "--date", "2026-12-14", "--format", "markdown"}, validatedTarget)
	code := exitCode(run(args, &stdout, &stderr), &stderr)
	if code == 2 {
		t.Fatalf("exit code 2\n%s", stderr.String())
	}
	doc := strings.ReplaceAll(stdout.String(), md(thisFipsy().String()), "FIPSY")
	doc = subjectRE.ReplaceAllString(doc, "SUBJECT")
	doc = strings.NewReplacer("- **CGO_ENABLED:** `1`", "- **CGO_ENABLED:** `0`", "CGO_ENABLED=1 ", "CGO_ENABLED=0 ").Replace(doc)
	return doc, code
}

// TestScan_markdownGolden checks the audit summary of a passing and a
// failing scan against golden files. go test -run TestScan_markdownGolden
// -update rewrites them.
func TestScan_markdownGolden(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		wantCode int
		want     string
	}{
		{name: "pass", wantCode: 0, want: "**Result: pass.**"},
		{name: "fail", wantCode: 1, want: "**Result: fail.**"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, code := scanMarkdown(t, markdownFixture(tt.name))
			if code != tt.wantCode || !strings.Contains(got, tt.want) {
				t.Errorf("exit code = %d, want %d and %q", code, tt.wantCode, tt.want)
			}
			// The same inputs give the same report.
			if again, _ := scanMarkdown(t, markdownFixture(tt.name)); again != got {
				t.Error("a second scan wrote a different report")
			}
			golden := markdownFixture(tt.name) + ".md"
			if *update {
				if err := os.WriteFile(golden, []byte(got), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(golden) //nolint:gosec // G304: a golden file in testdata.
			if err != nil {
				t.Fatal(err)
			}
			if got != string(want) {
				t.Errorf("report differs from %s; rerun with -update and review the diff:\n%s", golden, got)
			}
		})
	}
}

// TestScan_markdownComplete checks that the failing fixture's audit summary
// has every finding, use, and waiver in its JSON report.
func TestScan_markdownComplete(t *testing.T) {
	t.Parallel()

	dir := markdownFixture("fail")
	r, _, stderr := scanJSON(t, slices.Concat([]string{"-C", dir, "--gofips140", "v1.26.0"}, validatedTarget)...)
	if len(r.Uses) == 0 || len(r.Waivers) == 0 {
		t.Fatalf("fixture has %d uses and %d waiver problems, want some of each\n%s", len(r.Uses), len(r.Waivers), stderr)
	}
	doc, _ := scanMarkdown(t, dir)
	has := func(what string, parts ...string) {
		t.Helper()
		row := "| " + strings.Join(parts, " | ") + " |"
		if !strings.Contains(doc, row) {
			t.Errorf("%s: no row containing %q", what, row)
		}
	}
	groups, unreachable, guarded := map[[3]string]int{}, map[[3]string]int{}, map[[4]string]int{}
	waived, reachable := 0, 0
	for _, u := range r.Uses {
		if u.Waived != nil {
			waived++
			has("waiver", mdCode(fmt.Sprintf("%s:%d", u.Waived.File, u.Waived.Line)), md(u.Waived.Category), strings.ReplaceAll(md(u.Waived.Reason), "|", `\|`))
		}
		if u.Reach == policy.ReachNo {
			unreachable[[3]string{u.Module, u.Class, u.Function}]++
			continue
		}
		if u.Reach == policy.ReachGuarded {
			guarded[[4]string{u.Module, u.Class, u.Function, guardSite(u)}]++
			continue
		}
		if u.Reach != "" && !counted(u, r.Inputs.FailOn) {
			reachable++
			if !strings.Contains(doc, "- "+useLocation(u)+", "+useFunction(u)+": "+mdPath(u.Path)+"\n") {
				t.Errorf("no path for %s:%d", u.File, u.Line)
			}
		}
		if counted(u, r.Inputs.FailOn) {
			groups[[3]string{u.Package, u.Rule, u.Function}]++
			continue
		}
		has("use", mdCode(fmt.Sprintf("%s:%d:%d", u.File, u.Line, u.Column)), mdCode(u.Class), mdCode(u.Rule))
	}
	for k, n := range groups {
		has("counted use", mdCode(k[0]), mdCode(k[1]), mdCode(k[2]), fmt.Sprint(n))
	}
	for k, n := range unreachable {
		has("unreachable use", mdCode(k[0]), mdCode(k[1]), mdCode(k[2]), fmt.Sprint(n))
	}
	for k, n := range guarded {
		has("guarded use", mdCode(k[0]), mdCode(k[1]), mdCode(k[2]), mdCode(k[3]), fmt.Sprint(n))
	}
	if len(unreachable) == 0 || len(guarded) == 0 || reachable == 0 {
		t.Errorf("fixture has %d unreachable, %d guarded, and %d reachable dependency findings, want some of each", len(unreachable), len(guarded), reachable)
	}
	for _, w := range r.Waivers {
		has("waiver problem", mdCode(fmt.Sprintf("%s:%d:%d", w.File, w.Line, w.Column)), mdCode(w.Rule), md(w.Message))
	}
	for _, p := range r.Packages {
		for _, f := range p.Findings {
			has("build finding of "+p.Package, md(f.Level), mdCode(f.Rule), md(f.Message))
		}
	}
	for _, c := range r.Summary {
		has("summary", mdCode(c.Class), md(classMeanings[c.Class]), fmt.Sprint(c.Uses), fmt.Sprint(c.Waived), fmt.Sprint(c.Verified), fmt.Sprint(c.Unreachable), fmt.Sprint(c.Guarded))
	}
	if waived == 0 {
		t.Error("fixture has no waived use")
	}
	// Text from source is escaped: the waiver's HTML and link are text.
	if strings.Contains(doc, "<b>") || strings.Contains(doc, "[ticket](https://example.com)") {
		t.Errorf("a waiver's reason added HTML or a link:\n%s", doc)
	}
}

// TestBinary_markdown checks that a binary's audit summary has its result,
// every build finding, and every linked package.
func TestBinary_markdown(t *testing.T) {
	t.Parallel()

	for _, gofips140 := range []string{"v1.26.0", "off"} {
		t.Run(gofips140, func(t *testing.T) {
			t.Parallel()

			bin := buildFixture(t, "md5", map[string]string{"GOFIPS140": gofips140})
			var stdout, stderr bytes.Buffer
			code := exitCode(run([]string{"binary", "--format", "markdown", bin}, &stdout, &stderr), &stderr)
			var js bytes.Buffer
			if c := exitCode(run([]string{"binary", bin}, &js, &stderr), &stderr); c != code {
				t.Fatalf("exit codes %d (markdown) and %d (JSON)\n%s", code, c, stderr.String())
			}
			var r binaryReport
			if err := json.Unmarshal(js.Bytes(), &r); err != nil {
				t.Fatalf("JSON report: %v", err)
			}
			doc := stdout.String()
			result := map[int]string{0: "**Result: pass.**", 1: "**Result: fail.**"}[code]
			if result == "" || !strings.Contains(doc, result) {
				t.Errorf("exit code %d, report lacks %q:\n%s", code, result, doc)
			}
			for _, f := range r.Findings {
				if !strings.Contains(doc, "| "+md(f.Level)+" | "+mdCode(f.Rule)+" | ") {
					t.Errorf("no row for build finding %s", f.Rule)
				}
			}
			if len(r.Linked) == 0 {
				t.Fatal("the md5 fixture links no package outside the module")
			}
			for _, l := range r.Linked {
				if !strings.Contains(doc, "| "+mdCode(l.Package)+" | ") {
					t.Errorf("no row for linked package %s", l.Package)
				}
			}
			// -- keeps a file name that starts with - from reading as a flag.
			for _, want := range []string{"## Summary", "## Scope", "## Criteria", "## Results", "## Exceptions", "## Limitations", "## Reproduce", mdCode(r.Inputs.SHA256), "fipsy binary --format markdown -- " + shellQuote(bin) + "\n"} {
				if !strings.Contains(doc, want) {
					t.Errorf("report lacks %q", want)
				}
			}
		})
	}
}

// TestScanReport_command checks that the command repeating a scan makes
// every setting explicit, even off or empty, and keeps GOFLAGS' quoting.
func TestScanReport_command(t *testing.T) {
	t.Parallel()

	r := scanReport{
		Inputs: scanInputs{Patterns: []string{"./...", "-weird"}, FailOn: []string{}, EntryPoints: "both", GOFLAGS: []string{"-modfile=alt file.mod", "-mod=mod"}, GOWORK: "../go.work", Date: "2026-12-14"},
		Target: policy.Settings{GOOS: "linux", GOARCH: "amd64", CGOEnabled: "0", ArchFeatureVar: "GOAMD64", ArchFeature: "v3"},
	}
	got, err := r.command()
	if err != nil {
		t.Fatal(err)
	}
	want := `GOAMD64=v3 GOWORK="$PWD/../go.work" CGO_ENABLED=0 GOEXPERIMENT='' GOFLAGS=''\''-modfile=alt file.mod'\'' -mod=mod' fipsy scan --format markdown --gofips140 off --goos linux --goarch amd64 --tags '' --include-tests=false --entry-points both --fail-on '' --date 2026-12-14 -- ./... -weird`
	if got != want {
		t.Errorf("command =\n%s\nwant\n%s", got, want)
	}
	// GOFLAGS round-trips: the shell gives the go command the quoted value,
	// which it splits as it did for the scan.
	if fields, err := splitQuoted("'-modfile=alt file.mod' -mod=mod"); err != nil || !slices.Equal(fields, r.Inputs.GOFLAGS) {
		t.Errorf("GOFLAGS splits to %q, %v", fields, err)
	}
	r.Inputs.GOFLAGS = []string{`-ldflags=-X 'a' "b"`}
	if _, err := r.command(); err == nil {
		t.Error("command accepted GOFLAGS that can't be quoted")
	}
}

func TestWorkspaceValue(t *testing.T) {
	t.Parallel()

	for in, want := range map[string]string{
		"off":          "off",
		"go.work":      `"$PWD/go.work"`,
		"../go.work":   `"$PWD/../go.work"`,
		`a"$b.work`:    `"$PWD/a\"\$b.work"`,
		"/abs/go.work": "/abs/go.work",
	} {
		if got := workspaceValue(in); got != want {
			t.Errorf("workspaceValue(%q) = %s, want %s", in, got, want)
		}
	}
}

func TestMarkdownEscaping(t *testing.T) {
	t.Parallel()

	tests := []struct {
		fn   func(string) string
		in   string
		want string
	}{
		{md, "a *b* _c_ [d](e) <b> & #1 ~x~", `a \*b\* \_c\_ \[d\](e) &lt;b&gt; &amp; \#1 \~x\~`},
		{md, "two\nlines", "two lines"},
		{md, `back\slash`, `back\\slash`},
		{mdCode, "plain", "`plain`"},
		{mdCode, "a`b", "``a`b``"},
		{mdCode, "`x", "`` `x ``"},
		{mdCode, "a\nb", "`a b`"},
		{shellQuote, "./...", "./..."},
		{shellQuote, "-tags=a,b", "-tags=a,b"},
		{shellQuote, "", "''"},
		{shellQuote, "a b", "'a b'"},
		{shellQuote, "it's", `'it'\''s'`},
		{mdSource, "https://go.dev/doc", "[source](https://go.dev/doc)"},
		{mdSource, "https://x.test/a.pdf Table 8", "[Table 8](https://x.test/a.pdf)"},
		{mdSource, "§2.7", "§2.7"},
	}
	for _, tt := range tests {
		if got := tt.fn(tt.in); got != tt.want {
			t.Errorf("%q: got %q, want %q", tt.in, got, tt.want)
		}
	}
}

// TestMarkdown_onlyScanAndBinary checks that the commands without an audit
// summary reject --format markdown before doing any work.
func TestMarkdown_onlyScanAndBinary(t *testing.T) {
	t.Parallel()

	for _, cmd := range []string{"rules", "version"} {
		var stdout, stderr bytes.Buffer
		code := exitCode(run([]string{cmd, "--format", "markdown"}, &stdout, &stderr), &stderr)
		if code != 2 || stdout.Len() > 0 || !strings.Contains(stderr.String(), `unknown format "markdown": want json, text`) {
			t.Errorf("%s: exit code %d, stdout %q, stderr %q", cmd, code, stdout.String(), stderr.String())
		}
	}
	// Every class has a meaning.
	for _, c := range policy.Classes {
		if classMeanings[c] == "" {
			t.Errorf("class %s has no meaning", c)
		}
	}
}
