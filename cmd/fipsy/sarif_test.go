package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/YakDriver/fipsy/internal/policy"
)

// scanSARIF runs fipsy scan with --format sarif and returns the log, its
// text, and the exit code. args come after the target flags.
func scanSARIF(t *testing.T, dir string, args ...string) (sarifLog, string, int) {
	t.Helper()

	var stdout, stderr bytes.Buffer
	all := slices.Concat([]string{"scan", "-C", dir, "--gofips140", "v1.26.0", "--date", "2026-12-14", "--format", "sarif"}, validatedTarget, args)
	code := exitCode(run(all, &stdout, &stderr), &stderr)
	if code == 2 {
		t.Fatalf("exit code 2\n%s", stderr.String())
	}
	var log sarifLog
	if err := json.Unmarshal(stdout.Bytes(), &log); err != nil {
		t.Fatalf("stdout isn't JSON: %v\n%s", err, stdout.String())
	}
	return log, stdout.String(), code
}

// checkSARIF checks log against the SARIF 2.1.0 properties code scanning
// requires and its limits (docs.github.com, "SARIF support for code
// scanning"). repo is the repository root that locations are relative to.
func checkSARIF(t *testing.T, log sarifLog, repo string) {
	t.Helper()

	if log.Schema != sarifSchema || log.Version != "2.1.0" || len(log.Runs) != 1 {
		t.Fatalf("$schema %q, version %q, %d runs; want one 2.1.0 run", log.Schema, log.Version, len(log.Runs))
	}
	run := log.Runs[0]
	d := run.Tool.Driver
	if d.Name != "fipsy" || d.InformationURI == "" {
		t.Errorf("driver = %q, %q", d.Name, d.InformationURI)
	}
	if len(d.Rules) > 25000 || len(run.Results) > 25000 {
		t.Errorf("%d rules and %d results, over code scanning's 25,000", len(d.Rules), len(run.Results))
	}
	if _, ok := run.OriginalURIBaseIDs[sarifRoot]; !ok {
		t.Errorf("originalUriBaseIds has no %s", sarifRoot)
	}
	ids := map[string]bool{}
	for _, r := range d.Rules {
		switch {
		case r.ID == "" || ids[r.ID]:
			t.Errorf("rule ID %q is empty or repeated", r.ID)
		case r.ShortDescription.Text == "" || r.FullDescription.Text == "" || r.Help.Text == "":
			t.Errorf("%s: a description or help is empty", r.ID)
		case len([]rune(r.ShortDescription.Text)) > sarifTextLimit || len([]rune(r.FullDescription.Text)) > sarifTextLimit:
			t.Errorf("%s: a description is over %d characters", r.ID, sarifTextLimit)
		case len(r.Properties.Tags) > 20:
			t.Errorf("%s: %d tags", r.ID, len(r.Properties.Tags))
		}
		ids[r.ID] = true
	}
	checkLocation := func(what string, l sarifLocation) {
		t.Helper()

		p := l.PhysicalLocation
		uri, reg := p.ArtifactLocation.URI, p.Region
		switch {
		case p.ArtifactLocation.URIBaseID != sarifRoot:
			t.Errorf("%s: uriBaseId %q", what, p.ArtifactLocation.URIBaseID)
		case uri == "" || strings.Contains(uri, "://") || filepath.IsAbs(uri) || strings.HasPrefix(uri, ".."):
			t.Errorf("%s: uri %q isn't a path in the repository", what, uri)
		case reg.StartLine < 1 || reg.StartColumn < 1 || reg.EndLine < reg.StartLine || reg.EndColumn <= reg.StartColumn:
			t.Errorf("%s: region %+v", what, reg)
		}
		if _, err := os.Stat(filepath.Join(repo, filepath.FromSlash(uri))); err != nil {
			t.Errorf("%s: %v", what, err)
		}
	}
	for i, res := range run.Results {
		if res.RuleIndex < 0 || res.RuleIndex >= len(d.Rules) || d.Rules[res.RuleIndex].ID != res.RuleID {
			t.Errorf("result %d: rule %q isn't at index %d", i, res.RuleID, res.RuleIndex)
		}
		if !slices.Contains([]string{"error", "warning", "note"}, res.Level) || res.Message.Text == "" {
			t.Errorf("result %d: level %q, message %q", i, res.Level, res.Message.Text)
		}
		if len(res.Locations) != 1 {
			t.Errorf("result %d (%s): %d locations, want 1", i, res.RuleID, len(res.Locations))
		}
		for _, l := range res.Locations {
			checkLocation(res.RuleID, l)
		}
		for _, f := range res.CodeFlows {
			for _, tf := range f.ThreadFlows {
				if len(tf.Locations) > 10000 {
					t.Errorf("result %d: %d thread flow locations", i, len(tf.Locations))
				}
				for _, l := range tf.Locations {
					checkLocation(res.RuleID+" code flow", l.Location)
				}
			}
		}
	}
}

// TestScan_sarifGolden checks the SARIF of a passing and a failing scan
// against golden files, and that both are valid for code scanning. The
// fixtures are in this repository, so locations start with their path in
// it. go test -run TestScan_sarifGolden -update rewrites them.
func TestScan_sarifGolden(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name     string
		wantCode int
	}{
		{name: "pass", wantCode: 0},
		{name: "fail", wantCode: 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			log, got, code := scanSARIF(t, markdownFixture(tt.name))
			if code != tt.wantCode {
				t.Errorf("exit code = %d, want %d", code, tt.wantCode)
			}
			checkSARIF(t, log, filepath.Join("..", ".."))
			// The exit code is 1 exactly when a result is an error.
			if failed := slices.ContainsFunc(log.Runs[0].Results, func(r sarifResult) bool { return r.Level == "error" }); failed != (code == 1) {
				t.Errorf("an error result is %t, and the exit code %d", failed, code)
			}
			got = strings.ReplaceAll(got, `"version": "`+thisFipsy().Version+`"`, `"version": "FIPSY"`)
			golden := markdownFixture(tt.name) + ".sarif"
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
				t.Errorf("SARIF differs from %s; rerun with -update and review the diff:\n%s", golden, got)
			}
		})
	}
}

// TestScan_sarifResults checks that the failing fixture's results are what
// its scan fails on: each failing build check, each unwaived use whose
// class is in fail_on and that runs, and each waiver problem.
func TestScan_sarifResults(t *testing.T) {
	t.Parallel()

	dir := markdownFixture("fail")
	r, _, stderr := scanJSON(t, slices.Concat([]string{"-C", dir, "--gofips140", "v1.26.0", "--date", "2026-12-14"}, validatedTarget)...)
	log, _, _ := scanSARIF(t, dir)
	var want []string
	for _, u := range r.failingUses() {
		want = append(want, u.Rule)
	}
	for _, w := range r.Waivers {
		want = append(want, w.Rule)
	}
	var got []string
	for _, res := range log.Runs[0].Results {
		got = append(got, res.RuleID)
	}
	if len(r.failingPackages()) > 0 || len(want) == 0 {
		t.Fatalf("fixture has %d failing packages and %d other results, want none and some\n%s", len(r.failingPackages()), len(want), stderr)
	}
	slices.Sort(want)
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Errorf("results = %q, want %q", got, want)
	}
	// A waived use isn't a result, since code scanning would show it as
	// an open alert.
	for _, u := range r.Uses {
		if u.Waived == nil {
			continue
		}
		for _, res := range log.Runs[0].Results {
			if strings.HasPrefix(res.Message.Text, u.Function+" ") && strings.HasSuffix(res.Locations[0].PhysicalLocation.ArtifactLocation.URI, u.File) && res.Locations[0].PhysicalLocation.Region.StartLine == u.Line {
				t.Errorf("waived use %s at %s:%d is a result", u.Function, u.File, u.Line)
			}
		}
	}
}

// TestScan_sarifDependency checks a dependency's use, whose file is in the
// module cache: its location is the last step of its path in the
// repository, and the path is a code flow. The module is in a subdirectory
// of the repository, so locations start with it.
func TestScan_sarifDependency(t *testing.T) {
	t.Parallel()

	repo := t.TempDir()
	if err := os.Mkdir(filepath.Join(repo, ".git"), 0o750); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(repo, "svc")
	if err := os.Rename(depModule(t, nil), dir); err != nil {
		t.Fatal(err)
	}
	log, _, code := scanSARIF(t, dir)
	if code != 1 {
		t.Errorf("exit code = %d, want 1", code)
	}
	checkSARIF(t, log, repo)
	i := slices.IndexFunc(log.Runs[0].Results, func(r sarifResult) bool { return r.RuleID == "md5" })
	if i < 0 {
		t.Fatalf("no md5 result in %+v", log.Runs[0].Results)
	}
	res := log.Runs[0].Results[i]
	loc := res.Locations[0]
	if p := loc.PhysicalLocation; p.ArtifactLocation.URI != "svc/main.go" || p.Region.StartLine != 9 || p.Region.StartColumn != 6 || p.Region.EndColumn != 10 {
		t.Errorf("location = %+v, want svc/main.go:9:6 to 10, main's declaration", p)
	}
	for _, want := range []string{"crypto/md5.Sum (outside-module) in example.com/dep@v0.1.0", "example.com/dep@v0.1.0/dep.go:10:"} {
		if !strings.Contains(res.Message.Text, want) {
			t.Errorf("message %q lacks %q", res.Message.Text, want)
		}
	}
	if loc.Message == nil || !strings.HasPrefix(loc.Message.Text, "Reaches crypto/md5.Sum at example.com/dep@v0.1.0/dep.go:10:") {
		t.Errorf("location message = %+v", loc.Message)
	}
	if len(res.CodeFlows) != 1 || len(res.CodeFlows[0].ThreadFlows) != 1 {
		t.Fatalf("code flows = %+v, want one thread flow", res.CodeFlows)
	}
	// Only main.go is in the repository: the type and method are the
	// dependency's.
	flow := res.CodeFlows[0].ThreadFlows[0].Locations
	if len(flow) != 1 || flow[0].Location.Message == nil || flow[0].Location.Message.Text != "entry point app.main" {
		t.Errorf("thread flow = %+v, want main's entry point", flow)
	}
}

// TestScan_sarifBuildChecks checks a failing build check's result: at the
// godebug line that decides it, once for all the main packages it fails.
func TestScan_sarifBuildChecks(t *testing.T) {
	t.Parallel()

	dir := writeTree(t, map[string]string{
		"go.mod":        "module c\n\ngo 1.27.5\n\ngodebug fips140=off\n",
		"cmd/a/main.go": "package main\n\nfunc main() {}\n",
		"cmd/b/main.go": "package main\n\nfunc main() {}\n",
	})
	log, _, code := scanSARIF(t, dir)
	if code != 1 {
		t.Errorf("exit code = %d, want 1", code)
	}
	checkSARIF(t, log, dir)
	var got []sarifResult
	for _, r := range log.Runs[0].Results {
		if r.RuleID == "fips-mode-off" {
			got = append(got, r)
		}
	}
	if len(got) != 1 {
		t.Fatalf("fips-mode-off results = %+v, want one", got)
	}
	if p := got[0].Locations[0].PhysicalLocation; p.ArtifactLocation.URI != "go.mod" || p.Region.StartLine != 5 {
		t.Errorf("location = %+v, want go.mod:5", p)
	}
	if !strings.HasSuffix(got[0].Message.Text, " Main packages: c/cmd/a, c/cmd/b.") || got[0].Level != "error" {
		t.Errorf("result = %s %q", got[0].Level, got[0].Message.Text)
	}
}

// TestScan_sarifFormatOnlyForScan checks that only scan writes SARIF:
// a binary's findings have no place in source.
func TestScan_sarifFormatOnlyForScan(t *testing.T) {
	t.Parallel()

	var stdout, stderr bytes.Buffer
	if code := exitCode(run([]string{"binary", "--format", "sarif", "x"}, &stdout, &stderr), &stderr); code != 2 || !strings.Contains(stderr.String(), `unknown format "sarif"`) {
		t.Errorf("binary --format sarif: exit code %d\n%s", code, stderr.String())
	}
}

func TestSARIFTree(t *testing.T) {
	t.Parallel()

	repo := t.TempDir()
	if err := os.Mkdir(filepath.Join(repo, ".git"), 0o750); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(repo, "a", "b")
	for _, f := range []string{"a/b/x.go", "a/up.go", "top.go"} {
		p := filepath.Join(repo, filepath.FromSlash(f))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	tree := newSarifTree(root, "")
	if tree.prefix != "a/b" {
		t.Errorf("prefix = %q, want a/b", tree.prefix)
	}
	tests := []struct {
		file string
		want string
	}{
		{file: "x.go", want: "a/b/x.go"},
		{file: "../up.go", want: "a/up.go"},
		{file: "../../top.go", want: "top.go"},
		{file: "missing.go"},
		{file: "example.com/dep@v0.1.0/dep.go"},
		{file: filepath.Join(root, "x.go")},
		{file: ""},
	}
	for _, tt := range tests {
		if got, ok := tree.uri(tt.file); got != tt.want || ok != (tt.want != "") {
			t.Errorf("uri(%q) = %q, %t; want %q", tt.file, got, ok, tt.want)
		}
	}
	// Outside a repository, the scanned directory is the root, and nothing
	// above it is in the tree.
	if got := newSarifTree(filepath.Join(t.TempDir()), "").prefix; got != "" {
		t.Errorf("prefix outside a repository = %q", got)
	}
}

func TestIdentWidth(t *testing.T) {
	t.Parallel()

	for fn, want := range map[string]int{
		"crypto/md5.Sum":                              3,
		"(*crypto/ecdsa.PrivateKey).Sign":             4,
		"(crypto.Hash).New":                           3,
		"example.com/p.func@f.go:12:9":                1,
		"example.com/p.fips140.Enabled@guard.go:11:5": 1,
		"app.main": 4,
	} {
		if got := identWidth(fn); got != want {
			t.Errorf("identWidth(%q) = %d, want %d", fn, got, want)
		}
	}
}

func TestSARIFText(t *testing.T) {
	t.Parallel()

	if got := firstSentence("MD5: not approved. Use SHA-256."); got != "MD5: not approved." {
		t.Errorf("firstSentence = %q", got)
	}
	if got := firstSentence("No period"); got != "No period" {
		t.Errorf("firstSentence = %q", got)
	}
	long := strings.Repeat("é", sarifTextLimit+5)
	if got := truncate(long, sarifTextLimit); len([]rune(got)) != sarifTextLimit || !strings.HasSuffix(got, "…") {
		t.Errorf("truncate gave %d characters", len([]rune(got)))
	}
	if got := truncate("short", sarifTextLimit); got != "short" {
		t.Errorf("truncate = %q", got)
	}
	if got := sarifLevel(policy.LevelWarn); got != "warning" {
		t.Errorf("sarifLevel(warn) = %q", got)
	}
}
