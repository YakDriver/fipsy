package main

import (
	"bytes"
	"maps"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/YakDriver/fipsy/internal/policy"
	"golang.org/x/tools/go/packages"
)

// depModule is a module app whose main uses a dependency, example.com/dep,
// replaced by a local directory. dep has MD5 in a method main reaches only
// through a type, SHA-1 in a function nothing reaches, and SHA-1 in a
// function only app's test calls. files adds or replaces files.
func depModule(t *testing.T, files map[string]string) string {
	t.Helper()

	tree := map[string]string{
		"go.mod":       "module app\n\ngo 1.27.5\n\nrequire example.com/dep v0.1.0\n\nreplace example.com/dep => ./dep\n",
		"main.go":      "package main\n\nimport (\n\t\"fmt\"\n\n\t\"example.com/dep\"\n)\n\nfunc main() { fmt.Println(dep.Sum{}) }\n",
		"main_test.go": "package main\n\nimport (\n\t\"testing\"\n\n\t\"example.com/dep\"\n)\n\nfunc TestTested(t *testing.T) { dep.Tested() }\n",
		"dep/go.mod":   "module example.com/dep\n\ngo 1.27.5\n",
		"dep/dep.go": "package dep\n\nimport (\n\t\"crypto/md5\"\n\t\"crypto/sha1\"\n)\n\n" +
			"type Sum struct{}\n\nfunc (Sum) String() string { md5.Sum(nil); return \"\" }\n\n" +
			"func Unused() { sha1.Sum(nil) }\n\n" +
			"func Tested() { sha1.New() }\n",
	}
	maps.Copy(tree, files)
	return writeTree(t, tree)
}

func TestScan_dependencies(t *testing.T) {
	t.Parallel()

	type got struct {
		Function, Reach, File string
	}
	tests := []struct {
		name     string
		files    map[string]string
		args     []string
		wantCode int
		want     []got
	}{
		{
			name:     "reachable and unreachable",
			wantCode: 1,
			want: []got{
				{"crypto/md5.Sum", policy.ReachYes, "example.com/dep@v0.1.0/dep.go:10"},
				{"crypto/sha1.Sum", policy.ReachNo, "example.com/dep@v0.1.0/dep.go:12"},
				{"crypto/sha1.New", policy.ReachNo, "example.com/dep@v0.1.0/dep.go:14"},
			},
		},
		{
			// The test binary's test functions are entry points too.
			name:     "with tests",
			args:     []string{"--include-tests"},
			wantCode: 1,
			want: []got{
				{"crypto/md5.Sum", policy.ReachYes, "example.com/dep@v0.1.0/dep.go:10"},
				{"crypto/sha1.Sum", policy.ReachNo, "example.com/dep@v0.1.0/dep.go:12"},
				{"crypto/sha1.New", policy.ReachYes, "example.com/dep@v0.1.0/dep.go:14"},
			},
		},
		{
			// Only unreachable uses fail, so the scan passes.
			name:     "unreachable only",
			files:    map[string]string{"main.go": "package main\n\nimport _ \"example.com/dep\"\n\nfunc main() {}\n"},
			wantCode: 0,
			want: []got{
				{"crypto/md5.Sum", policy.ReachNo, "example.com/dep@v0.1.0/dep.go:10"},
				{"crypto/sha1.Sum", policy.ReachNo, "example.com/dep@v0.1.0/dep.go:12"},
				{"crypto/sha1.New", policy.ReachNo, "example.com/dep@v0.1.0/dep.go:14"},
			},
		},
		{
			// A waiver block matches a dependency's use, and isn't stale.
			name: "waived",
			files: map[string]string{"fipsy.hcl": "waiver \"dep-md5\" {\n  package  = \"example.com/dep\"\n  uses     = [\"crypto/md5.Sum\"]\n" +
				"  category = \"non-security\"\n  reason   = \"A cache key.\"\n  owner    = \"@team\"\n}\n"},
			wantCode: 0,
			want: []got{
				{"crypto/md5.Sum", policy.ReachYes, "example.com/dep@v0.1.0/dep.go:10"},
				{"crypto/sha1.Sum", policy.ReachNo, "example.com/dep@v0.1.0/dep.go:12"},
				{"crypto/sha1.New", policy.ReachNo, "example.com/dep@v0.1.0/dep.go:14"},
			},
		},
		{
			// fipsy can't follow a //go:linkname, so the use counts.
			name: "linkname",
			files: map[string]string{"dep/pushed.go": "package dep\n\nimport (\n\t\"crypto/md5\"\n\t_ \"unsafe\"\n)\n\n" +
				"//go:linkname pushed\nfunc pushed() { md5.New() }\n"},
			wantCode: 1,
			want: []got{
				{"crypto/md5.Sum", policy.ReachYes, "example.com/dep@v0.1.0/dep.go:10"},
				{"crypto/sha1.Sum", policy.ReachNo, "example.com/dep@v0.1.0/dep.go:12"},
				{"crypto/sha1.New", policy.ReachNo, "example.com/dep@v0.1.0/dep.go:14"},
				{"crypto/md5.New", policy.ReachUnproven, "example.com/dep@v0.1.0/pushed.go:9"},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			dir := depModule(t, tt.files)
			r, code, stderr := scanJSON(t, slices.Concat([]string{"-C", dir, "--gofips140", "v1.26.0"}, validatedTarget, tt.args)...)
			if code != tt.wantCode {
				t.Errorf("exit code = %d, want %d\n%s", code, tt.wantCode, stderr)
			}
			var uses []got
			for _, u := range r.Uses {
				if u.Module == "" || !strings.HasPrefix(u.Module, "example.com/dep@v0.1.0") {
					t.Errorf("use %s: module %q, want example.com/dep", u.Function, u.Module)
					continue
				}
				uses = append(uses, got{u.Function, u.Reach, u.File + ":" + strconv.Itoa(u.Line)})
				reachable := slices.Contains(u.Evidence, policy.EvidenceReachable)
				if reachable != (u.Reach == policy.ReachYes) {
					t.Errorf("use %s: evidence %q with reach %s", u.Function, u.Evidence, u.Reach)
				}
				if (len(u.Path) > 0) != (u.Reach != policy.ReachNo) {
					t.Errorf("use %s: path %+v with reach %s", u.Function, u.Path, u.Reach)
				}
			}
			if !slices.Equal(uses, tt.want) {
				t.Errorf("dependency uses = %+v\nwant %+v", uses, tt.want)
			}
			if len(r.Waivers) > 0 {
				t.Errorf("waiver findings = %+v, want none", r.Waivers)
			}
			if !slices.Equal(r.Scope.Dependencies, []string{"example.com/dep"}) {
				t.Errorf("scope dependencies = %q, want [example.com/dep]", r.Scope.Dependencies)
			}
		})
	}
}

// TestScan_dependencyPath checks the path to a use that main reaches only
// through a type's method.
func TestScan_dependencyPath(t *testing.T) {
	t.Parallel()

	r, _, stderr := scanJSON(t, slices.Concat([]string{"-C", depModule(t, nil), "--gofips140", "v1.26.0"}, validatedTarget)...)
	i := slices.IndexFunc(r.Uses, func(u policy.Use) bool { return u.Function == "crypto/md5.Sum" })
	if i < 0 {
		t.Fatalf("no MD5 use\n%s", stderr)
	}
	want := []policy.Step{
		{Name: "app.main", Kind: "function", Edge: "entry point"},
		{Name: "example.com/dep.Sum", Kind: "type", Edge: "uses type"},
		{Name: "(example.com/dep.Sum).String", Kind: "function", Edge: "has method"},
	}
	if got := r.Uses[i].Path; !slices.Equal(got, want) {
		t.Errorf("path = %+v\nwant %+v", got, want)
	}
	if got := pathText(want); got != "app.main → (uses type) example.com/dep.Sum → (has method) (example.com/dep.Sum).String" {
		t.Errorf("pathText = %q", got)
	}
	unreachable := r.Summary[slices.IndexFunc(r.Summary, func(c classCount) bool { return c.Class == policy.ClassOutsideModule })].Unreachable
	if unreachable != 2 {
		t.Errorf("outside-module unreachable = %d, want 2", unreachable)
	}
}

func TestDependencyPaths(t *testing.T) {
	t.Parallel()

	mod := &listedModule{Path: "example.com/m", Version: "v1.0.0"}
	listing := []listedPackage{
		{ImportPath: "app", Module: &listedModule{Path: "app"}},
		{ImportPath: "app/lib", DepOnly: true, Module: &listedModule{Path: "app"}},
		{ImportPath: "example.com/m/b", DepOnly: true, Module: mod},
		{ImportPath: "example.com/m/a", DepOnly: true, Module: mod},
		{ImportPath: "example.com/m/a [app.test]", DepOnly: true, Module: mod},
		{ImportPath: "fmt", DepOnly: true},
	}
	got := dependencyPaths(listing, []string{"app"})
	if want := []string{"app/lib", "example.com/m/a", "example.com/m/b"}; !slices.Equal(got, want) {
		t.Errorf("dependencyPaths = %q, want %q", got, want)
	}
}

func TestModuleFile(t *testing.T) {
	t.Parallel()

	m := &packages.Module{Path: "example.com/m", Version: "v1.2.3", Dir: "/cache/example.com/m@v1.2.3"}
	tests := []struct {
		m    *packages.Module
		file string
		want string
	}{
		{m: m, file: "/cache/example.com/m@v1.2.3/sub/x.go", want: "example.com/m@v1.2.3/sub/x.go"},
		{m: m, file: "/elsewhere/x.go", want: "/elsewhere/x.go"},
		{m: &packages.Module{Path: "example.com/m", Dir: "/src/m"}, file: "/src/m/x.go", want: "example.com/m/x.go"},
		{m: nil, file: "/x.go", want: "/x.go"},
	}
	for _, tt := range tests {
		t.Run(tt.file, func(t *testing.T) {
			t.Parallel()

			if got := moduleFile(tt.m, tt.file); got != tt.want {
				t.Errorf("moduleFile = %q, want %q", got, tt.want)
			}
		})
	}
}

// TestScan_dependencyText checks that text output gives a reachable
// dependency use's path and counts the unreachable ones by module.
func TestScan_dependencyText(t *testing.T) {
	t.Parallel()

	var stdout, stderr bytes.Buffer
	args := slices.Concat([]string{"scan", "-C", depModule(t, nil), "--gofips140", "v1.26.0", "--format", "text"}, validatedTarget)
	if code := exitCode(run(args, &stdout, &stderr), &stderr); code != 1 {
		t.Fatalf("exit code = %d, want 1\n%s", code, stderr.String())
	}
	for _, want := range []string{
		"  example.com/dep@v0.1.0/dep.go:10:34: OUTSIDE-MODULE md5: crypto/md5.Sum: ",
		"    Path: app.main → (uses type) example.com/dep.Sum → (has method) (example.com/dep.Sum).String\n",
		"Dependency uses no entry point reaches, which don't fail, by module:\n" +
			"  example.com/dep@v0.1.0 => ./dep: outside-module crypto/sha1.New: 1 use\n" +
			"  example.com/dep@v0.1.0 => ./dep: outside-module crypto/sha1.Sum: 1 use\n",
		"Uses by class: 0 not-allowed, 3 outside-module (2 unreachable), ",
	} {
		if !strings.Contains(stdout.String(), want) {
			t.Errorf("text output lacks %q:\n%s", want, stdout.String())
		}
	}
}
