package main

import (
	"bytes"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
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
		{
			// The compiler handles //go:linknamestd as //go:linkname. The
			// main package reaches nothing else, so the use alone fails.
			name: "linknamestd",
			files: map[string]string{
				"main.go": "package main\n\nimport _ \"example.com/dep\"\n\nfunc main() {}\n",
				"dep/pushed.go": "package dep\n\nimport (\n\t\"crypto/md5\"\n\t_ \"unsafe\"\n)\n\n" +
					"//go:linknamestd pushed\nfunc pushed() { md5.New() }\n",
			},
			wantCode: 1,
			want: []got{
				{"crypto/md5.Sum", policy.ReachNo, "example.com/dep@v0.1.0/dep.go:10"},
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
		{Name: "app.main", Kind: "function", Edge: "entry point", File: "main.go", Line: 9, Column: 6},
		{Name: "example.com/dep.Sum", Kind: "type", Edge: "uses type"},
		{Name: "(example.com/dep.Sum).String", Kind: "function", Edge: "has method", File: "example.com/dep@v0.1.0/dep.go", Line: 10, Column: 12},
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
		{ImportPath: "fmt", DepOnly: true, Standard: true},
		// GOPATH mode: no module.
		{ImportPath: "gopath/dep", DepOnly: true},
	}
	got := dependencyPaths(listing, []string{"app"}, nil)
	if want := []string{"app/lib", "example.com/m/a", "example.com/m/b", "gopath/dep"}; !slices.Equal(got, want) {
		t.Errorf("dependencyPaths = %q, want %q", got, want)
	}
}

// TestOwnedPackages checks which packages are the program owner's: a main
// module's, and a directory-replaced module's whose path is below a main
// module's, including a main module that links no package, but not a
// third party's copy in a directory, a module that only shares a prefix of
// the main module's path, or a version replacement.
func TestOwnedPackages(t *testing.T) {
	t.Parallel()

	dir := func(path string) *listedModule {
		return &listedModule{Path: path, Version: "v0.0.0", Replace: &listedModule{Path: "./" + path}}
	}
	listing := []listedPackage{
		{ImportPath: "app", Module: &listedModule{Path: "app", Main: true}},
		{ImportPath: "lib/x", DepOnly: true, Module: &listedModule{Path: "lib", Main: true}},
		{ImportPath: "app/backend", DepOnly: true, Module: dir("app/backend")},
		{ImportPath: "tools/gen", DepOnly: true, Module: dir("tools/gen")},
		{ImportPath: "example.com/fork", DepOnly: true, Module: dir("example.com/fork")},
		{ImportPath: "apps/x", DepOnly: true, Module: dir("apps")},
		{ImportPath: "app/pinned", DepOnly: true, Module: &listedModule{Path: "app/pinned", Version: "v1.0.0", Replace: &listedModule{Path: "example.com/pinned", Version: "v1.0.1"}}},
		{ImportPath: "fmt", DepOnly: true, Standard: true},
	}
	got := slices.Sorted(maps.Keys(ownedPackages(listing, []string{"app", "lib", "tools"})))
	if want := []string{"app", "app/backend", "lib/x", "tools/gen"}; !slices.Equal(got, want) {
		t.Errorf("ownedPackages = %q, want %q", got, want)
	}
}

func TestModuleFile(t *testing.T) {
	t.Parallel()

	m := &packages.Module{Path: "example.com/m", Version: "v1.2.3", Dir: "/cache/example.com/m@v1.2.3"}
	tests := []struct {
		m     *packages.Module
		owned bool
		file  string
		want  string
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

// TestVendoredModuleDir checks the module directory of a vendored package:
// the vendor directory under the module's path, whether the package is the
// module's root or below it, and none for a package outside vendor/ or
// outside the module.
func TestVendoredModuleDir(t *testing.T) {
	t.Parallel()

	vendor := filepath.FromSlash("/src/app/vendor")
	tests := []struct {
		name, mod, pkg, dir, want string
	}{
		{name: "below the root", mod: "example.com/m", pkg: "example.com/m/sub", dir: "/src/app/vendor/example.com/m/sub", want: filepath.Join(vendor, "example.com", "m")},
		{name: "root", mod: "example.com/m", pkg: "example.com/m", dir: "/src/app/vendor/example.com/m", want: filepath.Join(vendor, "example.com", "m")},
		{name: "not vendored", mod: "example.com/m", pkg: "example.com/m/sub", dir: "/cache/example.com/m/sub"},
		{name: "other module", mod: "example.com/m", pkg: "example.com/mx/sub", dir: "/src/app/vendor/example.com/mx/sub"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if got := vendoredModuleDir(tt.mod, tt.pkg, filepath.FromSlash(tt.dir)); got != tt.want {
				t.Errorf("vendoredModuleDir = %q, want %q", got, tt.want)
			}
		})
	}
}

// vendorTree runs go mod vendor in dir.
func vendorTree(t *testing.T, dir string) {
	t.Helper()

	cmd := exec.CommandContext(t.Context(), "go", "mod", "vendor")
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go mod vendor: %v\n%s", err, out)
	}
}

// TestScan_vendored checks that a scan in vendor mode names a dependency's
// files, path steps, and trace steps within its module, as a scan from the
// module cache does, so the two give the same uses.
func TestScan_vendored(t *testing.T) {
	t.Parallel()

	files := map[string]string{
		"main.go": "package main\n\nimport (\n\t\"fmt\"\n\n\t\"example.com/dep\"\n)\n\nfunc main() { fmt.Println(dep.Sum{}); dep.MAC() }\n",
		"dep/mac.go": "package dep\n\nimport (\n\t\"crypto/hmac\"\n\t\"crypto/sha256\"\n)\n\n" +
			"func MAC() {\n\tshort := make([]byte, 10)\n\thmac.New(sha256.New, short)\n}\n",
	}
	cached, vendored := depModule(t, files), depModule(t, files)
	vendorTree(t, vendored)
	scan := func(dir string) scanReport {
		r, _, stderr := scanJSON(t, slices.Concat([]string{"-C", dir, "--gofips140", "v1.26.0"}, validatedTarget)...)
		if len(r.Uses) == 0 {
			t.Fatalf("no uses\n%s", stderr)
		}
		return r
	}
	want, got := scan(cached), scan(vendored)

	md5 := useAt(t, got, "example.com/dep@v0.1.0/dep.go", 10, "crypto/md5.Sum")
	if last := md5.Path[len(md5.Path)-1]; last.File != "example.com/dep@v0.1.0/dep.go" || last.Line != 10 {
		t.Errorf("MD5 path's last step = %+v, want at example.com/dep@v0.1.0/dep.go:10", last)
	}
	mac := useAt(t, got, "example.com/dep@v0.1.0/mac.go", 10, "crypto/hmac.New")
	for _, tr := range mac.Traces {
		for _, st := range tr.Steps {
			if st.File != "example.com/dep@v0.1.0/mac.go" {
				t.Errorf("HMAC trace %s step %+v, want in example.com/dep@v0.1.0/mac.go", tr.Argument, st)
			}
		}
	}
	if !reflect.DeepEqual(got.Uses, want.Uses) {
		t.Errorf("vendored uses differ from the module cache's\ngot  %+v\nwant %+v", got.Uses, want.Uses)
	}
}

// TestScan_stepFilesFromSubdirectory checks a path's step files when the
// scan starts below the module root: a file in the scanned directory is
// relative to it, and the main module's other files are named within the
// module, as a dependency's are, rather than losing their positions.
func TestScan_stepFilesFromSubdirectory(t *testing.T) {
	t.Parallel()

	dir := depModule(t, map[string]string{
		"main.go":          "package main\n\nfunc main() {}\n",
		"cmd/tool/main.go": "package main\n\nimport \"app/lib\"\n\nfunc main() { lib.F() }\n",
		"lib/lib.go":       "package lib\n\nimport \"example.com/dep\"\n\nfunc F() { _ = dep.Sum{}.String() }\n",
	})
	r, _, stderr := scanJSON(t, slices.Concat([]string{"-C", filepath.Join(dir, "cmd", "tool"), "--gofips140", "v1.26.0"}, validatedTarget)...)
	i := slices.IndexFunc(r.Uses, func(u policy.Use) bool { return u.Function == "crypto/md5.Sum" })
	if i < 0 {
		t.Fatalf("no MD5 use\n%s", stderr)
	}
	want := []policy.Step{
		{Name: "app/cmd/tool.main", Kind: "function", Edge: "entry point", File: "main.go", Line: 5, Column: 6},
		{Name: "app/lib.F", Kind: "function", Edge: "calls", File: "app/lib/lib.go", Line: 5, Column: 6},
		{Name: "(example.com/dep.Sum).String", Kind: "function", Edge: "calls", File: "example.com/dep@v0.1.0/dep.go", Line: 10, Column: 12},
	}
	if got := r.Uses[i].Path; !slices.Equal(got, want) {
		t.Errorf("path = %+v\nwant %+v", got, want)
	}
}

// TestStepFile checks how a path step names a file: relative to the
// scanned directory for a main module's file inside it, by module for any
// other, and not at all for a file outside every module, such as the
// standard library's.
func TestStepFile(t *testing.T) {
	t.Parallel()

	root := filepath.FromSlash("/src/app")
	dep := &packages.Module{Path: "example.com/m", Version: "v1.2.3", Dir: filepath.FromSlash("/cache/example.com/m@v1.2.3")}
	main := &packages.Module{Path: "app", Dir: root, Main: true}
	tests := []struct {
		name  string
		m     *packages.Module
		owned bool
		file  string
		want  string
	}{
		{name: "main module", m: main, file: "/src/app/lib/lib.go", want: "lib/lib.go"},
		{name: "main module outside the root", m: &packages.Module{Path: "other", Dir: "/src/other", Main: true}, file: "/src/other/x.go", want: "other/x.go"},
		{name: "main module above the root", m: &packages.Module{Path: "app", Dir: "/src", Main: true}, file: "/src/lib/lib.go", want: "app/lib/lib.go"},
		{name: "dependency", m: dep, file: "/cache/example.com/m@v1.2.3/sub/x.go", want: "example.com/m@v1.2.3/sub/x.go"},
		{name: "owner's submodule", m: &packages.Module{Path: "app/sub", Version: "v0.0.0", Dir: "/src/app/sub"}, owned: true, file: "/src/app/sub/x.go", want: "sub/x.go"},
		{name: "outside the dependency", m: dep, file: "/elsewhere/x.go"},
		{name: "standard library", file: "/goroot/src/crypto/md5/md5.go"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if got := stepFile(root, &packages.Package{Module: tt.m}, tt.owned, filepath.FromSlash(tt.file)); got != tt.want {
				t.Errorf("stepFile = %q, want %q", got, tt.want)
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
		"Unwaived dependency uses no entry point reaches, which don't fail, by module:\n" +
			"  example.com/dep@v0.1.0 => ./dep: outside-module crypto/sha1.New: 1 use\n" +
			"  example.com/dep@v0.1.0 => ./dep: outside-module crypto/sha1.Sum: 1 use\n",
		"Uses by class: 0 not-allowed, 3 outside-module (2 unreachable), ",
	} {
		if !strings.Contains(stdout.String(), want) {
			t.Errorf("text output lacks %q:\n%s", want, stdout.String())
		}
	}
}

// TestScan_dependencyComment checks that a dependency's //fipsy:waive
// comment doesn't waive its own use: only the program's owner can.
func TestScan_dependencyComment(t *testing.T) {
	t.Parallel()

	dir := depModule(t, map[string]string{
		"dep/dep.go": "package dep\n\nimport \"crypto/md5\"\n\ntype Sum struct{}\n\n" +
			"func (Sum) String() string { md5.Sum(nil); return \"\" } //fipsy:waive non-security the dependency says so\n",
		"main_test.go": "package main\n",
	})
	r, code, stderr := scanJSON(t, slices.Concat([]string{"-C", dir, "--gofips140", "v1.26.0"}, validatedTarget)...)
	if code != 1 || len(r.Uses) != 1 || r.Uses[0].Waived != nil || len(r.Waivers) != 0 {
		t.Errorf("exit code = %d, uses = %+v, waiver findings = %+v; want 1, one unwaived use, and none\n%s", code, r.Uses, r.Waivers, stderr)
	}
}

// TestScan_ownerComments checks that //fipsy:waive comments apply in the
// program owner's code that the patterns don't match: the main module's
// other packages, a workspace module, and a submodule that a directory
// replaces. Each has a comment that waives its MD5, which an entry point
// reaches, and a malformed one. The files are named relative to the
// scanned directory, as a scanned package's are.
func TestScan_ownerComments(t *testing.T) {
	t.Parallel()

	const owned = "import \"crypto/md5\"\n\nfunc Sum() [16]byte {\n\treturn md5.Sum(nil) //fipsy:waive non-security A cache key.\n}\n\n//fipsy:waive bogus\nfunc Other() {}\n"
	const mainGo = "package main\n\nimport \"%s\"\n\nfunc main() { %s.Sum() }\n"
	tests := []struct {
		name    string
		files   map[string]string
		pattern string
		file    string
	}{
		{
			name: "narrowed pattern",
			files: map[string]string{
				"go.mod":                "module app\n\ngo 1.27.5\n",
				"cmd/app/main.go":       fmt.Sprintf(mainGo, "app/internal/priv", "priv"),
				"internal/priv/priv.go": "package priv\n\n" + owned,
			},
			pattern: "./cmd/app", file: "internal/priv/priv.go",
		},
		{
			name: "local submodule",
			files: map[string]string{
				"go.mod":             "module app\n\ngo 1.27.5\n\nrequire app/backend v0.0.0\n\nreplace app/backend => ./backend\n",
				"main.go":            fmt.Sprintf(mainGo, "app/backend", "backend"),
				"backend/go.mod":     "module app/backend\n\ngo 1.27.5\n",
				"backend/backend.go": "package backend\n\n" + owned,
			},
			pattern: "./...", file: "backend/backend.go",
		},
		{
			name: "workspace module",
			files: map[string]string{
				"go.work":     "go 1.27.5\n\nuse (\n\t./app\n\t./lib\n)\n",
				"app/go.mod":  "module app\n\ngo 1.27.5\n",
				"app/main.go": fmt.Sprintf(mainGo, "lib", "lib"),
				"lib/go.mod":  "module lib\n\ngo 1.27.5\n",
				"lib/lib.go":  "package lib\n\n" + owned,
			},
			pattern: "./app/...", file: "lib/lib.go",
		},
		{
			// lib links no package of its own, so only go list -m names it.
			name: "submodule of a workspace module",
			files: map[string]string{
				"go.work":                "go 1.27.5\n\nuse (\n\t./app\n\t./lib\n)\n\nreplace lib/backend => ./lib/backend\n",
				"app/go.mod":             "module app\n\ngo 1.27.5\n\nrequire lib/backend v0.0.0\n",
				"app/main.go":            fmt.Sprintf(mainGo, "lib/backend", "backend"),
				"lib/go.mod":             "module lib\n\ngo 1.27.5\n",
				"lib/lib.go":             "package lib\n",
				"lib/backend/go.mod":     "module lib/backend\n\ngo 1.27.5\n",
				"lib/backend/backend.go": "package backend\n\n" + owned,
			},
			pattern: "./app/...", file: "lib/backend/backend.go",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			dir := writeTree(t, tt.files)
			r, _, stderr := scanJSON(t, slices.Concat([]string{"-C", dir, "--gofips140", "v1.26.0"}, validatedTarget, []string{"--", tt.pattern})...)
			i := slices.IndexFunc(r.Uses, func(u policy.Use) bool { return u.Function == "crypto/md5.Sum" })
			if i < 0 {
				t.Fatalf("no MD5 use\n%+v\n%s", r.Uses, stderr)
			}
			if u := r.Uses[i]; u.Waived == nil || u.File != tt.file || u.Reach != policy.ReachYes {
				t.Errorf("MD5 use = %+v, want waived, in %s, and reachable", u, tt.file)
			}
			if !slices.ContainsFunc(r.Waivers, func(w policy.WaiverFinding) bool {
				return w.Rule == policy.RuleWaiverInvalid && w.File == tt.file && w.Line == 9
			}) {
				t.Errorf("waiver findings = %+v, want waiver-invalid at %s:9", r.Waivers, tt.file)
			}
		})
	}
}

// implModule is a module app that signs through crypto.Signer with a
// replaced github.com/cloudflare/circl, so it names no circl function.
// ed448 calls another circl package, so the module has two reachable
// packages.
func implModule(t *testing.T, hcl string) string {
	t.Helper()

	files := map[string]string{
		"go.mod": "module app\n\ngo 1.27.5\n\nrequire github.com/cloudflare/circl v1.6.0\n\nreplace github.com/cloudflare/circl => ./circl\n",
		"main.go": `package main

import (
	"crypto"

	"github.com/cloudflare/circl/sign/ed448"
)

func main() {
	var s crypto.Signer = ed448.PrivateKey{}
	_, _ = s.Sign(nil, nil, crypto.Hash(0))
}
`,
		"circl/go.mod": "module github.com/cloudflare/circl\n\ngo 1.27.5\n",
		"circl/sign/ed448/ed448.go": `package ed448

import (
	"crypto"
	"crypto/sha3"
	"io"

	"github.com/cloudflare/circl/sign/other"
)

type PrivateKey []byte

func (PrivateKey) Public() crypto.PublicKey { return nil }

func (k PrivateKey) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) { return sign(k), nil }

func sign(k PrivateKey) []byte {
	h := sha3.NewSHAKE256()
	h.Write(k)
	other.Sign()
	return nil
}
`,
		"circl/sign/other/other.go": "package other\n\nfunc Sign() {}\n",
	}
	if hcl != "" {
		files["fipsy.hcl"] = hcl
	}
	return writeTree(t, files)
}

// TestScan_implementation checks that a package implementing cryptography
// outside the module is one use, at the function a shortest path reaches,
// even when the program calls it only through an interface.
func TestScan_implementation(t *testing.T) {
	t.Parallel()

	r, code, stderr := scanJSON(t, slices.Concat([]string{"-C", implModule(t, ""), "--gofips140", "v1.26.0"}, validatedTarget)...)
	if code != 1 {
		t.Errorf("exit code = %d, want 1\n%s", code, stderr)
	}
	var got []string
	for _, u := range r.Uses {
		got = append(got, u.Rule+" "+u.Function+" "+u.Reach)
	}
	// One use for the module's rule, at the method nearest main, and none
	// for ed448's own SHAKE call or for the other circl package.
	want := []string{"circl (github.com/cloudflare/circl/sign/ed448.PrivateKey).Public reachable"}
	if !slices.Equal(got, want) {
		t.Errorf("uses = %q, want %q", got, want)
	}
}

// TestScan_implementationOwned checks that an implementation module in the
// workspace, which is the program owner's, has its use's file named
// relative to the scanned directory.
func TestScan_implementationOwned(t *testing.T) {
	t.Parallel()

	dir := implModule(t, "")
	for name, data := range map[string]string{
		"go.mod":  "module app\n\ngo 1.27.5\n\nrequire github.com/cloudflare/circl v1.6.0\n",
		"go.work": "go 1.27.5\n\nuse (\n\t.\n\t./circl\n)\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	r, _, stderr := scanJSON(t, slices.Concat([]string{"-C", dir, "--gofips140", "v1.26.0"}, validatedTarget, []string{"--", "."})...)
	var got []string
	for _, u := range r.Uses {
		got = append(got, u.Rule+" "+u.File)
	}
	if want := []string{"circl circl/sign/ed448/ed448.go"}; !slices.Equal(got, want) {
		t.Errorf("uses = %q, want %q\n%s", got, want, stderr)
	}
}

// TestScan_implementationVerified checks that a verified block can't waive
// an implementation's use, which is outside-module, even after another
// block waives it: the use keeps the first block's waiver, and the verified
// block is a waiver-invalid finding at the use.
func TestScan_implementationVerified(t *testing.T) {
	t.Parallel()

	hcl := "waiver \"ed448\" {\n  package  = \"github.com/cloudflare/circl/sign/ed448\"\n  category = \"legacy\"\n  reason   = \"Reads old signatures.\"\n  owner    = \"@team\"\n}\n\n" +
		"waiver \"checked\" {\n  package  = \"github.com/cloudflare/circl/sign/ed448\"\n  category = \"verified\"\n  reason   = \"Checked.\"\n  owner    = \"@team\"\n}\n"
	r, _, stderr := scanJSON(t, slices.Concat([]string{"-C", implModule(t, hcl), "--gofips140", "v1.26.0"}, validatedTarget)...)
	i := slices.IndexFunc(r.Uses, func(u policy.Use) bool { return u.Package == "github.com/cloudflare/circl/sign/ed448" })
	if i < 0 || r.Uses[i].Waived == nil || r.Uses[i].Waived.Name != "ed448" {
		t.Fatalf("ed448 use isn't waived by ed448\n%+v\n%s", r.Uses, stderr)
	}
	if !slices.ContainsFunc(r.Waivers, func(w policy.WaiverFinding) bool {
		return w.Rule == policy.RuleWaiverInvalid && w.WaiverLine == 8 && w.File == r.Uses[i].File
	}) {
		t.Errorf("waiver findings = %+v, want waiver-invalid for checked at the use", r.Waivers)
	}
}

// TestScan_implementationWaiver checks that a waiver block can waive an
// implementation's use, and that one aimed at its internal references is
// stale, because they aren't uses.
func TestScan_implementationWaiver(t *testing.T) {
	t.Parallel()

	hcl := "waiver \"ed448\" {\n  package  = \"github.com/cloudflare/circl/sign/ed448\"\n  category = \"legacy\"\n  reason   = \"Reads old signatures.\"\n  owner    = \"@team\"\n}\n\n" +
		"waiver \"internal\" {\n  uses     = [\"crypto/sha3.NewSHAKE256\"]\n  category = \"legacy\"\n  reason   = \"Not a use.\"\n  owner    = \"@team\"\n}\n"
	r, code, stderr := scanJSON(t, slices.Concat([]string{"-C", implModule(t, hcl), "--gofips140", "v1.26.0"}, validatedTarget)...)
	if code != 1 {
		t.Errorf("exit code = %d, want 1\n%s", code, stderr)
	}
	// The block covers ed448's code, not the other package's, so that's a
	// use of its own and fails.
	var got []string
	for _, u := range r.Uses {
		w := ""
		if u.Waived != nil {
			w = u.Waived.Name
		}
		got = append(got, u.Package+" "+u.Reach+" "+w)
	}
	want := []string{"github.com/cloudflare/circl/sign/ed448 reachable ed448", "github.com/cloudflare/circl/sign/other reachable "}
	if !slices.Equal(got, want) {
		t.Errorf("uses = %q, want %q", got, want)
	}
	if len(r.Waivers) != 1 || r.Waivers[0].Rule != policy.RuleWaiverUnused || !strings.Contains(r.Waivers[0].Message, `"internal"`) {
		t.Errorf("waiver findings = %+v, want internal unused", r.Waivers)
	}
}

// TestImplementationUses checks that candidates collapse to one use per
// module and rule, at the reachable function nearest an entry point.
func TestImplementationUses(t *testing.T) {
	t.Parallel()

	dir := implModule(t, "")
	r, _, stderr := scanJSON(t, slices.Concat([]string{"-C", dir, "--gofips140", "v1.26.0"}, validatedTarget)...)
	if len(r.Uses) != 1 {
		t.Fatalf("uses = %+v, want 1\n%s", r.Uses, stderr)
	}
	if u := r.Uses[0]; u.Module != "github.com/cloudflare/circl@v1.6.0 => ./circl" || u.Path[len(u.Path)-1].Name != u.Function || u.File != "github.com/cloudflare/circl@v1.6.0/sign/ed448/ed448.go" {
		t.Errorf("use = %+v", u)
	}
}

// TestScan_implementationInit checks that an implementation package whose
// only code is its initialization, which runs whenever the program links
// it, is a use.
func TestScan_implementationInit(t *testing.T) {
	t.Parallel()

	dir := writeTree(t, map[string]string{
		"go.mod":       "module app\n\ngo 1.27.5\n\nrequire github.com/cloudflare/circl v1.6.0\n\nreplace github.com/cloudflare/circl => ./circl\n",
		"main.go":      "package main\n\nimport _ \"github.com/cloudflare/circl/tables\"\n\nfunc main() {}\n",
		"circl/go.mod": "module github.com/cloudflare/circl\n\ngo 1.27.5\n",
		"circl/tables/tables.go": "package tables\n\nimport \"crypto/md5\"\n\n" +
			"func init() { md5.Sum(nil) }\n\nvar Run = func() { md5.Sum(nil) }\n",
	})
	r, code, stderr := scanJSON(t, slices.Concat([]string{"-C", dir, "--gofips140", "v1.26.0"}, validatedTarget)...)
	if code != 1 || len(r.Uses) != 1 || r.Uses[0].Function != "github.com/cloudflare/circl/tables.init" || r.Uses[0].Reach != policy.ReachYes {
		t.Errorf("exit code = %d, uses = %+v; want 1 and the package's init, reachable\n%s", code, r.Uses, stderr)
	}
}

// TestScan_dependencyPathsListed checks that a dependency finding has a
// path even when fail_on doesn't name its class, since reports list it, and
// that a waived use no entry point reaches is listed with its waiver.
func TestScan_dependencyPathsListed(t *testing.T) {
	t.Parallel()

	dir := depModule(t, map[string]string{"fipsy.hcl": "waiver \"unused\" {\n  uses     = [\"crypto/sha1.Sum\"]\n" +
		"  category = \"legacy\"\n  reason   = \"Old fingerprints.\"\n  owner    = \"@team\"\n}\n"})
	r, _, stderr := scanJSON(t, slices.Concat([]string{"-C", dir, "--gofips140", "v1.26.0", "--fail-on", "unknown"}, validatedTarget)...)
	i := slices.IndexFunc(r.Uses, func(u policy.Use) bool { return u.Function == "crypto/md5.Sum" })
	if i < 0 || len(r.Uses[i].Path) == 0 {
		t.Fatalf("MD5 use without a path: %+v\n%s", r.Uses, stderr)
	}
	var stdout bytes.Buffer
	stderrBuf := &bytes.Buffer{}
	args := slices.Concat([]string{"scan", "-C", dir, "--gofips140", "v1.26.0", "--fail-on", "unknown", "--format", "text"}, validatedTarget)
	exitCode(run(args, &stdout, stderrBuf), stderrBuf)
	for _, want := range []string{
		"crypto/sha1.Sum: SHA-1: not an approved algorithm of the module",
		"    Reach: unreachable: no entry point reaches it, so it doesn't fail.\n",
		"      by waiver \"unused\", owner @team",
	} {
		if !strings.Contains(stdout.String(), want) {
			t.Errorf("text output lacks %q:\n%s", want, stdout.String())
		}
	}
}

// TestScan_implementationIndirectInit checks that an initialization that
// calls through a function value counts as running code.
func TestScan_implementationIndirectInit(t *testing.T) {
	t.Parallel()

	dir := writeTree(t, map[string]string{
		"go.mod":       "module app\n\ngo 1.27.5\n\nrequire github.com/cloudflare/circl v1.6.0\n\nreplace github.com/cloudflare/circl => ./circl\n",
		"main.go":      "package main\n\nimport _ \"github.com/cloudflare/circl/indirect\"\n\nfunc main() {}\n",
		"circl/go.mod": "module github.com/cloudflare/circl\n\ngo 1.27.5\n",
		"circl/indirect/indirect.go": "package indirect\n\nimport \"crypto/md5\"\n\n" +
			"var checksum = md5.Sum\n\nfunc init() { checksum(nil) }\n",
	})
	r, code, stderr := scanJSON(t, slices.Concat([]string{"-C", dir, "--gofips140", "v1.26.0"}, validatedTarget)...)
	if code != 1 || len(r.Uses) != 1 || r.Uses[0].Function != "github.com/cloudflare/circl/indirect.init" {
		t.Errorf("exit code = %d, uses = %+v; want 1 and the package's init\n%s", code, r.Uses, stderr)
	}
}

// TestScan_dependencyLineCollision checks that references in two packages
// that //line directives put at one position are unproven, so neither
// package's state hides the other's use.
func TestScan_dependencyLineCollision(t *testing.T) {
	t.Parallel()

	pkg := func(name string) string {
		return "package " + name + "\n\nimport \"crypto/md5\"\n\n//line /virtual.go:1\nfunc F() { md5.Sum(nil) }\n"
	}
	dir := depModule(t, map[string]string{
		"main.go":    "package main\n\nimport (\n\t\"example.com/dep/a\"\n\t_ \"example.com/dep/b\"\n)\n\nfunc main() { a.F() }\n",
		"dep/dep.go": "package dep\n",
		"dep/a/a.go": pkg("a"),
		"dep/b/b.go": pkg("b"),
	})
	r, code, stderr := scanJSON(t, slices.Concat([]string{"-C", dir, "--gofips140", "v1.26.0"}, validatedTarget)...)
	var got []string
	for _, u := range r.Uses {
		got = append(got, u.Package+" "+u.Reach)
	}
	want := []string{"example.com/dep/a unproven", "example.com/dep/b unproven"}
	if code != 1 || !slices.Equal(got, want) {
		t.Errorf("exit code = %d, uses = %q; want 1 and %q\n%s", code, got, want, stderr)
	}
}

// TestScan_dependencyGuard checks that a dependency's use behind a
// fips140.Enabled() guard is guarded, and doesn't fail, when every main
// package runs in FIPS 140-3 mode, and that both branches count otherwise.
func TestScan_dependencyGuard(t *testing.T) {
	t.Parallel()

	files := map[string]string{
		"main.go": "package main\n\nimport \"example.com/dep\"\n\nfunc main() { dep.Hash() }\n",
		"dep/dep.go": "package dep\n\nimport (\n\t\"crypto/fips140\"\n\t\"crypto/md5\"\n\t\"crypto/sha256\"\n)\n\n" +
			"func Hash() {\n\tif fips140.Enabled() {\n\t\tsha256.Sum256(nil)\n\t\treturn\n\t}\n\tmd5.Sum(nil)\n}\n",
		"main_test.go": "package main\n",
	}
	tests := []struct {
		name      string
		gofips140 string
		testFile  string
		args      []string
		wantCode  int
		want      string
		wantFold  bool
	}{
		{name: "on", gofips140: "v1.26.0", wantCode: 0, want: policy.ReachGuarded, wantFold: true},
		// Off fails a build check too.
		{name: "off", gofips140: "off", wantCode: 1, want: policy.ReachYes},
		// A test binary with FIPS 140-3 mode off can take either branch.
		{
			name: "test binary off", gofips140: "v1.26.0", args: []string{"--include-tests"},
			testFile: "//go:debug fips140=off\n\npackage main\n\nimport \"testing\"\n\nfunc TestMain(m *testing.M) { main() }\n",
			wantCode: 1, want: policy.ReachYes,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			f := maps.Clone(files)
			if tt.testFile != "" {
				f["main_test.go"] = tt.testFile
			}
			dir := depModule(t, f)
			r, code, stderr := scanJSON(t, slices.Concat([]string{"-C", dir, "--gofips140", tt.gofips140}, validatedTarget, tt.args)...)
			i := slices.IndexFunc(r.Uses, func(u policy.Use) bool { return u.Function == "crypto/md5.Sum" })
			if code != tt.wantCode || i < 0 || r.Uses[i].Reach != tt.want {
				t.Fatalf("exit code = %d, uses = %+v; want %d and MD5 %s\n%s", code, r.Uses, tt.wantCode, tt.want, stderr)
			}
			folded := slices.ContainsFunc(r.Scope.In, func(s scopeItem) bool { return s.Item == "FIPS 140-3 mode guards" })
			if got := folded; got != tt.wantFold {
				t.Errorf("guards folded in scope: %t, want %t", got, tt.wantFold)
			}
			if tt.wantFold {
				if site := guardSite(r.Uses[i]); site != "example.com/dep.fips140.Enabled@dep.go:10:5" {
					t.Errorf("guard = %q", site)
				}
				if c := r.Summary[slices.IndexFunc(r.Summary, func(c classCount) bool { return c.Class == policy.ClassOutsideModule })]; c.Guarded != 1 {
					t.Errorf("summary = %+v, want 1 guarded", c)
				}
			}
		})
	}
}

// TestScan_scannedGuard checks that a use in the scanned packages that only
// code a fips140.Enabled() guard skips reaches is guarded and doesn't fail,
// as a dependency's is, with its guard on its path. A guard isn't folded
// from the exported API, whose importer chooses the mode, and a guarded
// use in code nothing reaches still counts.
func TestScan_scannedGuard(t *testing.T) {
	t.Parallel()

	const lib = "package lib\n\nimport (\n\t\"crypto/fips140\"\n\t\"crypto/md5\"\n\t\"crypto/sha1\"\n\t\"errors\"\n)\n\n" +
		"func Sum() ([16]byte, error) {\n\tif fips140.Enabled() {\n\t\treturn [16]byte{}, errors.New(\"not in FIPS 140-3 mode\")\n\t}\n\treturn md5.Sum(nil), nil\n}\n\n" +
		"func Legacy() { sha1.Sum(nil) }\n"
	const callBoth = "package main\n\nimport (\n\t\"crypto/fips140\"\n\n\t\"app/internal/lib\"\n)\n\n" +
		"func main() {\n\t_, _ = lib.Sum()\n\tif !fips140.Enabled() {\n\t\tlib.Legacy()\n\t}\n}\n"
	tests := []struct {
		name  string
		files map[string]string
		args  []string
		// want is each finding's function and reach.
		want     map[string]string
		wantCode int
		// guards are the guards on the guarded uses' paths.
		guards []string
	}{
		{
			name: "main",
			files: map[string]string{
				"main.go":             callBoth,
				"internal/lib/lib.go": lib,
			},
			want:     map[string]string{"crypto/md5.Sum": policy.ReachGuarded, "crypto/sha1.Sum": policy.ReachGuarded},
			wantCode: 0,
			guards:   []string{"app.fips140.Enabled@main.go:11:5", "app/internal/lib.fips140.Enabled@lib.go:11:5"},
		},
		{
			name: "exported API too",
			files: map[string]string{
				"main.go":    strings.ReplaceAll(callBoth, "app/internal/lib", "app/lib"),
				"lib/lib.go": lib,
			},
			want:     map[string]string{"crypto/md5.Sum": "", "crypto/sha1.Sum": ""},
			wantCode: 1,
		},
		{
			name: "not reached",
			files: map[string]string{
				"main.go":             "package main\n\nfunc main() {}\n",
				"internal/lib/lib.go": lib,
			},
			want:     map[string]string{"crypto/md5.Sum": "", "crypto/sha1.Sum": ""},
			wantCode: 1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			files := maps.Clone(tt.files)
			files["go.mod"] = "module app\n\ngo 1.27.5\n"
			dir := writeTree(t, files)
			r, code, stderr := scanJSON(t, slices.Concat([]string{"-C", dir, "--gofips140", "v1.26.0"}, validatedTarget, tt.args)...)
			got := map[string]string{}
			var guards []string
			for _, u := range r.Uses {
				if !isFinding(u.Class) {
					continue
				}
				got[u.Function] = u.Reach
				if u.Reach == policy.ReachGuarded {
					guards = append(guards, guardSite(u))
				}
			}
			slices.Sort(guards)
			if code != tt.wantCode || !maps.Equal(got, tt.want) || !slices.Equal(guards, tt.guards) {
				t.Errorf("exit code = %d, reach = %v, guards = %q; want %d, %v, and %q\n%s", code, got, guards, tt.wantCode, tt.want, tt.guards, stderr)
			}
		})
	}
}

// TestStepPackage checks which package a path step's name is in.
func TestStepPackage(t *testing.T) {
	t.Parallel()

	known := map[string]bool{"example.com/m": true, "example.com/m/sub": true, "gopkg.in/yaml.v3": true}
	for name, want := range map[string]string{
		"example.com/m.F":                            "example.com/m",
		"(*example.com/m.T).M":                       "example.com/m",
		"example.com/m/sub.F[example.com/m.T]":       "example.com/m/sub",
		"example.com/m/sub.fips140.Enabled@s.go:3:5": "example.com/m/sub",
		"example.com/m/sub.func@s.go:9:2":            "example.com/m/sub",
		"gopkg.in/yaml.v3.Marshal":                   "gopkg.in/yaml.v3",
		"example.com/m/sub.init":                     "example.com/m/sub",
		"crypto/md5.Sum":                             "",
	} {
		if got := stepPackage(name, known); got != want {
			t.Errorf("stepPackage(%q) = %q, want %q", name, got, want)
		}
	}
}

// TestScan_feature checks each finding's feature: the owner's code that
// brings it in. That's the last step of a dependency use's path in the
// owner's code, the use's own caller in a scanned package, or the first
// step of a path that starts at a dependency's initialization. Text and
// Markdown count the failing uses by the feature's package.
func TestScan_feature(t *testing.T) {
	t.Parallel()

	dir := writeTree(t, map[string]string{
		"go.mod":             "module app\n\ngo 1.27.5\n\nrequire example.com/dep v0.1.0\n\nreplace example.com/dep => ./dep\n",
		"main.go":            "package main\n\nimport (\n\t\"app/internal/a\"\n\t\"app/internal/b\"\n)\n\nfunc main() {\n\ta.Run()\n\tb.Run()\n}\n",
		"internal/a/a.go":    "package a\n\nimport \"example.com/dep\"\n\nfunc Run() { helper() }\n\nfunc helper() { dep.MD5() }\n",
		"internal/b/b.go":    "package b\n\nimport (\n\t\"crypto/sha1\"\n\n\t_ \"example.com/dep/table\"\n)\n\nfunc Run() { sha1.Sum(nil) }\n",
		"dep/go.mod":         "module example.com/dep\n\ngo 1.27.5\n",
		"dep/dep.go":         "package dep\n\nimport \"crypto/md5\"\n\nfunc MD5() { md5.Sum(nil) }\n",
		"dep/table/table.go": "package table\n\nimport \"crypto/md5\"\n\nfunc init() { md5.Sum(nil) }\n",
	})
	r, code, stderr := scanJSON(t, slices.Concat([]string{"-C", dir, "--gofips140", "v1.26.0"}, validatedTarget)...)
	got := map[string]policy.Feature{}
	for _, u := range r.Uses {
		if isFinding(u.Class) && u.Feature != nil {
			got[u.Caller] = *u.Feature
		}
	}
	want := map[string]policy.Feature{
		"example.com/dep.MD5":        {Package: "app/internal/a", Name: "app/internal/a.helper"},
		"app/internal/b.Run":         {Package: "app/internal/b", Name: "app/internal/b.Run"},
		"example.com/dep/table.init": {Package: "example.com/dep/table", Name: "example.com/dep/table.init", Dependency: true},
	}
	if code != 1 || !maps.Equal(got, want) {
		t.Errorf("exit code = %d, features by caller = %+v; want 1 and %+v\n%+v\n%s", code, got, want, r.Uses, stderr)
	}

	for format, line := range map[string]string{
		"text":     "  app/internal/a: 1 use (outside-module 1)\n  app/internal/b: 1 use (outside-module 1)\n  example.com/dep/table, a dependency where the paths start: 1 use (outside-module 1)\n",
		"markdown": "| `app/internal/a` | 1 | 0 | 1 | 0 |\n| `app/internal/b` | 1 | 0 | 1 | 0 |\n| `example.com/dep/table` (dependency) | 1 | 0 | 1 | 0 |\n",
	} {
		var stdout, stderr bytes.Buffer
		if code := exitCode(run(slices.Concat([]string{"scan", "-C", dir, "--format", format, "--gofips140", "v1.26.0"}, validatedTarget), &stdout, &stderr), &stderr); code != 1 {
			t.Errorf("%s exit code = %d, want 1\n%s", format, code, stderr.String())
		}
		if !strings.Contains(stdout.String(), line) {
			t.Errorf("%s report has no lines %q\n%s", format, line, stdout.String())
		}
	}
}

// TestScan_featureExternalTest checks that with tests, a dependency finding
// that an external test package calls is attributed to the test, whose
// listed import path has a test variant's suffix.
func TestScan_featureExternalTest(t *testing.T) {
	t.Parallel()

	dir := depModule(t, map[string]string{
		"main_test.go": "package main_test\n\nimport (\n\t\"testing\"\n\n\t\"example.com/dep\"\n)\n\nfunc TestTested(t *testing.T) { dep.Tested() }\n",
	})
	r, _, stderr := scanJSON(t, slices.Concat([]string{"-C", dir, "--gofips140", "v1.26.0", "--include-tests"}, validatedTarget)...)
	i := slices.IndexFunc(r.Uses, func(u policy.Use) bool { return u.Function == "crypto/sha1.New" })
	if i < 0 {
		t.Fatalf("no SHA-1 use\n%+v\n%s", r.Uses, stderr)
	}
	want := policy.Feature{Package: "app_test", Name: "app_test.TestTested"}
	if f := r.Uses[i].Feature; f == nil || *f != want {
		t.Errorf("feature = %+v, want %+v\n%+v", f, want, r.Uses[i])
	}
}

// TestScan_implementationGuarded checks that a guarded implementation use
// wins over an unreachable one, so the guard is reported.
func TestScan_implementationGuarded(t *testing.T) {
	t.Parallel()

	dir := writeTree(t, map[string]string{
		"go.mod": "module app\n\ngo 1.27.5\n\nrequire github.com/cloudflare/circl v1.6.0\n\nreplace github.com/cloudflare/circl => ./circl\n",
		"main.go": "package main\n\nimport (\n\t\"crypto/fips140\"\n\n\t_ \"github.com/cloudflare/circl/a\"\n\t\"github.com/cloudflare/circl/z\"\n)\n\n" +
			"func main() {\n\tif !fips140.Enabled() {\n\t\tz.Legacy()\n\t}\n}\n",
		"circl/go.mod": "module github.com/cloudflare/circl\n\ngo 1.27.5\n",
		"circl/a/a.go": "package a\n\nfunc Unused() {}\n",
		"circl/z/z.go": "package z\n\nfunc Legacy() {}\n",
	})
	r, code, stderr := scanJSON(t, slices.Concat([]string{"-C", dir, "--gofips140", "v1.26.0"}, validatedTarget)...)
	var got []string
	for _, u := range r.Uses {
		if u.Rule == "circl" && u.Reach != "" {
			got = append(got, u.File+" "+u.Function+" "+u.Reach)
		}
	}
	// main's call is guarded too, as a scanned use.
	if want := []string{"main.go github.com/cloudflare/circl/z.Legacy guarded", "github.com/cloudflare/circl@v1.6.0/z/z.go github.com/cloudflare/circl/z.Legacy guarded"}; !slices.Equal(got, want) {
		t.Errorf("exit code %d, implementation uses = %q, want %q\n%s", code, got, want, stderr)
	}
}

// TestScan_dependencyInterface checks a dependency's type that implements
// hash.Hash, which main reaches through the type, and one that implements
// cipher.Stream, which nothing reaches. Each use is the method that
// computes, and its reachability is that method's.
func TestScan_dependencyInterface(t *testing.T) {
	t.Parallel()

	dir := depModule(t, map[string]string{
		"main.go": "package main\n\nimport (\n\t\"fmt\"\n\n\t\"example.com/dep\"\n)\n\nfunc main() { fmt.Println(new(dep.Digest)) }\n",
		"dep/dep.go": "package dep\n\ntype Digest struct{ n int }\n\n" +
			"func (d *Digest) Write(p []byte) (int, error) { d.n += len(p); return len(p), nil }\n" +
			"func (d *Digest) Sum(b []byte) []byte        { return append(b, byte(d.n)) }\n" +
			"func (d *Digest) Reset()                     { d.n = 0 }\n" +
			"func (d *Digest) Size() int                  { return 1 }\n" +
			"func (d *Digest) BlockSize() int             { return 1 }\n\n" +
			"type xor struct{}\n\nfunc (xor) XORKeyStream(dst, src []byte) { copy(dst, src) }\n",
		"main_test.go": "package main\n",
	})
	r, code, stderr := scanJSON(t, slices.Concat([]string{"-C", dir, "--gofips140", "v1.26.0"}, validatedTarget)...)
	if code != 1 {
		t.Errorf("exit code = %d, want 1\n%s", code, stderr)
	}
	type got struct{ Rule, Function, Caller, Reach, File string }
	var uses []got
	for _, u := range r.Uses {
		uses = append(uses, got{u.Rule, u.Function, u.Caller, u.Reach, u.File + ":" + strconv.Itoa(u.Line)})
	}
	want := []got{
		{"hash-implementation", "(*example.com/dep.Digest).Sum", "(*example.com/dep.Digest).Sum", policy.ReachYes, "example.com/dep@v0.1.0/dep.go:6"},
		{"cipher-implementation", "(example.com/dep.xor).XORKeyStream", "(example.com/dep.xor).XORKeyStream", policy.ReachNo, "example.com/dep@v0.1.0/dep.go:13"},
	}
	if !slices.Equal(uses, want) {
		t.Fatalf("uses = %+v\nwant %+v", uses, want)
	}
	wantPath := []policy.Step{
		{Name: "app.main", Kind: "function", Edge: "entry point", File: "main.go", Line: 9, Column: 6},
		{Name: "example.com/dep.Digest", Kind: "type", Edge: "uses type"},
		{Name: "(*example.com/dep.Digest).Sum", Kind: "function", Edge: "has method", File: "example.com/dep@v0.1.0/dep.go", Line: 6, Column: 18},
	}
	if !slices.Equal(r.Uses[0].Path, wantPath) {
		t.Errorf("path = %+v\nwant %+v", r.Uses[0].Path, wantPath)
	}
}

// TestScan_standardImplementation checks that a standard library package
// the patterns name, whose modes implement crypto/cipher's interfaces, has
// no implementation uses: its hashes and ciphers are the module's.
func TestScan_standardImplementation(t *testing.T) {
	t.Parallel()

	r, _, stderr := scanJSON(t, slices.Concat([]string{"-C", depModule(t, nil), "--gofips140", "v1.26.0"}, validatedTarget, []string{"./...", "crypto/cipher"})...)
	if !slices.Contains(r.Scope.Packages, "crypto/cipher") {
		t.Fatalf("scope packages = %q, want crypto/cipher\n%s", r.Scope.Packages, stderr)
	}
	for _, u := range r.Uses {
		if u.Rule == "hash-implementation" || u.Rule == "cipher-implementation" {
			t.Errorf("use %+v, want no implementation in the standard library", u)
		}
	}
}

// entryModule is a module app with a main package that calls dep.A, which
// uses SHA-1, and a package app/lib that other modules can import, whose
// exported API calls dep.B, which uses MD5. Both call dep.C, which uses
// SHA-256 behind a fips140.Enabled() guard and MD5 outside it. files adds
// or replaces files.
func entryModule(t *testing.T, files map[string]string) string {
	t.Helper()

	tree := map[string]string{
		"go.mod":          "module app\n\ngo 1.27.5\n\ngodebug fips140=on\n\nrequire example.com/dep v0.1.0\n\nreplace example.com/dep => ./dep\n",
		"main.go":         "package main\n\nimport \"example.com/dep\"\n\nfunc main() { dep.A(); dep.C() }\n",
		"lib/lib.go":      "package lib\n\nimport \"example.com/dep\"\n\nfunc Exported() { dep.B(); dep.C() }\n\nfunc unexported() { dep.D() }\n",
		"internal/x/x.go": "package x\n\nimport \"example.com/dep\"\n\nfunc Internal() { dep.D() }\n",
		"dep/go.mod":      "module example.com/dep\n\ngo 1.27.5\n",
		"dep/dep.go": "package dep\n\nimport (\n\t\"crypto/fips140\"\n\t\"crypto/md5\"\n\t\"crypto/sha1\"\n\t\"crypto/sha256\"\n)\n\n" +
			"func A() { sha1.Sum(nil) }\n\n" +
			"func B() { md5.Sum(nil) }\n\n" +
			"func C() {\n\tif fips140.Enabled() {\n\t\tsha256.Sum256(nil)\n\t\treturn\n\t}\n\tmd5.New()\n}\n\n" +
			"func D() { sha1.New() }\n",
	}
	maps.Copy(tree, files)
	return writeTree(t, tree)
}

// TestScan_entryAlternatives checks that in a module with both a main
// package and an exported API, a use that only main reaches gets main's
// settings, while one the API reaches gets none that an importer can
// change: cryptocustomrand, crypto/rand.Reader, and hash registrations. It
// holds for a dependency and for the module's own package that the API
// links. A use that nothing reaches gets none either. An expired waiver
// block gives one finding for each use, from the outcome that holds.
func TestScan_entryAlternatives(t *testing.T) {
	t.Parallel()

	const uses = "package %s\n\nimport (\n\t\"bytes\"\n\t\"crypto\"\n\t\"crypto/ed25519\"\n\t\"crypto/rand\"\n\t\"crypto/rsa\"\n\t_ \"crypto/sha256\"\n)\n\n" +
		"func FromMain() {\n\t_, _ = rsa.GenerateKey(bytes.NewReader(nil), 2048)\n\t_, _, _ = ed25519.GenerateKey(rand.Reader)\n\t_ = crypto.SHA256.New()\n}\n\n" +
		"func FromLib() {\n\t_, _ = rsa.GenerateKey(bytes.NewReader(nil), 2048)\n\t_, _, _ = ed25519.GenerateKey(rand.Reader)\n\t_ = crypto.SHA256.New()\n}\n\n" +
		"func FromNone() { _, _ = rsa.GenerateKey(bytes.NewReader(nil), 2048) }\n"
	dir := writeTree(t, map[string]string{
		"go.mod":  "module app\n\ngo 1.27.5\n\ngodebug fips140=on\n\nrequire example.com/dep v0.1.0\n\nreplace example.com/dep => ./dep\n",
		"main.go": "package main\n\nimport (\n\t\"app/internal/keys\"\n\t\"example.com/dep\"\n)\n\nfunc main() {\n\tdep.FromMain()\n\tkeys.FromMain()\n}\n",
		"lib/lib.go": "package lib\n\nimport (\n\t\"app/internal/keys\"\n\t\"example.com/dep\"\n)\n\n" +
			"func Exported() {\n\tdep.FromLib()\n\tkeys.FromLib()\n}\n",
		"internal/keys/keys.go": fmt.Sprintf(uses, "keys"),
		"dep/go.mod":            "module example.com/dep\n\ngo 1.27.5\n",
		"dep/dep.go":            fmt.Sprintf(uses, "dep"),
		"fipsy.hcl": "waiver \"old\" {\n  package  = \"example.com/dep\"\n  uses     = [\"crypto/rsa.GenerateKey\"]\n  category = \"legacy\"\n" +
			"  reason   = \"Old keys.\"\n  owner    = \"@team\"\n  expires  = \"2020-01-01\"\n}\n",
	})
	r, _, stderr := scanJSON(t, slices.Concat([]string{"-C", dir, "--gofips140", "v1.26.0", "--date", "2026-12-14"}, validatedTarget)...)
	type key struct{ caller, function string }
	got := map[key]string{}
	for _, u := range r.Uses {
		if u.Package == "example.com/dep" || u.Package == "app/internal/keys" {
			got[key{u.Caller, u.Function}] = u.Rule
		}
	}
	want := map[key]string{}
	for _, pkg := range []string{"example.com/dep", "app/internal/keys"} {
		maps.Copy(want, map[key]string{
			{pkg + ".FromMain", "crypto/rsa.GenerateKey"}:     "rsa-keygen-5581",
			{pkg + ".FromMain", "crypto/ed25519.GenerateKey"}: "ed25519-keygen-5581",
			{pkg + ".FromMain", "(crypto.Hash).New"}:          "hash-new-5581",
			{pkg + ".FromLib", "crypto/rsa.GenerateKey"}:      "rand-unknown",
			{pkg + ".FromLib", "crypto/ed25519.GenerateKey"}:  "unassessed",
			{pkg + ".FromLib", "(crypto.Hash).New"}:           "unassessed",
			{pkg + ".FromNone", "crypto/rsa.GenerateKey"}:     "rand-unknown",
		})
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("rules = %v\nwant %v\n%s", got, want, stderr)
	}
	var expired []int
	for _, w := range r.Waivers {
		if w.Rule == policy.RuleWaiverExpired {
			expired = append(expired, w.Line)
		}
	}
	if !slices.Equal(expired, []int{13, 19, 24}) {
		t.Errorf("expired waiver findings at lines %v, want 13, 19, and 24: one for each use", expired)
	}
}

// TestScan_entryAlternativesComment checks a //fipsy:waive comment on a line
// where only the programs' outcome has a use: an interface method that
// only their settings approve. Where only main reaches it, the comment
// waives the use. Where the exported API does, there's no use, so the
// comment is unused, unless another call on the line has a use either way.
func TestScan_entryAlternativesComment(t *testing.T) {
	t.Parallel()

	const keys = "package keys\n\nimport (\n\t\"bytes\"\n\t\"crypto/ecdh\"\n\t\"crypto/rand\"\n\t\"crypto/rsa\"\n)\n\n" +
		"func FromMain() {\n\tcurve := ecdh.P256()\n\t_, _ = curve.GenerateKey(rand.Reader) //fipsy:waive non-security A test key.\n}\n\n" +
		"func FromLib() {\n\tcurve := ecdh.P256()\n\t_, _ = curve.GenerateKey(rand.Reader) //fipsy:waive non-security A test key.\n}\n\n" +
		"func FromLibBoth() {\n\tcurve := ecdh.P256()\n\t_, _ = curve.GenerateKey(rand.Reader); _, _ = rsa.GenerateKey(bytes.NewReader(nil), 2048) //fipsy:waive non-security Test keys.\n}\n"
	dir := writeTree(t, map[string]string{
		"go.mod":                "module app\n\ngo 1.27.5\n\ngodebug fips140=on\n",
		"main.go":               "package main\n\nimport \"app/internal/keys\"\n\nfunc main() { keys.FromMain() }\n",
		"lib/lib.go":            "package lib\n\nimport \"app/internal/keys\"\n\nfunc Exported() {\n\tkeys.FromLib()\n\tkeys.FromLibBoth()\n}\n",
		"internal/keys/keys.go": keys,
	})
	r, _, stderr := scanJSON(t, slices.Concat([]string{"-C", dir, "--gofips140", "v1.26.0"}, validatedTarget)...)
	var waived []string
	for _, u := range r.Uses {
		if u.Function == "(crypto/ecdh.Curve).GenerateKey" && u.Waived != nil {
			waived = append(waived, u.Caller)
		}
	}
	if want := []string{"app/internal/keys.FromMain"}; !slices.Equal(waived, want) {
		t.Errorf("waived GenerateKey uses in %v, want %v\n%+v\n%s", waived, want, r.Uses, stderr)
	}
	var unused []int
	for _, w := range r.Waivers {
		if w.Rule == policy.RuleWaiverUnused {
			unused = append(unused, w.Line)
		}
	}
	if want := []int{17}; !slices.Equal(unused, want) {
		t.Errorf("waiver-unused at lines %v, want %v\n%+v", unused, want, r.Waivers)
	}
}

// TestScan_entryPoints checks the entry points that a module's structure
// gives, and the override: a dependency's use records which kinds of entry
// point reach it.
func TestScan_entryPoints(t *testing.T) {
	t.Parallel()

	type got struct {
		Function, Reach, Entry string
	}
	library := map[string]string{"main.go": "//go:build ignore\n\npackage main\n"}
	tests := []struct {
		name      string
		files     map[string]string
		args      []string
		wantCode  int
		wantKinds []string
		want      []got
	}{
		{
			// main reaches C only past its guard. From the exported API,
			// the importer chooses the mode, so C's MD5 is reachable.
			name: "both, by structure", wantCode: 1,
			wantKinds: []string{policy.EntryMain, policy.EntryExported},
			want: []got{
				{"crypto/sha1.Sum", policy.ReachYes, "main"},
				{"crypto/md5.Sum", policy.ReachYes, "exported"},
				{"crypto/md5.New", policy.ReachYes, "exported"},
				{"crypto/sha1.New", policy.ReachNo, ""},
			},
		},
		{
			name: "main only", args: []string{"--entry-points", "main"}, wantCode: 1,
			wantKinds: []string{policy.EntryMain},
			want: []got{
				{"crypto/sha1.Sum", policy.ReachYes, "main"},
				{"crypto/md5.Sum", policy.ReachNo, ""},
				{"crypto/md5.New", policy.ReachGuarded, "main"},
				{"crypto/sha1.New", policy.ReachNo, ""},
			},
		},
		{
			name: "main from the config", files: map[string]string{"fipsy.hcl": "policy {\n  entry_points = \"main\"\n}\n"}, wantCode: 1,
			wantKinds: []string{policy.EntryMain},
			want: []got{
				{"crypto/sha1.Sum", policy.ReachYes, "main"},
				{"crypto/md5.Sum", policy.ReachNo, ""},
				{"crypto/md5.New", policy.ReachGuarded, "main"},
				{"crypto/sha1.New", policy.ReachNo, ""},
			},
		},
		{
			name: "exported only", args: []string{"--entry-points", "exported"}, wantCode: 1,
			wantKinds: []string{policy.EntryExported},
			want: []got{
				{"crypto/sha1.Sum", policy.ReachNo, ""},
				{"crypto/md5.Sum", policy.ReachYes, "exported"},
				{"crypto/md5.New", policy.ReachYes, "exported"},
				{"crypto/sha1.New", policy.ReachNo, ""},
			},
		},
		{
			// No main package: the exported API is the entry point, and
			// there are no build settings to check.
			name: "library", files: library, wantCode: 1,
			wantKinds: []string{policy.EntryExported},
			want: []got{
				{"crypto/sha1.Sum", policy.ReachNo, ""},
				{"crypto/md5.Sum", policy.ReachYes, "exported"},
				{"crypto/md5.New", policy.ReachYes, "exported"},
				{"crypto/sha1.New", policy.ReachNo, ""},
			},
		},
		{
			// Only the internal package and main: nothing other modules
			// can import.
			name: "application", files: map[string]string{"lib/lib.go": "//go:build ignore\n\npackage lib\n"}, wantCode: 1,
			wantKinds: []string{policy.EntryMain},
			want: []got{
				{"crypto/sha1.Sum", policy.ReachYes, "main"},
				{"crypto/md5.Sum", policy.ReachNo, ""},
				{"crypto/md5.New", policy.ReachGuarded, "main"},
				{"crypto/sha1.New", policy.ReachNo, ""},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			dir := entryModule(t, tt.files)
			r, code, stderr := scanJSON(t, slices.Concat([]string{"-C", dir, "--gofips140", "v1.26.0"}, validatedTarget, tt.args)...)
			if code != tt.wantCode {
				t.Errorf("exit code = %d, want %d\n%s", code, tt.wantCode, stderr)
			}
			if !slices.Equal(r.Scope.EntryPoints, tt.wantKinds) {
				t.Errorf("scope entry points = %q, want %q", r.Scope.EntryPoints, tt.wantKinds)
			}
			wantExported := []string(nil)
			if slices.Contains(tt.wantKinds, policy.EntryExported) {
				wantExported = []string{"app/lib"}
			}
			if !slices.Equal(r.Scope.Exported, wantExported) {
				t.Errorf("scope exported = %q, want %q", r.Scope.Exported, wantExported)
			}
			var uses []got
			for _, u := range r.Uses {
				if strings.HasPrefix(u.Module, "example.com/dep@") && u.Class == policy.ClassOutsideModule {
					uses = append(uses, got{u.Function, u.Reach, strings.Join(u.EntryPoints, " ")})
				}
			}
			if !slices.Equal(uses, tt.want) {
				t.Errorf("dependency uses = %+v\nwant %+v", uses, tt.want)
			}
			if mains := len(r.Packages); (mains > 0) != slices.Contains(tt.wantKinds, policy.EntryMain) && tt.name != "exported only" {
				t.Errorf("%d main packages' build settings", mains)
			}
		})
	}
}

// TestScan_entryPath checks the path from the exported API, and the text
// report's entry points for a module with both kinds.
func TestScan_entryPath(t *testing.T) {
	t.Parallel()

	dir := entryModule(t, nil)
	r, _, stderr := scanJSON(t, slices.Concat([]string{"-C", dir, "--gofips140", "v1.26.0"}, validatedTarget)...)
	i := slices.IndexFunc(r.Uses, func(u policy.Use) bool { return u.Function == "crypto/md5.Sum" })
	if i < 0 {
		t.Fatalf("no MD5 use\n%s", stderr)
	}
	want := []policy.Step{
		{Name: "app/lib.Exported", Kind: "function", Edge: "entry point", File: "lib/lib.go", Line: 5, Column: 6},
		{Name: "example.com/dep.B", Kind: "function", Edge: "calls", File: "example.com/dep@v0.1.0/dep.go", Line: 12, Column: 6},
	}
	if got := r.Uses[i].Path; !slices.Equal(got, want) {
		t.Errorf("path = %+v\nwant %+v", got, want)
	}

	var stdout, stderrText bytes.Buffer
	args := slices.Concat([]string{"scan", "-C", dir, "--gofips140", "v1.26.0", "--format", "text"}, validatedTarget)
	if code := exitCode(run(args, &stdout, &stderrText), &stderrText); code != 1 {
		t.Fatalf("exit code = %d, want 1\n%s", code, stderrText.String())
	}
	for _, w := range []string{
		", entry points auto (main, exported)\n",
		"    Path: app/lib.Exported → example.com/dep.B\n    From entry points: exported\n",
		"the exported functions, variables, and types of 1 package that other modules can import",
		"From the exported API, fipsy follows both branches, because the importer chooses the mode.",
	} {
		if !strings.Contains(stdout.String(), w) {
			t.Errorf("text output lacks %q:\n%s", w, stdout.String())
		}
	}
}

// TestScan_libraryText checks a library's text report: no main package, so
// no build settings, and guards aren't folded.
func TestScan_libraryText(t *testing.T) {
	t.Parallel()

	dir := entryModule(t, map[string]string{"main.go": "//go:build ignore\n\npackage main\n"})
	var stdout, stderr bytes.Buffer
	args := slices.Concat([]string{"scan", "-C", dir, "--gofips140", "v1.26.0", "--format", "text"}, validatedTarget)
	if code := exitCode(run(args, &stdout, &stderr), &stderr); code != 1 {
		t.Fatalf("exit code = %d, want 1\n%s", code, stderr.String())
	}
	for _, w := range []string{
		"No main package, so no build settings: a library's importer chooses them.\n",
		"  Out: Build settings. No main package matches the patterns.",
		"  Out: FIPS 140-3 mode guards. A library's importer chooses whether it runs in FIPS 140-3 mode",
	} {
		if !strings.Contains(stdout.String(), w) {
			t.Errorf("text output lacks %q:\n%s", w, stdout.String())
		}
	}
}

// TestScan_noEntryPoints checks that a scan with nothing to start from, only
// an internal package, is an error rather than a clean result.
func TestScan_noEntryPoints(t *testing.T) {
	t.Parallel()

	dir := entryModule(t, map[string]string{
		"main.go":    "//go:build ignore\n\npackage main\n",
		"lib/lib.go": "//go:build ignore\n\npackage lib\n",
	})
	var stdout, stderr bytes.Buffer
	args := slices.Concat([]string{"scan", "-C", dir, "--gofips140", "v1.26.0"}, validatedTarget)
	if code := exitCode(run(args, &stdout, &stderr), &stderr); code != 2 || !strings.Contains(stderr.String(), "no main package, or package other modules can import, matches ./...") {
		t.Errorf("exit code = %d, stderr = %q; want 2 and no entry points", code, stderr.String())
	}
}

// TestScan_entryCustomRand checks that the exported API's importer can set
// cryptocustomrand=1: what the API links has an unknown random source, even
// when main links it and doesn't set it.
func TestScan_entryCustomRand(t *testing.T) {
	t.Parallel()

	files := map[string]string{
		"main.go": "package main\n\nimport \"app/lib\"\n\nfunc main() { lib.Exported() }\n",
		"lib/lib.go": "package lib\n\nimport (\n\t\"bytes\"\n\t\"crypto/rsa\"\n)\n\n" +
			"func Exported() { _, _ = rsa.GenerateKey(bytes.NewReader(nil), 2048) }\n",
	}
	for _, tt := range []struct {
		args []string
		want bool
	}{
		{want: true},
		{args: []string{"--entry-points", "main"}, want: false},
	} {
		dir := entryModule(t, files)
		r, _, stderr := scanJSON(t, slices.Concat([]string{"-C", dir, "--gofips140", "v1.26.0"}, validatedTarget, tt.args)...)
		got := slices.ContainsFunc(r.Uses, func(u policy.Use) bool { return u.Package == "app/lib" && u.Rule == "rand-unknown" })
		if got != tt.want {
			t.Errorf("%q: rand-unknown in app/lib = %t, want %t\n%+v\n%s", tt.args, got, tt.want, r.Uses, stderr)
		}
	}
}

// throughModule is a module app whose main calls a fake
// github.com/ProtonMail/go-crypto, which calls example.com/dep and a fake
// github.com/cloudflare/circl, which calls dep too. main calls one of dep's
// functions itself. hcl, if set, is fipsy.hcl.
func throughModule(t *testing.T, hcl string) string {
	t.Helper()

	files := map[string]string{
		"go.mod": "module app\n\ngo 1.27.5\n\nrequire (\n\tgithub.com/ProtonMail/go-crypto v1.0.0\n\tgithub.com/cloudflare/circl v1.6.0\n\texample.com/dep v0.1.0\n)\n\n" +
			"replace (\n\tgithub.com/ProtonMail/go-crypto => ./proton\n\tgithub.com/cloudflare/circl => ./circl\n\texample.com/dep => ./dep\n)\n",
		"main.go":       "package main\n\nimport (\n\t\"example.com/dep\"\n\t\"github.com/ProtonMail/go-crypto/openpgp\"\n)\n\nfunc main() {\n\topenpgp.Encrypt(nil)\n\tdep.Direct()\n}\n",
		"proton/go.mod": "module github.com/ProtonMail/go-crypto\n\ngo 1.27.5\n\nrequire (\n\tgithub.com/cloudflare/circl v1.6.0\n\texample.com/dep v0.1.0\n)\n",
		"proton/openpgp/openpgp.go": "package openpgp\n\nimport (\n\t\"example.com/dep\"\n\t\"github.com/cloudflare/circl/dh/x25519\"\n)\n\n" +
			"func Encrypt(key []byte) {\n\tdep.OnlyThrough(key)\n\tdep.Both()\n\tdep.Linked()\n\tx25519.Clamp()\n}\n",
		"circl/go.mod": "module github.com/cloudflare/circl\n\ngo 1.27.5\n\nrequire example.com/dep v0.1.0\n",
		"circl/dh/x25519/key.go": "package x25519\n\nimport \"example.com/dep\"\n\nfunc Clamp() { dep.OnlyCircl() }\n\n" +
			"// The package's initialization runs whenever the program links it,\n// which only ProtonMail does.\nfunc init() { setup() }\n\nfunc setup() {}\n",
		"dep/go.mod": "module example.com/dep\n\ngo 1.27.5\n",
		"dep/dep.go": "package dep\n\nimport (\n\t\"crypto/des\"\n\t\"crypto/hmac\"\n\t\"crypto/md5\"\n\t\"crypto/rc4\"\n\t\"crypto/sha1\"\n\t\"crypto/sha256\"\n\t_ \"unsafe\" // for go:linkname\n)\n\n" +
			"// OnlyThrough is reachable only through ProtonMail.\nfunc OnlyThrough(key []byte) {\n\tmd5.Sum(nil)\n\thmac.New(sha256.New, key)\n}\n\n" +
			"// Both is reachable through ProtonMail and from Direct.\nfunc Both() { sha1.Sum(nil) }\n\n" +
			"func Direct() { Both() }\n\n" +
			"// OnlyCircl is reachable only through circl, which only ProtonMail reaches.\nfunc OnlyCircl() { _, _ = des.NewCipher(nil) }\n\n" +
			"// Linked is reachable through ProtonMail and from code fipsy can't follow.\nfunc Linked() { _, _ = rc4.NewCipher(nil) }\n\n" +
			"//go:linkname linkedEntry\nfunc linkedEntry() { Linked() }\n",
	}
	if hcl != "" {
		files["fipsy.hcl"] = hcl
	}
	return writeTree(t, files)
}

// throughRules gives each use as its rule and the rule of the use it fails
// with, if any.
func throughRules(r scanReport) []string {
	var out []string
	for _, u := range r.Uses {
		s := u.Rule
		if u.Through != nil {
			s += " through " + u.Through.Rule
		}
		out = append(out, s)
	}
	return out
}

// TestScan_through checks that a dependency's uses that main reaches only
// through a third-party cryptography module fail with that module's use:
// one only ProtonMail reaches, one only circl reaches, where only
// ProtonMail reaches circl, and circl's own use. A use main reaches
// directly too, or that code fipsy can't follow reaches, fails on its own.
func TestScan_through(t *testing.T) {
	t.Parallel()

	dir := throughModule(t, "")
	r, code, stderr := scanJSON(t, slices.Concat([]string{"-C", dir, "--gofips140", "v1.26.0"}, validatedTarget)...)
	if code != 1 {
		t.Errorf("exit code = %d, want 1\n%s", code, stderr)
	}
	// main's own call to ProtonMail is a use too, and fails as a scanned
	// package's does.
	want := []string{
		"protonmail-go-crypto",
		"md5 through protonmail-go-crypto",
		"hmac-unknown through protonmail-go-crypto",
		"sha256-5581",
		"sha1",
		"des through protonmail-go-crypto",
		// Code fipsy can't follow reaches it too.
		"rc4",
		"protonmail-go-crypto",
		"circl through protonmail-go-crypto",
	}
	if got := throughRules(r); !slices.Equal(got, want) {
		t.Errorf("uses = %q, want %q", got, want)
	}
	var failing []string
	for _, u := range r.failingUses() {
		failing = append(failing, u.Rule)
	}
	if want := []string{"protonmail-go-crypto", "sha1", "rc4", "protonmail-go-crypto"}; !slices.Equal(failing, want) {
		t.Errorf("failing = %q, want %q", failing, want)
	}
	for _, u := range r.Uses {
		if u.Through != nil && (u.Through.Function != "github.com/ProtonMail/go-crypto/openpgp.Encrypt" || u.Through.File != "github.com/ProtonMail/go-crypto@v1.0.0/openpgp/openpgp.go") {
			t.Errorf("%s through = %+v", u.Rule, u.Through)
		}
	}
	for _, c := range r.Summary {
		if want := map[string]int{policy.ClassOutsideModule: 3, policy.ClassUnknown: 1}[c.Class]; c.Through != want {
			t.Errorf("summary %s through = %d, want %d", c.Class, c.Through, want)
		}
	}

	format := func(f string) string {
		var stdout, stderr bytes.Buffer
		_ = run(slices.Concat([]string{"scan", "-C", dir, "--gofips140", "v1.26.0", "--format", f}, validatedTarget), &stdout, &stderr)
		return stdout.String()
	}
	text := format("text")
	for _, want := range []string{
		"Only through this implementation: 4 more failing uses, listed below, which fail with it.",
		"  github.com/ProtonMail/go-crypto@v1.0.0 => ./proton, through protonmail-go-crypto at github.com/ProtonMail/go-crypto@v1.0.0/openpgp/openpgp.go:",
		"OUTSIDE-MODULE md5: crypto/md5.Sum\n",
		"7 outside-module (3 through an implementation), 1 unknown (1 through an implementation)",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("text lacks %q:\n%s", want, text)
		}
	}
	md := format("markdown")
	for _, want := range []string{
		"Only through this implementation: 4 more failing uses, under [Uses through an implementation](#uses-through-an-implementation).",
		"### Uses through an implementation\n\nA dependency's uses",
		"| `outside-module` | `md5` | `crypto/md5.Sum` |",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown lacks %q:\n%s", want, md)
		}
	}
	sarif := format("sarif")
	if !strings.Contains(sarif, "The entry points reach 4 more failing uses only through this implementation") || strings.Contains(sarif, `"ruleId": "md5"`) {
		t.Errorf("sarif: want the module's result to count the 4 and no md5 result:\n%s", sarif)
	}
}

// TestScan_throughWaived checks that a waived implementation's use marks
// nothing: a block matches some of its code, which needn't be the code a
// use is reached through, so each use fails on its own unless another
// implementation that fails covers it, as circl does des. A use waived on
// its own keeps its waiver.
func TestScan_throughWaived(t *testing.T) {
	t.Parallel()

	hcl := "waiver \"pgp\" {\n  uses     = [\"github.com/ProtonMail/go-crypto/openpgp.Encrypt\"]\n  category = \"legacy\"\n  reason   = \"Encrypts to old keys.\"\n  owner    = \"@team\"\n}\n\n" +
		"waiver \"md5\" {\n  uses     = [\"crypto/md5.Sum\"]\n  category = \"legacy\"\n  reason   = \"Checksums.\"\n  owner    = \"@team\"\n}\n"
	r, code, stderr := scanJSON(t, slices.Concat([]string{"-C", throughModule(t, hcl), "--gofips140", "v1.26.0"}, validatedTarget)...)
	if code != 1 {
		t.Errorf("exit code = %d, want 1\n%s", code, stderr)
	}
	want := []string{"protonmail-go-crypto", "md5", "hmac-unknown", "sha256-5581", "sha1", "des through circl", "rc4", "protonmail-go-crypto", "circl"}
	if got := throughRules(r); !slices.Equal(got, want) {
		t.Errorf("uses = %q, want %q\n%s", got, want, stderr)
	}
	var failing []string
	for _, u := range r.failingUses() {
		failing = append(failing, u.Rule)
	}
	if want := []string{"hmac-unknown", "sha1", "rc4", "circl"}; !slices.Equal(failing, want) {
		t.Errorf("failing = %q, want %q", failing, want)
	}
	for _, u := range r.Uses {
		if u.Rule == "md5" && u.Waived == nil {
			t.Errorf("md5 isn't waived")
		}
	}
}

// TestScan_throughNotFailOn checks that when the module's use isn't in
// fail_on, the uses only it reaches fail on their own.
func TestScan_throughNotFailOn(t *testing.T) {
	t.Parallel()

	r, _, stderr := scanJSON(t, slices.Concat([]string{"-C", throughModule(t, ""), "--gofips140", "v1.26.0", "--fail-on", "unknown"}, validatedTarget)...)
	for _, u := range r.Uses {
		if u.Through != nil {
			t.Errorf("%s through = %+v, want none\n%s", u.Rule, u.Through, stderr)
		}
	}
	var failing []string
	for _, u := range r.failingUses() {
		failing = append(failing, u.Rule)
	}
	if want := []string{"hmac-unknown"}; !slices.Equal(failing, want) {
		t.Errorf("failing = %q, want %q", failing, want)
	}
}

// TestScan_throughOuter checks that a use reachable only through two
// modules, where one module's code is reachable only through the other,
// fails with the outer one's use, even when the inner one comes first.
func TestScan_throughOuter(t *testing.T) {
	t.Parallel()

	dir := writeTree(t, map[string]string{
		"go.mod": "module app\n\ngo 1.27.5\n\nrequire (\n\tgithub.com/ProtonMail/go-crypto v1.0.0\n\tgithub.com/cloudflare/circl v1.6.0\n\texample.com/dep v0.1.0\n)\n\n" +
			"replace (\n\tgithub.com/ProtonMail/go-crypto => ./proton\n\tgithub.com/cloudflare/circl => ./circl\n\texample.com/dep => ./dep\n)\n",
		"main.go":                   "package main\n\nimport \"github.com/cloudflare/circl/kem\"\n\nfunc main() { kem.Encapsulate() }\n",
		"circl/go.mod":              "module github.com/cloudflare/circl\n\ngo 1.27.5\n\nrequire github.com/ProtonMail/go-crypto v1.0.0\n",
		"circl/kem/kem.go":          "package kem\n\nimport \"github.com/ProtonMail/go-crypto/openpgp\"\n\nfunc Encapsulate() { openpgp.Encrypt() }\n",
		"proton/go.mod":             "module github.com/ProtonMail/go-crypto\n\ngo 1.27.5\n\nrequire example.com/dep v0.1.0\n",
		"proton/openpgp/openpgp.go": "package openpgp\n\nimport \"example.com/dep\"\n\nfunc Encrypt() { dep.Sum() }\n",
		"dep/go.mod":                "module example.com/dep\n\ngo 1.27.5\n",
		"dep/dep.go":                "package dep\n\nimport \"crypto/md5\"\n\nfunc Sum() { md5.Sum(nil) }\n",
	})
	r, _, stderr := scanJSON(t, slices.Concat([]string{"-C", dir, "--gofips140", "v1.26.0"}, validatedTarget)...)
	want := []string{"circl", "md5 through circl", "protonmail-go-crypto through circl", "circl"}
	if got := throughRules(r); !slices.Equal(got, want) {
		t.Errorf("uses = %q, want %q\n%s", got, want, stderr)
	}
}

// TestScan_throughOtherCode checks that an implementation's use, which
// stands for all its code, isn't through another implementation when main
// reaches some of that code another way, on a longer path, even when the
// other implementation's use is waived.
func TestScan_throughOtherCode(t *testing.T) {
	t.Parallel()

	dir := writeTree(t, map[string]string{
		"go.mod": "module app\n\ngo 1.27.5\n\nrequire (\n\tgithub.com/ProtonMail/go-crypto v1.0.0\n\tgithub.com/cloudflare/circl v1.6.0\n)\n\n" +
			"replace (\n\tgithub.com/ProtonMail/go-crypto => ./proton\n\tgithub.com/cloudflare/circl => ./circl\n)\n",
		"main.go": "package main\n\nimport (\n\t\"github.com/ProtonMail/go-crypto/openpgp\"\n\t\"github.com/cloudflare/circl/kem\"\n)\n\n" +
			"func main() {\n\topenpgp.Encrypt()\n\ta()\n}\n\nfunc a() { b() }\n\nfunc b() { kem.Encapsulate() }\n",
		"proton/go.mod":             "module github.com/ProtonMail/go-crypto\n\ngo 1.27.5\n\nrequire github.com/cloudflare/circl v1.6.0\n",
		"proton/openpgp/openpgp.go": "package openpgp\n\nimport \"github.com/cloudflare/circl/dh/x25519\"\n\nfunc Encrypt() { x25519.Clamp() }\n",
		"circl/go.mod":              "module github.com/cloudflare/circl\n\ngo 1.27.5\n",
		"circl/dh/x25519/key.go":    "package x25519\n\nfunc Clamp() {}\n",
		"circl/kem/kem.go":          "package kem\n\nfunc Encapsulate() {}\n",
		"fipsy.hcl":                 "waiver \"pgp\" {\n  package  = \"github.com/ProtonMail/go-crypto/openpgp\"\n  category = \"legacy\"\n  reason   = \"Encrypts to old keys.\"\n  owner    = \"@team\"\n}\n",
	})
	r, code, stderr := scanJSON(t, slices.Concat([]string{"-C", dir, "--gofips140", "v1.26.0"}, validatedTarget)...)
	if code != 1 {
		t.Errorf("exit code = %d, want 1\n%s", code, stderr)
	}
	// circl's use is at Clamp, nearest main through ProtonMail, but main
	// reaches kem without it.
	n := 0
	for _, u := range r.Uses {
		if u.Rule != "circl" || u.Reach == "" {
			continue
		}
		n++
		if u.Function != "github.com/cloudflare/circl/dh/x25519.Clamp" || u.Through != nil {
			t.Errorf("circl use = %s through %+v, want Clamp and not through", u.Function, u.Through)
		}
	}
	if n != 1 {
		t.Errorf("%d circl dependency uses, want 1", n)
	}
}

// TestScan_throughRoot checks that an implementation rule for a path
// prefix covers the package at its root: golang.org/x/crypto/openpgp's own
// code, not only the packages below it.
func TestScan_throughRoot(t *testing.T) {
	t.Parallel()

	dir := writeTree(t, map[string]string{
		"go.mod":                 "module app\n\ngo 1.27.5\n\nrequire (\n\tgolang.org/x/crypto v0.59.0\n\texample.com/dep v0.1.0\n)\n\nreplace (\n\tgolang.org/x/crypto => ./xcrypto\n\texample.com/dep => ./dep\n)\n",
		"main.go":                "package main\n\nimport \"golang.org/x/crypto/openpgp\"\n\nfunc main() { openpgp.Encrypt() }\n",
		"xcrypto/go.mod":         "module golang.org/x/crypto\n\ngo 1.27.5\n\nrequire example.com/dep v0.1.0\n",
		"xcrypto/openpgp/pgp.go": "package openpgp\n\nimport \"example.com/dep\"\n\nfunc Encrypt() { dep.Sum() }\n",
		"dep/go.mod":             "module example.com/dep\n\ngo 1.27.5\n",
		"dep/dep.go":             "package dep\n\nimport \"crypto/md5\"\n\nfunc Sum() { md5.Sum(nil) }\n",
	})
	r, _, stderr := scanJSON(t, slices.Concat([]string{"-C", dir, "--gofips140", "v1.26.0"}, validatedTarget)...)
	want := []string{"x-openpgp", "md5 through x-openpgp", "x-openpgp"}
	if got := throughRules(r); !slices.Equal(got, want) {
		t.Errorf("uses = %q, want %q\n%s", got, want, stderr)
	}
}

// TestScan_throughInit checks that a use in the initialization of a
// package that only an implementation imports, whose path starts there,
// is through it, while the same use in a package main imports too isn't.
func TestScan_throughInit(t *testing.T) {
	t.Parallel()

	dir := writeTree(t, map[string]string{
		"go.mod": "module app\n\ngo 1.27.5\n\nrequire (\n\tgithub.com/ProtonMail/go-crypto v1.0.0\n\texample.com/dep v0.1.0\n)\n\n" +
			"replace (\n\tgithub.com/ProtonMail/go-crypto => ./proton\n\texample.com/dep => ./dep\n)\n",
		"main.go":                   "package main\n\nimport (\n\t_ \"example.com/dep/both\"\n\t\"github.com/ProtonMail/go-crypto/openpgp\"\n)\n\nfunc main() { openpgp.Encrypt() }\n",
		"proton/go.mod":             "module github.com/ProtonMail/go-crypto\n\ngo 1.27.5\n\nrequire example.com/dep v0.1.0\n",
		"proton/openpgp/openpgp.go": "package openpgp\n\nimport (\n\t_ \"example.com/dep/both\"\n\t_ \"example.com/dep/only\"\n)\n\nfunc Encrypt() {}\n",
		"dep/go.mod":                "module example.com/dep\n\ngo 1.27.5\n",
		"dep/only/only.go":          "package only\n\nimport \"crypto/md5\"\n\nfunc init() { md5.Sum(nil) }\n",
		"dep/both/both.go":          "package both\n\nimport \"crypto/sha1\"\n\nfunc init() { sha1.Sum(nil) }\n",
	})
	r, _, stderr := scanJSON(t, slices.Concat([]string{"-C", dir, "--gofips140", "v1.26.0"}, validatedTarget)...)
	want := []string{"protonmail-go-crypto", "sha1", "md5 through protonmail-go-crypto", "protonmail-go-crypto"}
	if got := throughRules(r); !slices.Equal(got, want) {
		t.Errorf("uses = %q, want %q\n%s", got, want, stderr)
	}
}

// TestScan_throughShapes checks programs where a use runs without an
// implementation's code: through its variable, a narrow waiver of it, the
// initialization of a package only it imports, and a guarded path
// elsewhere. main calls example.com/wrap, which calls ProtonMail.
func TestScan_throughShapes(t *testing.T) {
	t.Parallel()

	const (
		mod = "module app\n\ngo 1.27.5\n\nrequire (\n\tgithub.com/ProtonMail/go-crypto v1.0.0\n\texample.com/dep v0.1.0\n\texample.com/wrap v0.1.0\n)\n\n" +
			"replace (\n\tgithub.com/ProtonMail/go-crypto => ./proton\n\texample.com/dep => ./dep\n\texample.com/wrap => ./wrap\n)\n"
		wrapMod  = "module example.com/wrap\n\ngo 1.27.5\n\nrequire github.com/ProtonMail/go-crypto v1.0.0\n"
		protoMod = "module github.com/ProtonMail/go-crypto\n\ngo 1.27.5\n\nrequire example.com/dep v0.1.0\n"
		sum      = "package dep\n\nimport \"crypto/md5\"\n\nfunc Sum() { md5.Sum(nil) }\n"
		encrypt  = "waiver \"pgp\" {\n  uses     = [\"github.com/ProtonMail/go-crypto/openpgp.Encrypt\"]\n  category = \"legacy\"\n  reason   = \"Encrypt only.\"\n  owner    = \"@team\"\n}\n"
	)
	tests := []struct {
		name  string
		files map[string]string
		want  []string
	}{
		{
			// Calling the variable runs no ProtonMail code.
			name: "variable",
			files: map[string]string{
				"wrap/wrap.go":              "package wrap\n\nimport \"github.com/ProtonMail/go-crypto/openpgp\"\n\nfunc Run() {\n\topenpgp.Encrypt()\n\topenpgp.Hasher()\n}\n",
				"proton/openpgp/openpgp.go": "package openpgp\n\nimport \"example.com/dep\"\n\nfunc Encrypt() {}\n\nvar Hasher = dep.Sum\n",
				"dep/dep.go":                sum,
			},
			// wrap's call to Encrypt is a use too.
			want: []string{"md5", "protonmail-go-crypto", "protonmail-go-crypto"},
		},
		{
			name: "variable of another package, waived package",
			files: map[string]string{
				"wrap/wrap.go":              "package wrap\n\nimport (\n\t\"github.com/ProtonMail/go-crypto/openpgp\"\n\t\"github.com/ProtonMail/go-crypto/openpgp/b\"\n)\n\nfunc Run() {\n\topenpgp.Encrypt()\n\tb.Hasher()\n}\n",
				"proton/openpgp/openpgp.go": "package openpgp\n\nfunc Encrypt() {}\n",
				"proton/openpgp/b/b.go":     "package b\n\nimport \"example.com/dep\"\n\nvar Hasher = dep.Sum\n",
				"dep/dep.go":                sum,
				"fipsy.hcl":                 "waiver \"pgp\" {\n  package  = \"github.com/ProtonMail/go-crypto/openpgp\"\n  category = \"legacy\"\n  reason   = \"openpgp only.\"\n  owner    = \"@team\"\n}\n",
			},
			want: []string{"md5", "protonmail-go-crypto"},
		},
		{
			name: "initialization, waived function",
			files: map[string]string{
				"wrap/wrap.go":              "package wrap\n\nimport \"github.com/ProtonMail/go-crypto/openpgp\"\n\nfunc Run() { openpgp.Encrypt() }\n",
				"proton/openpgp/openpgp.go": "package openpgp\n\nimport _ \"example.com/dep/reg\"\n\nfunc Encrypt() {}\n",
				"dep/reg/reg.go":            "package reg\n\nimport \"crypto/md5\"\n\nfunc init() { md5.Sum(nil) }\n",
				"fipsy.hcl":                 encrypt,
			},
			want: []string{"md5"},
		},
		{
			// Outside ProtonMail, only code a guard skips calls Sum.
			name: "guarded elsewhere",
			files: map[string]string{
				"main.go":                   "package main\n\nimport (\n\t\"crypto/fips140\"\n\n\t\"example.com/dep\"\n\t\"example.com/wrap\"\n)\n\nfunc main() {\n\twrap.Run()\n\tif !fips140.Enabled() {\n\t\tdep.Sum()\n\t}\n}\n",
				"wrap/wrap.go":              "package wrap\n\nimport \"github.com/ProtonMail/go-crypto/openpgp\"\n\nfunc Run() { openpgp.Encrypt() }\n",
				"proton/openpgp/openpgp.go": "package openpgp\n\nimport \"example.com/dep\"\n\nfunc Encrypt() { dep.Sum() }\n",
				"dep/dep.go":                sum,
			},
			want: []string{"protonmail-go-crypto", "protonmail-go-crypto"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			files := map[string]string{
				"go.mod":        mod,
				"main.go":       "package main\n\nimport \"example.com/wrap\"\n\nfunc main() { wrap.Run() }\n",
				"wrap/go.mod":   wrapMod,
				"proton/go.mod": protoMod,
				"dep/go.mod":    "module example.com/dep\n\ngo 1.27.5\n",
			}
			maps.Copy(files, tt.files)
			r, code, stderr := scanJSON(t, slices.Concat([]string{"-C", writeTree(t, files), "--gofips140", "v1.26.0"}, validatedTarget)...)
			if code != 1 {
				t.Errorf("exit code = %d, want 1\n%s", code, stderr)
			}
			var failing []string
			for _, u := range r.failingUses() {
				failing = append(failing, u.Rule)
			}
			if !slices.Equal(failing, tt.want) {
				t.Errorf("failing = %q, want %q\nuses = %q\n%s", failing, tt.want, throughRules(r), stderr)
			}
		})
	}
}
