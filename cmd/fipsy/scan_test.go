package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/YakDriver/fipsy/internal/config"
	"github.com/YakDriver/fipsy/internal/policy"
)

var scanFixture = filepath.Join("testdata", "scan")

// validatedTarget pins the target to a validated platform, so results don't
// depend on the host. A later --goos or --goarch overrides it.
var validatedTarget = []string{"--goos", "linux", "--goarch", "amd64"}

func TestScan(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		args     []string
		wantCode int
		// want maps each package to its rule:level findings, in order.
		want         map[string][]string
		wantSnapshot string
	}{
		{
			name:     "GOFIPS140 off",
			args:     []string{"--gofips140", "off"},
			wantCode: 1,
			want: map[string][]string{
				"scan/off":   {"gofips140-unset:fail", "fips-mode-off:fail", "custom-rand:warn"},
				"scan/plain": {"gofips140-unset:fail", "fips-mode-off:fail", "custom-rand:warn"},
			},
		},
		{
			name:     "v1.26.0",
			args:     []string{"--gofips140", "v1.26.0"},
			wantCode: 1,
			want: map[string][]string{
				"scan/off":   {"fips-mode-off:fail", "custom-rand:warn"},
				"scan/plain": {"custom-rand:warn"},
			},
			wantSnapshot: "v1.26.0-cd900eea",
		},
		{
			name:     "v1.26.0, one package",
			args:     []string{"--gofips140", "v1.26.0", "./plain"},
			wantCode: 0,
			want: map[string][]string{
				"scan/plain": {"custom-rand:warn"},
			},
			wantSnapshot: "v1.26.0-cd900eea",
		},
		{
			name:     "latest",
			args:     []string{"--gofips140", "latest", "./plain"},
			wantCode: 1,
			want: map[string][]string{
				"scan/plain": {"gofips140-latest:fail", "custom-rand:warn"},
			},
			wantSnapshot: "latest",
		},
		{
			name:     "untested platform",
			args:     []string{"--gofips140", "v1.26.0", "--goos", "linux", "--goarch", "riscv64", "./plain"},
			wantCode: 1,
			want: map[string][]string{
				"scan/plain": {"custom-rand:warn", "platform:fail"},
			},
			wantSnapshot: "v1.26.0-cd900eea",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			args := slices.Concat([]string{"scan", "-C", scanFixture}, validatedTarget, tt.args)
			var stdout, stderr bytes.Buffer
			if code := exitCode(run(args, &stdout, &stderr), &stderr); code != tt.wantCode {
				t.Errorf("exit code = %d, want %d\nstderr: %s", code, tt.wantCode, stderr.String())
			}
			var r scanReport
			if err := json.Unmarshal(stdout.Bytes(), &r); err != nil {
				t.Fatalf("stdout isn't JSON: %v\n%s", err, stdout.String())
			}
			got := map[string][]string{}
			for _, p := range r.Packages {
				got[p.Package] = []string{}
				for _, f := range p.Findings {
					got[p.Package] = append(got[p.Package], f.Rule+":"+f.Level)
				}
			}
			if len(got) != len(tt.want) {
				t.Errorf("packages = %v, want %v", got, tt.want)
			}
			for pkg, want := range tt.want {
				if !slices.Equal(got[pkg], want) {
					t.Errorf("%s findings = %q, want %q", pkg, got[pkg], want)
				}
			}
			if r.Target.GOFIPS140 != tt.wantSnapshot {
				t.Errorf("target GOFIPS140 = %q, want %q", r.Target.GOFIPS140, tt.wantSnapshot)
			}
		})
	}
}

// TestScan_emsOff checks that a //go:debug fips140ems=0, which lets TLS 1.2
// skip Extended Master Secret in FIPS 140-3 mode, fails the build checks.
func TestScan_emsOff(t *testing.T) {
	t.Parallel()

	dir := writeTree(t, map[string]string{
		"go.mod":  "module app\n\ngo 1.27.5\n\ngodebug fips140=on\n",
		"main.go": "//go:debug fips140ems=0\npackage main\n\nfunc main() {}\n",
	})
	r, code, stderr := scanJSON(t, slices.Concat([]string{"-C", dir, "--gofips140", "v1.26.0"}, validatedTarget)...)
	if code != 1 {
		t.Errorf("exit code = %d, want 1\n%s", code, stderr)
	}
	var got []string
	for _, p := range r.Packages {
		for _, f := range p.Findings {
			got = append(got, f.Rule+":"+f.Level)
		}
	}
	if !slices.Equal(got, []string{"tls-ems-off:fail"}) {
		t.Errorf("findings = %q, want [tls-ems-off:fail]", got)
	}
}

// TestScan_sources checks where each declared setting comes from. The test
// file's //go:debug directive must not appear: it affects only test binaries.
func TestScan_sources(t *testing.T) {
	t.Parallel()

	var stdout, stderr bytes.Buffer
	if err := run([]string{"scan", "-C", scanFixture, "--gofips140", "v1.26.0", "./off"}, &stdout, &stderr); err == nil {
		t.Fatal("run succeeded, want findings")
	}
	var r scanReport
	if err := json.Unmarshal(stdout.Bytes(), &r); err != nil {
		t.Fatalf("stdout isn't JSON: %v", err)
	}
	if len(r.Packages) != 1 {
		t.Fatalf("packages = %+v, want scan/off", r.Packages)
	}
	p := r.Packages[0]
	want := []goDebugLine{
		{Key: "cryptocustomrand", Value: "1", File: "go.mod", Line: 6},
		{Key: "fips140", Value: "off", File: "off/main.go", Line: 3},
	}
	if !slices.Equal(p.GoDebug, want) {
		t.Errorf("godebug = %+v, want %+v", p.GoDebug, want)
	}
	if p.DefaultGODEBUG != "cryptocustomrand=1,fips140=off" {
		t.Errorf("DefaultGODEBUG = %q", p.DefaultGODEBUG)
	}
}

func TestScan_certified(t *testing.T) {
	t.Parallel()

	var stdout, stderr bytes.Buffer
	args := slices.Concat([]string{"scan", "-C", scanFixture, "--gofips140", "certified"}, validatedTarget, []string{"./plain"})
	if code := exitCode(run(args, &stdout, &stderr), &stderr); code != 0 {
		t.Fatalf("exit code = %d\n%s", code, stderr.String())
	}
	var r scanReport
	if err := json.Unmarshal(stdout.Bytes(), &r); err != nil {
		t.Fatalf("stdout isn't JSON: %v", err)
	}
	// Which snapshot "certified" selects depends on the Go toolchain.
	if want := thisFipsy(); !reflect.DeepEqual(r.Fipsy, want) {
		t.Errorf("fipsy = %+v, want %+v", r.Fipsy, want)
	}
	if r.Module == nil || r.Target.GOFIPS140 != r.Module.Snapshot {
		t.Errorf("certified resolved to %q, module %+v; want a known snapshot", r.Target.GOFIPS140, r.Module)
	}
}

func TestScan_text(t *testing.T) {
	t.Parallel()

	var stdout, stderr bytes.Buffer
	if err := run([]string{"scan", "-C", scanFixture, "--gofips140", "v1.26.0", "--date", "2026-12-14", "--format", "text", "./..."}, &stdout, &stderr); err == nil {
		t.Fatal("run succeeded, want findings")
	}
	if want := thisFipsy().String() + "\nInputs: ./..., config none, date 2026-12-14\nSubject: "; !strings.HasPrefix(stdout.String(), want) {
		t.Errorf("text output doesn't start with %q:\n%s", want, stdout.String())
	}
	for _, want := range []string{
		"GOFIPS140=v1.26.0-cd900eea",
		"scan/off: DefaultGODEBUG=cryptocustomrand=1,fips140=off",
		"  fips140=off at off/main.go:3",
		"  FAIL fips-mode-off (declared): ",
		"scan/plain: DefaultGODEBUG=cryptocustomrand=1,fips140=on",
		"Uses by class: 0 not-allowed, 1 outside-module, 1 unknown, 0 unassessed, 1 approved\nUses (evidence: referenced, and reachable for a dependency's use that an entry point reaches):\n  lib/lib.go:13:13: OUTSIDE-MODULE md5: crypto/md5.Sum: MD5: ",
		"  lib/lib.go:18:9: UNKNOWN hash-unknown: (crypto.Hash).New with h: ",
		"Approved uses by function, with positions and argument traces in the JSON report:\n  crypto/sha256.Sum256: 1 use\n",
		"Note: GOFIPS140 can't be declared in source.",
	} {
		if !strings.Contains(stdout.String(), want) {
			t.Errorf("text output lacks %q:\n%s", want, stdout.String())
		}
	}
}

func TestScan_errors(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		args       []string
		wantStderr string
	}{
		{name: "no main packages", args: []string{"scan", "-C", scanFixture, "--entry-points", "main", "./lib"}, wantStderr: "no main packages match ./lib, so main can't be an entry point"},
		{name: "no importable packages", args: []string{"scan", "-C", scanFixture, "--entry-points", "both", "./plain"}, wantStderr: "no package that other modules can import matches ./plain"},
		{name: "unknown entry points", args: []string{"scan", "-C", scanFixture, "--entry-points", "init", "./plain"}, wantStderr: `--entry-points: "init" isn't a choice of entry points`},
		{name: "unknown GOFIPS140", args: []string{"scan", "-C", scanFixture, "--gofips140", "v9.9.9", "./plain"}, wantStderr: "GOFIPS140"},
		{name: "no such package", args: []string{"scan", "-C", scanFixture, "./nope"}, wantStderr: "go list"},
		{name: "pattern is not a flag", args: []string{"scan", "-C", scanFixture, "--", "-toolexec=x"}, wantStderr: "go list"},
		{name: "bad date", args: []string{"scan", "-C", scanFixture, "--date", "2026-13-01", "./plain"}, wantStderr: `--date "2026-13-01" isn't a date`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var stdout, stderr bytes.Buffer
			if code := exitCode(run(tt.args, &stdout, &stderr), &stderr); code != 2 {
				t.Errorf("exit code = %d, want 2", code)
			}
			if !strings.Contains(stderr.String(), tt.wantStderr) {
				t.Errorf("stderr = %q, want it to contain %q", stderr.String(), tt.wantStderr)
			}
		})
	}
}

func TestGoModGoDebug(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		gomod string
		want  []goDebugLine
	}{
		{
			name:  "one line",
			gomod: "module m\n\ngo 1.27.5\n\ngodebug fips140=on\n",
			want:  []goDebugLine{{Key: "fips140", Value: "on", Line: 5}},
		},
		{
			name:  "block with comments",
			gomod: "module m\n\ngodebug (\n\t// a comment\n\tfips140=off // why\n\tcryptocustomrand=1\n)\n\nrequire example.com/x v1.0.0\n",
			want:  []goDebugLine{{Key: "fips140", Value: "off", Line: 5}, {Key: "cryptocustomrand", Value: "1", Line: 6}},
		},
		{
			name:  "block entries outside a block don't count",
			gomod: "module m\n\nrequire (\n\texample.com/x v1.0.0\n)\n\nfips140=off\n",
			want:  nil,
		},
		{
			name:  "commented-out godebug",
			gomod: "module m\n\n// godebug fips140=off\n",
			want:  nil,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			gomod := filepath.Join(t.TempDir(), "go.mod")
			if err := os.WriteFile(gomod, []byte(tt.gomod), 0o600); err != nil {
				t.Fatal(err)
			}
			got, err := goModGoDebug(gomod)
			if err != nil {
				t.Fatal(err)
			}
			for i := range tt.want {
				tt.want[i].File = gomod
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("goModGoDebug = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestFileGoDebug(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		src     string
		want    []goDebugLine
		wantErr string
	}{
		{
			name: "directives before the package clause",
			src: `// Copyright notice.

//go:debug fips140=off
//go:debug	cryptocustomrand=1
//go:debugging
//go:build linux

package main

//go:debug after=package
`,
			want: []goDebugLine{
				{Key: "fips140", Value: "off", File: "main.go", Line: 3},
				{Key: "cryptocustomrand", Value: "1", File: "main.go", Line: 4},
			},
		},
		{
			// The go command splits at the first space, so it applies this.
			name: "suffix after go:debug",
			src:  "//go:debugx fips140=off\npackage main\n",
			want: []goDebugLine{{Key: "fips140", Value: "off", File: "main.go", Line: 1}},
		},
		{
			name:    "missing key=value",
			src:     "//go:debug\npackage main\n",
			wantErr: "main.go:1: invalid //go:debug: missing key=value",
		},
		{
			name:    "no equals sign",
			src:     "// doc\n//go:debug fips140\npackage main\n",
			wantErr: "main.go:2: invalid //go:debug: missing key=value",
		},
		{
			name:    "comma in value",
			src:     "//go:debug fips140=off,tlsmlkem=0\npackage main\n",
			wantErr: "value \"off,tlsmlkem=0\" contains a space or comma",
		},
		{
			name:    "space around equals",
			src:     "//go:debug fips140 = off\npackage main\n",
			wantErr: "key \"fips140 \" contains a space or comma",
		},
		{
			name: "package clause text in a block comment",
			src: `/*
Example:

package main
*/

//go:debug fips140=off
package main
`,
			want: []goDebugLine{{Key: "fips140", Value: "off", File: "main.go", Line: 7}},
		},
		{
			name: "physical line despite a //line directive",
			src:  "//line generated.go:100\n//go:debug fips140=off\npackage main\n",
			want: []goDebugLine{{Key: "fips140", Value: "off", File: "main.go", Line: 2}},
		},
		{
			name: "directive text in a block comment",
			src: `/*
//go:debug fips140=off
*/
package main
`,
			want: nil,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, err := fileGoDebug([]byte(tt.src), "main.go")
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("fileGoDebug error = %v, want it to contain %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("fileGoDebug = %+v, want %+v", got, tt.want)
			}
		})
	}
}

// writeTree writes files, keyed by slash-separated path, under a new
// temporary directory and returns it.
func writeTree(t *testing.T, files map[string]string) string {
	t.Helper()

	dir := t.TempDir()
	for name, data := range files {
		path := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// scanJSON runs fipsy scan and decodes its report.
func scanJSON(t *testing.T, args ...string) (scanReport, int, string) {
	t.Helper()

	var stdout, stderr bytes.Buffer
	code := exitCode(run(slices.Concat([]string{"scan"}, args), &stdout, &stderr), &stderr)
	var r scanReport
	if code != 2 {
		if err := json.Unmarshal(stdout.Bytes(), &r); err != nil {
			t.Fatalf("stdout isn't JSON: %v\n%s", err, stdout.String())
		}
	}
	return r, code, stderr.String()
}

// TestScan_subject checks the subject in a git checkout, clean and then
// with an untracked file, and in a directory that isn't one, and that it
// hashes go.mod and go.sum and gives a dependency module its go.sum hash.
func TestScan_subject(t *testing.T) {
	t.Parallel()

	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("no git:", err)
	}
	files := map[string]string{
		"go.mod":  "module app\n\ngo 1.27.5\n",
		"go.sum":  "example.com/m v1.0.0 h1:abc=\nexample.com/m v1.0.0/go.mod h1:def=\n",
		"main.go": "package main\n\nfunc main() {}\n",
	}
	plain := writeTree(t, files)
	repo := writeTree(t, files)
	git := func(args ...string) string {
		t.Helper()

		cmd := exec.Command("git", slices.Concat([]string{"-C", repo, "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"}, args)...)
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("git %v: %v", args, err)
		}
		return strings.TrimSpace(string(out))
	}
	git("init", "-q")
	git("add", ".")
	git("commit", "-q", "-m", "init")
	rev := git("rev-parse", "HEAD")

	subject := func(dir string) scanSubject {
		t.Helper()

		r, code, stderr := scanJSON(t, slices.Concat([]string{"-C", dir, "--gofips140", "v1.26.0"}, validatedTarget)...)
		if code == 2 {
			t.Fatalf("exit code 2\n%s", stderr)
		}
		return r.Subject
	}
	clean := subject(repo)
	if clean.VCS != "git" || clean.Revision != rev || clean.Modified || clean.Time == "" {
		t.Errorf("clean checkout: subject = %+v, want git %s, unmodified, with a time", clean, rev)
	}
	var paths []string
	for _, f := range clean.Files {
		paths = append(paths, f.Path)
	}
	if !slices.Equal(paths, []string{"go.mod", "go.sum"}) {
		t.Errorf("files = %+v, want go.mod and go.sum", clean.Files)
	}
	if err := os.WriteFile(filepath.Join(repo, "new.txt"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if s := subject(repo); !s.Modified || s.Revision != rev {
		t.Errorf("untracked file: subject = %+v, want modified at %s", s, rev)
	}
	if s := subject(plain); s.VCS != "" || s.Revision != "" || len(s.Files) != 2 {
		t.Errorf("not a checkout: subject = %+v, want no VCS and two files", s)
	}
}

// TestScan_subjectGoFlags checks the subject's files with GOFLAGS: with
// -modfile and a relative -C directory, they're the modfile and its .sum,
// named relative to the scanned directory; with -overlay, a replaced
// go.sum is hashed and read from its replacement.
func TestScan_subjectGoFlags(t *testing.T) {
	const sum = "example.com/m v1.0.0 h1:disk=\n"
	const overlaid = "example.com/m v1.0.0 h1:overlay=\n"
	tests := []struct {
		name    string
		goflags string
		want    map[string]string
	}{
		{name: "modfile", goflags: "-modfile=alt.mod", want: map[string]string{"alt.mod": "module app\n\ngo 1.27.5\n", "alt.sum": sum}},
		{name: "overlay", goflags: "-overlay=o.json", want: map[string]string{"go.mod": "module app\n\ngo 1.27.5\n", "go.sum": overlaid}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := writeTree(t, map[string]string{
				"go.mod":      "module app\n\ngo 1.27.5\n",
				"go.sum":      sum,
				"alt.mod":     "module app\n\ngo 1.27.5\n",
				"alt.sum":     sum,
				"overlay.sum": overlaid,
				"main.go":     "package main\n\nfunc main() {}\n",
			})
			o, err := json.Marshal(map[string]map[string]string{"Replace": {"go.sum": "overlay.sum"}})
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "o.json"), o, 0o600); err != nil {
				t.Fatal(err)
			}
			wd, err := os.Getwd()
			if err != nil {
				t.Fatal(err)
			}
			rel, err := filepath.Rel(wd, dir)
			if err != nil {
				t.Fatal(err)
			}
			t.Setenv("GOFLAGS", tt.goflags)

			r, code, stderr := scanJSON(t, slices.Concat([]string{"-C", rel, "--gofips140", "v1.26.0"}, validatedTarget)...)
			if code == 2 {
				t.Fatalf("exit code 2\n%s", stderr)
			}
			got := map[string]string{}
			for _, f := range r.Subject.Files {
				got[f.Path] = f.SHA256
			}
			want := map[string]string{}
			for path, data := range tt.want {
				h := sha256.Sum256([]byte(data))
				want[path] = hex.EncodeToString(h[:])
			}
			if !maps.Equal(got, want) {
				t.Errorf("files = %v, want %v", got, want)
			}
		})
	}
}

// TestGitSubject_noGit checks that without git on PATH, the subject says
// its revision is unknown rather than that the directory isn't a checkout.
func TestGitSubject_noGit(t *testing.T) {
	t.Setenv("PATH", t.TempDir())

	s := gitSubject(t.TempDir(), scanSubject{})
	if s.VCS != "" || s.VCSError == "" || !strings.HasPrefix(s.String(), "revision unknown: ") {
		t.Errorf("subject = %+v, %q; want no VCS, a VCS error, and an unknown revision", s, s)
	}
}

// TestGitSubject_gitFails checks that when git fails in a way that doesn't
// say the directory isn't a checkout, here on a broken global config, the
// subject says its revision is unknown.
func TestGitSubject_gitFails(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("no git:", err)
	}
	bad := filepath.Join(t.TempDir(), "gitconfig")
	if err := os.WriteFile(bad, []byte("[broken\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GIT_CONFIG_GLOBAL", bad)

	if s := gitSubject(t.TempDir(), scanSubject{}); s.VCSError == "" || s.VCS != "" {
		t.Errorf("subject = %+v, want a VCS error and no VCS", s)
	}
}

// TestSubjectFiles checks that a go.sum entry that isn't an h1: hash
// doesn't replace one that is, and that an overlay entry for a file's
// path through a symlinked directory doesn't apply to it: the go command
// matches overlay paths lexically, and that one the overlay deletes isn't
// listed.
func TestSubjectFiles(t *testing.T) {
	t.Parallel()

	dir := writeTree(t, map[string]string{
		"go.sum":      "example.com/m v1.0.0 h1:good=\nexample.com/m v1.0.0 h2:other=\n",
		"plain.sum":   "example.com/m v1.0.0 h1:good=\n",
		"overlay.sum": "example.com/m v1.0.0 h1:overlay=\n",
	})
	alias := filepath.Join(t.TempDir(), "alias")
	if err := os.Symlink(dir, alias); err != nil {
		t.Skip("no symlinks:", err)
	}
	key := [2]string{"example.com/m", "v1.0.0"}
	_, sums, err := subjectFiles(dir, []string{filepath.Join(dir, "go.sum")}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := sums[key]; got != "h1:good=" {
		t.Errorf("hash = %q, want h1:good=", got)
	}
	o, err := json.Marshal(map[string]map[string]string{"Replace": {filepath.Join(alias, "plain.sum"): "overlay.sum"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "o.json"), o, 0o600); err != nil {
		t.Fatal(err)
	}
	overlay, err := readOverlay(dir, []string{"-overlay=o.json"})
	if err != nil {
		t.Fatal(err)
	}
	if _, sums, err = subjectFiles(dir, []string{filepath.Join(dir, "plain.sum")}, overlay); err != nil {
		t.Fatal(err)
	}
	if got := sums[key]; got != "h1:good=" {
		t.Errorf("with an overlay entry through a symlink: hash = %q, want h1:good=", got)
	}
	// An overlay that deletes a file leaves it out.
	o, err = json.Marshal(map[string]map[string]string{"Replace": {"plain.sum": ""}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "o.json"), o, 0o600); err != nil {
		t.Fatal(err)
	}
	if overlay, err = readOverlay(dir, []string{"-overlay=o.json"}); err != nil {
		t.Fatal(err)
	}
	files, _, err := subjectFiles(dir, []string{filepath.Join(dir, "plain.sum")}, overlay)
	if err != nil || len(files) != 0 {
		t.Errorf("with plain.sum deleted: files = %+v, err = %v; want none", files, err)
	}
}

// TestModuleSums checks which hash each dependency module gets: its own,
// a version replacement's, and none for a directory replacement or a
// module go.sum doesn't list.
func TestModuleSums(t *testing.T) {
	t.Parallel()

	listing := []listedPackage{
		{ImportPath: "app", Module: &listedModule{Path: "app", Main: true}},
		{ImportPath: "a/x", Module: &listedModule{Path: "a", Version: "v1.0.0"}},
		{ImportPath: "b/x", Module: &listedModule{Path: "b", Version: "v1.0.0", Replace: &listedModule{Path: "c", Version: "v2.0.0"}}},
		{ImportPath: "d/x", Module: &listedModule{Path: "d", Version: "v0.0.0", Replace: &listedModule{Path: "./d"}}},
		{ImportPath: "e/x", Module: &listedModule{Path: "e", Version: "v1.0.0"}},
	}
	sums := map[[2]string]string{{"a", "v1.0.0"}: "h1:a", {"b", "v1.0.0"}: "h1:b", {"c", "v2.0.0"}: "h1:c"}
	got := moduleSums([]string{"a@v1.0.0", "b@v1.0.0 => c@v2.0.0", "d@v0.0.0 => ./d", "e@v1.0.0"}, listing, sums)
	want := []moduleSum{{"a@v1.0.0", "h1:a"}, {"b@v1.0.0 => c@v2.0.0", "h1:c"}, {"d@v0.0.0 => ./d", ""}, {"e@v1.0.0", ""}}
	if !slices.Equal(got, want) {
		t.Errorf("moduleSums = %+v, want %+v", got, want)
	}
}

// TestScan_workspace checks that in workspace mode the go.work godebug lines
// are reported and the module's go.mod lines, which the go command ignores,
// aren't.
func TestScan_workspace(t *testing.T) {
	t.Parallel()

	dir := writeTree(t, map[string]string{
		"go.work":   "go 1.27.5\n\nuse ./m\n\ngodebug fips140=off\n",
		"m/go.mod":  "module m\n\ngo 1.27.5\n\ngodebug fips140=on\n",
		"m/main.go": "package main\n\nfunc main() {}\n",
	})
	r, code, stderr := scanJSON(t, "-C", filepath.Join(dir, "m"), "--gofips140", "v1.26.0")
	if code != 1 {
		t.Fatalf("exit code = %d, want 1\n%s", code, stderr)
	}
	p := r.Packages[0]
	// go.work is above the scanned module, and its path is relative to the
	// scanned directory, so the report doesn't depend on the checkout.
	want := []goDebugLine{{Key: "fips140", Value: "off", File: "../go.work", Line: 5}}
	if !slices.Equal(p.GoDebug, want) || p.DefaultGODEBUG != "fips140=off" {
		t.Errorf("godebug = %+v, DefaultGODEBUG = %q; want %+v and fips140=off", p.GoDebug, p.DefaultGODEBUG, want)
	}
	// The inputs name the workspace the same way, so a repeat can use it.
	if r.Inputs.GOWORK != "../go.work" {
		t.Errorf("inputs GOWORK = %q, want ../go.work", r.Inputs.GOWORK)
	}
}

// TestScan_cgo checks that a //go:debug directive in a file importing "C"
// counts. go list reports such files as CgoFiles, not GoFiles.
func TestScan_cgo(t *testing.T) {
	t.Parallel()

	dir := writeTree(t, map[string]string{
		"go.mod":  "module c\n\ngo 1.27.5\n",
		"main.go": "package main\n\nfunc main() {}\n",
		"cgo.go":  "//go:debug fips140=off\npackage main\n\nimport \"C\"\n",
	})
	r, code, stderr := scanJSON(t, "-C", dir, "--gofips140", "v1.26.0")
	if code == 2 {
		t.Fatalf("exit code 2\n%s", stderr)
	}
	if r.Target.CGOEnabled != "1" {
		t.Skip("cgo is disabled, so the go command ignores cgo.go")
	}
	p := r.Packages[0]
	want := []goDebugLine{{Key: "fips140", Value: "off", File: "cgo.go", Line: 1}}
	if !slices.Equal(p.GoDebug, want) {
		t.Errorf("godebug = %+v, want %+v", p.GoDebug, want)
	}
}

// TestScan_offline checks that scan won't download a toolchain: a module
// that needs a newer Go fails instead.
func TestScan_offline(t *testing.T) {
	t.Parallel()

	dir := writeTree(t, map[string]string{
		"go.mod":  "module n\n\ngo 1.99.0\n",
		"main.go": "package main\n\nfunc main() {}\n",
	})
	_, code, stderr := scanJSON(t, "-C", dir)
	if code != 2 || !strings.Contains(stderr, "GOTOOLCHAIN=local") {
		t.Errorf("exit code = %d, stderr = %q; want 2 and a GOTOOLCHAIN=local error", code, stderr)
	}
}

func TestGoEnvOverrides(t *testing.T) {
	t.Parallel()

	env := goEnvOverrides{"GOFIPS140": "v1.26.0", "GOOS": ""}.environ()
	for _, want := range []string{"GOPROXY=off", "GONOPROXY=none", "GOSUMDB=off", "GOTOOLCHAIN=local", "GOFIPS140=v1.26.0"} {
		if n := slices.Index(env, want); n < 0 {
			t.Errorf("environ lacks %s", want)
		}
	}
	for _, kv := range env {
		k, _, _ := strings.Cut(kv, "=")
		if n := slices.IndexFunc(env, func(o string) bool { return strings.HasPrefix(o, k+"=") }); env[n] != kv {
			t.Errorf("environ has %s more than once", k)
		}
	}
}

// TestScan_offlinePrivate checks that a module matching GOPRIVATE isn't
// fetched directly, which GOPROXY=off alone allows.
//
// Not parallel: t.Setenv sets GOPRIVATE, GOFLAGS, and an empty GOMODCACHE
// for the go command that scan runs.
func TestScan_offlinePrivate(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"go.mod":  "module p\n\ngo 1.27.5\n\nrequire example.com/private/never v1.0.0\n",
		"main.go": "package main\n\nimport _ \"example.com/private/never\"\n\nfunc main() {}\n",
	})
	t.Setenv("GOPRIVATE", "example.com/private")
	t.Setenv("GOFLAGS", "-mod=mod")
	t.Setenv("GOMODCACHE", t.TempDir())

	_, code, stderr := scanJSON(t, "-C", dir)
	if code != 2 || !strings.Contains(stderr, "module lookup disabled by GOPROXY=off") {
		t.Errorf("exit code = %d, stderr = %q; want 2 and a lookup-disabled error", code, stderr)
	}
}

// TestScan_invalidGoDebug checks that scan fails on //go:debug directives
// that go list accepts but go build rejects, instead of reporting settings the
// build doesn't apply.
func TestScan_invalidGoDebug(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		files      map[string]string
		wantStderr string
	}{
		{
			name:       "unknown setting",
			files:      map[string]string{"main.go": "//go:debug nosuchkey=1\npackage main\n\nfunc main() {}\n"},
			wantStderr: `main.go:1: invalid //go:debug: unknown setting "nosuchkey"`,
		},
		{
			name: "repeated key",
			files: map[string]string{
				"a.go": "//go:debug fips140=off\npackage main\n\nfunc main() {}\n",
				"b.go": "//go:debug fips140=on\npackage main\n",
			},
			wantStderr: `b.go:1: invalid //go:debug: repeated key "fips140"`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			tt.files["go.mod"] = "module i\n\ngo 1.27.5\n"
			_, code, stderr := scanJSON(t, slices.Concat([]string{"-C", writeTree(t, tt.files), "--gofips140", "v1.26.0"}, validatedTarget)...)
			if code != 2 || !strings.Contains(stderr, tt.wantStderr) {
				t.Errorf("exit code = %d, stderr = %q; want 2 and %q", code, stderr, tt.wantStderr)
			}
		})
	}
}

// TestScan_defaultGoDebug checks that default=goVERSION, which go list leaves
// out of DefaultGODEBUG, isn't reported as unknown.
func TestScan_defaultGoDebug(t *testing.T) {
	t.Parallel()

	dir := writeTree(t, map[string]string{
		"go.mod":  "module d\n\ngo 1.27.5\n",
		"main.go": "//go:debug default=go1.26\npackage main\n\nfunc main() {}\n",
	})
	r, code, stderr := scanJSON(t, slices.Concat([]string{"-C", dir, "--gofips140", "v1.26.0"}, validatedTarget)...)
	if code == 2 {
		t.Fatalf("exit code 2\n%s", stderr)
	}
	want := []goDebugLine{{Key: "default", Value: "go1.26", File: "main.go", Line: 1}}
	if !slices.Equal(r.Packages[0].GoDebug, want) {
		t.Errorf("godebug = %+v, want %+v", r.Packages[0].GoDebug, want)
	}
}

// TestScan_modfile checks that with -modfile in GOFLAGS, the godebug lines
// come from the file the go command reads, not go.mod, including with
// quoted flags.
//
// Not parallel: t.Setenv sets GOFLAGS for the go command that scan runs.
func TestScan_modfile(t *testing.T) {
	tests := []struct {
		name, goflags, modfile string
		// abs puts the scanned directory before the modfile in GOFLAGS.
		abs         bool
		wantGOFLAGS []string
	}{
		{name: "plain", goflags: "-modfile=alt.mod", modfile: "alt.mod", wantGOFLAGS: []string{"-modfile=alt.mod"}},
		{name: "quoted modfile with a space", goflags: "'-modfile=alt file.mod'", modfile: "alt file.mod", wantGOFLAGS: []string{"-modfile=alt file.mod"}},
		{name: "another quoted flag", goflags: `-modfile=alt.mod "-ldflags=-s -w"`, modfile: "alt.mod", wantGOFLAGS: []string{"-modfile=alt.mod", "-ldflags=-s -w"}},
		// The report doesn't depend on where the tree is.
		{name: "absolute modfile", goflags: "-modfile=", modfile: "alt.mod", abs: true, wantGOFLAGS: []string{"-modfile=alt.mod"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := writeTree(t, map[string]string{
				"go.mod":   "module d\n\ngo 1.27.5\n\ngodebug fips140=on\n",
				tt.modfile: "module d\n\ngo 1.27.5\n\ngodebug fips140=off\n",
				"main.go":  "package main\n\nimport \"crypto/md5\"\n\nfunc main() { md5.Sum(nil) }\n",
			})
			goflags := tt.goflags
			if tt.abs {
				goflags += filepath.Join(dir, tt.modfile)
			}
			t.Setenv("GOFLAGS", goflags)

			r, code, stderr := scanJSON(t, slices.Concat([]string{"-C", dir, "--gofips140", "v1.26.0"}, validatedTarget)...)
			if code != 1 {
				t.Fatalf("exit code = %d, want 1\n%s", code, stderr)
			}
			p := r.Packages[0]
			want := []goDebugLine{{Key: "fips140", Value: "off", File: tt.modfile, Line: 5}}
			if !slices.Equal(p.GoDebug, want) || p.DefaultGODEBUG != "fips140=off" {
				t.Errorf("godebug = %+v, DefaultGODEBUG = %q; want %+v and fips140=off", p.GoDebug, p.DefaultGODEBUG, want)
			}
			if len(r.Uses) != 1 || r.Uses[0].Rule != "md5" {
				t.Errorf("uses = %+v, want the md5 use", r.Uses)
			}
			if !slices.Equal(r.Inputs.GOFLAGS, tt.wantGOFLAGS) {
				t.Errorf("inputs GOFLAGS = %q, want %q", r.Inputs.GOFLAGS, tt.wantGOFLAGS)
			}
		})
	}
}

func TestGoFlagsPaths(t *testing.T) {
	t.Parallel()

	root := filepath.Join(string(filepath.Separator)+"src", "m")
	got := goFlagsPaths(root, []string{
		"-modfile=" + filepath.Join(root, "alt.mod"),
		"--overlay=" + filepath.Join(root, "o", "overlay.json"),
		"-modfile=" + filepath.Join(string(filepath.Separator)+"elsewhere", "x.mod"),
		"-modfile=rel.mod",
		"-mod=mod",
	})
	want := []string{"-modfile=alt.mod", "--overlay=o/overlay.json", "-modfile=" + filepath.Join(string(filepath.Separator)+"elsewhere", "x.mod"), "-modfile=rel.mod", "-mod=mod"}
	if !slices.Equal(got, want) {
		t.Errorf("goFlagsPaths = %q, want %q", got, want)
	}
	if got := goFlagsPaths(root, nil); got == nil || len(got) != 0 {
		t.Errorf("goFlagsPaths(nil) = %#v, want empty and not nil", got)
	}
}

func TestSplitQuoted(t *testing.T) {
	t.Parallel()

	tests := []struct {
		in      string
		want    []string
		wantErr bool
	}{
		{in: "", want: nil},
		{in: "  -mod=mod\t-trimpath ", want: []string{"-mod=mod", "-trimpath"}},
		{in: `'-ldflags=-s -w' "-gcflags=all=-N -l"`, want: []string{"-ldflags=-s -w", "-gcflags=all=-N -l"}},
		{in: `-tags=a'b`, want: []string{"-tags=a'b"}},
		{in: `'-ldflags=-X "a=b c"'`, want: []string{`-ldflags=-X "a=b c"`}},
		{in: `'-ldflags=-s`, wantErr: true},
		// A quote inside an unquoted field is literal, so both kinds can be
		// in one, and joinQuoted leaves it unquoted.
		{in: `-ldflags=-X'a'"b"`, want: []string{`-ldflags=-X'a'"b"`}},
		{in: `"'lead" ''`, want: []string{"'lead", ""}},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			t.Parallel()

			got, err := splitQuoted(tt.in)
			if (err != nil) != tt.wantErr || !slices.Equal(got, tt.want) {
				t.Fatalf("splitQuoted(%q) = %q, %v; want %q, error %t", tt.in, got, err, tt.want, tt.wantErr)
			}
			if tt.wantErr {
				return
			}
			// Joining and splitting again gives the same flags.
			joined, err := joinQuoted(got)
			if err != nil {
				t.Fatal(err)
			}
			if again, err := splitQuoted(joined); err != nil || !slices.Equal(again, got) {
				t.Errorf("round trip through %q = %q, %v; want %q", joined, again, err, got)
			}
		})
	}
	if _, err := joinQuoted([]string{`-ldflags=-X 'a' "b"`}); err == nil {
		t.Error("joinQuoted accepted a flag with both quotes")
	}
}

// TestScan_registerHash checks that crypto.RegisterHash in scanned code is
// unknown: it changes what crypto.Hash.New returns for the whole program.
func TestScan_registerHash(t *testing.T) {
	t.Parallel()

	dir := writeTree(t, map[string]string{
		"go.mod":  "module h\n\ngo 1.27.5\n",
		"main.go": "package main\n\nimport (\n\t\"crypto\"\n\t\"hash\"\n\t\"hash/crc32\"\n)\n\nfunc main() {\n\tcrypto.RegisterHash(crypto.SHA256, func() hash.Hash { return crc32.NewIEEE() })\n\tcrypto.SHA256.New()\n}\n",
	})
	r, code, stderr := scanJSON(t, slices.Concat([]string{"-C", dir, "--gofips140", "v1.26.0"}, validatedTarget)...)
	// No rule covers crypto.SHA256.New, so it's unassessed.
	if code != 1 || len(r.Uses) != 2 || r.Uses[0].Rule != "register-hash" || r.Uses[0].Class != "unknown" || r.Uses[1].Class != "unassessed" {
		t.Errorf("exit code = %d, uses = %+v; want 1, a register-hash use, and an unassessed one\n%s", code, r.Uses, stderr)
	}
}

// TestScan_archFeature checks that the target records the architecture
// feature level, which selects files by tags such as amd64.v3.
func TestScan_archFeature(t *testing.T) {
	t.Parallel()

	r, _, stderr := scanJSON(t, slices.Concat([]string{"-C", scanFixture, "--gofips140", "v1.26.0"}, validatedTarget, []string{"./plain"})...)
	if r.Target.ArchFeatureVar != "GOAMD64" || r.Target.ArchFeature == "" {
		t.Errorf("target = %+v, want GOAMD64 and its level\n%s", r.Target, stderr)
	}
	r, _, stderr = scanJSON(t, slices.Concat([]string{"-C", scanFixture, "--gofips140", "v1.26.0", "--goos", "linux", "--goarch", "s390x"}, []string{"./plain"})...)
	if r.Target.ArchFeatureVar != "" || r.Target.ArchFeature != "" {
		t.Errorf("s390x target = %+v, want no architecture feature\n%s", r.Target, stderr)
	}
}

// TestScan_verifiedWaiver checks the verified category: a comment and a
// block waive an unknown HMAC, whose key fipsy can't see, the comment the
// approved SHA-256 on its line too, and the summary counts them as
// verified. Neither can waive an outside-module use: the
// comment's and the block's uses stay unwaived, with a waiver-invalid
// finding at the comment and at each of the block's uses, one that a
// comment waives too. Nor can either waive a not-allowed use.
func TestScan_verifiedWaiver(t *testing.T) {
	t.Parallel()

	const mainGo = "package main\n\nimport (\n\t\"crypto/hmac\"\n\t\"crypto/md5\"\n\t\"crypto/rand\"\n\t\"crypto/rsa\"\n\t\"crypto/sha1\"\n\t\"crypto/sha256\"\n\t\"os\"\n)\n\n" +
		"func main() {\n" +
		"\tkey := []byte(os.Getenv(\"K\"))\n" +
		"\t_ = hmac.New(sha256.New, key) //fipsy:waive verified The key is AWS4 and a 40-byte secret.\n" +
		"\tmd5.Sum(nil)                  //fipsy:waive verified It's fine.\n" +
		"\tsha1.Sum(nil)\n" +
		"\tsha1.Sum([]byte(\"x\")) //fipsy:waive legacy Old IDs.\n" +
		"\tvar priv *rsa.PrivateKey\n" +
		"\t_, _ = rsa.DecryptPKCS1v15(nil, priv, nil) //fipsy:waive verified Checked.\n" +
		"\t_, _ = rsa.EncryptPKCS1v15(rand.Reader, &priv.PublicKey, nil)\n" +
		"\tsign(key)\n" +
		"}\n\n" +
		"func sign(key []byte) { _ = hmac.New(sha256.New, key) }\n"
	const hcl = "waiver \"sigv4\" {\n  package  = \"app\"\n  uses     = [\"crypto/hmac.New\"]\n  category = \"verified\"\n  reason   = \"Each SigV4 key is 32 bytes.\"\n  owner    = \"@team\"\n}\n\n" +
		"waiver \"ids\" {\n  uses     = [\"crypto/sha1.Sum\"]\n  category = \"verified\"\n  reason   = \"IDs.\"\n  owner    = \"@team\"\n}\n\n" +
		"waiver \"pkcs1\" {\n  uses     = [\"crypto/rsa.EncryptPKCS1v15\"]\n  category = \"verified\"\n  reason   = \"Checked.\"\n  owner    = \"@team\"\n}\n"
	// at is the line of the first line of text that has s.
	at := func(text, s string) int {
		t.Helper()

		i := strings.Index(text, s)
		if i < 0 {
			t.Fatalf("no %q", s)
		}
		return strings.Count(text[:i], "\n") + 1
	}
	dir := writeTree(t, map[string]string{"go.mod": "module app\n\ngo 1.27.5\n", "main.go": mainGo, "fipsy.hcl": hcl})
	r, code, stderr := scanJSON(t, slices.Concat([]string{"-C", dir, "--gofips140", "v1.26.0"}, validatedTarget)...)
	waived := map[string]string{}
	for _, u := range r.Uses {
		if u.Waived != nil {
			waived[fmt.Sprintf("%s:%d", u.Function, u.Line)] = u.Waived.Category
		}
	}
	hmacLine := at(mainGo, "hmac.New(sha256.New, key) //")
	want := map[string]string{
		fmt.Sprintf("crypto/hmac.New:%d", hmacLine):                policy.CategoryVerified,
		fmt.Sprintf("crypto/sha256.New:%d", hmacLine):              policy.CategoryVerified,
		fmt.Sprintf("crypto/sha1.Sum:%d", at(mainGo, "legacy")):    "legacy",
		fmt.Sprintf("crypto/hmac.New:%d", at(mainGo, "func sign")): policy.CategoryVerified,
	}
	if !maps.Equal(waived, want) {
		t.Errorf("waived = %v, want %v\n%s", waived, want, stderr)
	}
	var invalid []string
	for _, w := range r.Waivers {
		if w.Rule == policy.RuleWaiverInvalid {
			invalid = append(invalid, fmt.Sprintf("main.go:%d %s:%d", w.Line, w.WaiverFile, w.WaiverLine))
		}
	}
	slices.Sort(invalid)
	wantInvalid := []string{
		fmt.Sprintf("main.go:%d :0", at(mainGo, "md5.Sum")),
		fmt.Sprintf("main.go:%d fipsy.hcl:%d", at(mainGo, "sha1.Sum(nil)"), at(hcl, `"ids"`)),
		fmt.Sprintf("main.go:%d fipsy.hcl:%d", at(mainGo, "legacy"), at(hcl, `"ids"`)),
		fmt.Sprintf("main.go:%d :0", at(mainGo, "DecryptPKCS1v15")),
		fmt.Sprintf("main.go:%d fipsy.hcl:%d", at(mainGo, "EncryptPKCS1v15"), at(hcl, `"pkcs1"`)),
	}
	slices.Sort(wantInvalid)
	if code != 1 || !slices.Equal(invalid, wantInvalid) {
		t.Errorf("exit code = %d, waiver-invalid at %q; want 1 and %q\n%+v", code, invalid, wantInvalid, r.Waivers)
	}
	c := r.Summary[slices.IndexFunc(r.Summary, func(c classCount) bool { return c.Class == policy.ClassUnknown })]
	if c.Waived != 2 || c.Verified != 2 {
		t.Errorf("unknown summary = %+v, want 2 waived, 2 verified", c)
	}
	for format, want := range map[string]string{
		"text":     "2 unknown (2 waived, 2 verified)",
		"markdown": "### Verified approved\n\nUses that the program's owner checked",
	} {
		var stdout, stderr bytes.Buffer
		exitCode(run(slices.Concat([]string{"scan", "-C", dir, "--format", format, "--gofips140", "v1.26.0"}, validatedTarget), &stdout, &stderr), &stderr)
		if !strings.Contains(stdout.String(), want) {
			t.Errorf("%s report lacks %q\n%s", format, want, stdout.String())
		}
	}
}

// TestScan_waiverBlocks checks waiver blocks across packages: one that
// matches a use in any scanned package isn't stale, one that matches none
// is, and a block's file is relative to the scanned directory even above it.
func TestScan_waiverBlocks(t *testing.T) {
	t.Parallel()

	const block = "waiver %q {\n  uses     = [%q]\n  category = \"legacy\"\n  reason   = \"Old data.\"\n  owner    = \"@team\"\n}\n"
	dir := writeTree(t, map[string]string{
		"go.mod":     "module w\n\ngo 1.27.5\n",
		"fipsy.hcl":  fmt.Sprintf(block, "md5", "crypto/md5.Sum") + "\n" + fmt.Sprintf(block, "des", "crypto/des.NewCipher"),
		"cmd/a/a.go": "package main\n\nimport \"w/lib\"\n\nfunc main() { lib.F() }\n",
		"lib/lib.go": "package lib\n\nimport \"crypto/md5\"\n\nfunc F() { md5.Sum(nil) }\n",
		"cmd/b/b.go": "package main\n\nfunc main() {}\n",
	})
	r, code, stderr := scanJSON(t, slices.Concat([]string{"-C", filepath.Join(dir, "cmd"), "--gofips140", "v1.26.0", "--date", "2026-12-14"}, validatedTarget, []string{"./...", "w/lib"})...)
	if code != 1 {
		t.Fatalf("exit code = %d, want 1 for the stale block\n%s", code, stderr)
	}
	var waived []string
	for _, u := range r.Uses {
		if u.Waived != nil {
			waived = append(waived, fmt.Sprintf("%s %s %s:%d", u.Function, u.Waived.Name, u.Waived.File, u.Waived.Line))
		}
	}
	if want := []string{"crypto/md5.Sum md5 ../fipsy.hcl:1"}; !slices.Equal(waived, want) {
		t.Errorf("waived = %q, want %q", waived, want)
	}
	if len(r.Waivers) != 1 || r.Waivers[0].Rule != policy.RuleWaiverUnused || r.Waivers[0].File != "../fipsy.hcl" || r.Waivers[0].Line != 8 ||
		!strings.Contains(r.Waivers[0].Message, `"des"`) || strings.Contains(r.Waivers[0].Message, "Its package") {
		t.Errorf("waiver findings = %+v, want des at ../fipsy.hcl:8 as unused", r.Waivers)
	}
}

// TestScan_expiredBlocks checks that two expired blocks matching one use
// give one finding each, though a test variant analyzes the use again.
func TestScan_expiredBlocks(t *testing.T) {
	t.Parallel()

	const block = "waiver %q {\n  uses     = [\"crypto/md5.Sum\"]\n  category = \"legacy\"\n  reason   = \"Old data.\"\n  owner    = \"@team\"\n  expires  = \"2026-01-01\"\n}\n"
	dir := writeTree(t, map[string]string{
		"go.mod":       "module e\n\ngo 1.27.5\n",
		"fipsy.hcl":    fmt.Sprintf(block, "b") + "\n" + fmt.Sprintf(block, "a"),
		"main.go":      "package main\n\nimport \"crypto/md5\"\n\nfunc main() { md5.Sum(nil) }\n",
		"main_test.go": "package main\n\nimport \"testing\"\n\nfunc TestMain(t *testing.T) {}\n",
	})
	r, _, stderr := scanJSON(t, slices.Concat([]string{"-C", dir, "--gofips140", "v1.26.0", "--date", "2026-12-14", "--include-tests"}, validatedTarget)...)
	var got []string
	for _, w := range r.Waivers {
		got = append(got, w.Rule+" "+w.Message)
	}
	want := []string{
		`waiver-expired Waiver "a" expired on 2026-01-01, so it doesn't waive crypto/md5.Sum.`,
		`waiver-expired Waiver "b" expired on 2026-01-01, so it doesn't waive crypto/md5.Sum.`,
	}
	if !slices.Equal(got, want) {
		t.Errorf("waiver findings = %q, want %q\n%s", got, want, stderr)
	}
}

// TestScan_uses checks the uses scan reports in the fixture's source, with
// and without test files.
func TestScan_uses(t *testing.T) {
	t.Parallel()

	type use struct {
		rule, class, function, argument, file string
		line                                  int
	}
	md5Sum := use{"md5", "outside-module", "crypto/md5.Sum", "", "lib/lib.go", 13}
	sha256Sum := use{"sha256-5581", "approved", "crypto/sha256.Sum256", "", "lib/lib.go", 13}
	hashNew := use{"hash-unknown", "unknown", "(crypto.Hash).New", "h", "lib/lib.go", 18}
	sha1Sum := use{"sha1", "outside-module", "crypto/sha1.Sum", "", "lib/lib_test.go", 9}
	tests := []struct {
		name string
		args []string
		want []use
	}{
		{name: "default", want: []use{md5Sum, sha256Sum, hashNew}},
		{name: "with tests", args: []string{"--include-tests"}, want: []use{md5Sum, sha256Sum, hashNew, sha1Sum}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			r, code, stderr := scanJSON(t, slices.Concat([]string{"-C", scanFixture, "--gofips140", "v1.26.0"}, validatedTarget, tt.args, []string{"./plain", "./lib"})...)
			if code != 1 {
				t.Fatalf("exit code = %d, want 1\n%s", code, stderr)
			}
			var got []use
			for _, u := range r.Uses {
				got = append(got, use{u.Rule, u.Class, u.Function, u.Argument, u.File, u.Line})
				if u.Package != "scan/lib" || u.Message == "" || u.Source == "" || !slices.Equal(u.Evidence, []string{"referenced"}) {
					t.Errorf("use %+v: package, message, source, or evidence", u)
				}
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("uses = %+v, want %+v", got, tt.want)
			}
			wantSummary := []classCount{{Class: "not-allowed"}, {Class: "outside-module", Uses: 1}, {Class: "unknown", Uses: 1}, {Class: "unassessed"}, {Class: "approved", Uses: 1}}
			if tt.name == "with tests" {
				wantSummary[1].Uses = 2
			}
			if !slices.Equal(r.Summary, wantSummary) {
				t.Errorf("summary = %+v, want %+v", r.Summary, wantSummary)
			}
		})
	}
}

// TestScan_failOnUnassessed checks that unassessed uses don't fail a scan by
// default, and that with unassessed in fail_on, they do, and the text lists
// each one rather than counting them by function. Approved uses are counted
// either way.
func TestScan_failOnUnassessed(t *testing.T) {
	t.Parallel()

	dir := writeTree(t, map[string]string{
		"go.mod":  "module u\n\ngo 1.27.5\n",
		"main.go": "package main\n\nimport (\n\t\"crypto/sha256\"\n\t\"crypto/sha3\"\n)\n\nfunc main() {\n\tsha3.SumSHAKE128(nil, 1)\n\t//fipsy:waive non-security a cache key\n\tsha3.SumSHAKE128(nil, 1)\n\tsha256.Sum256(nil)\n}\n",
	})
	tests := []struct {
		name     string
		args     []string
		wantCode int
		want     []string
		wantNot  string
	}{
		{
			name: "default",
			want: []string{
				"Uses by class: 0 not-allowed, 0 outside-module, 0 unknown, 2 unassessed (1 waived), 1 approved\n",
				// A waived use is listed, so its waiver shows.
				"Uses (evidence: referenced, and reachable for a dependency's use that an entry point reaches):\n  main.go:11:7: UNASSESSED unassessed: crypto/sha3.SumSHAKE128: ",
				"    WAIVED non-security at main.go:10: a cache key\n",
				"Unassessed uses by function, with positions and argument traces in the JSON report:\n  crypto/sha3.SumSHAKE128: 1 use\n",
				"Approved uses by function, with positions and argument traces in the JSON report:\n  crypto/sha256.Sum256: 1 use\n",
			},
			wantNot: "main.go:9:7",
		},
		{
			name: "in fail_on", args: []string{"--fail-on", "unassessed"}, wantCode: 1,
			want: []string{
				"Uses (evidence: referenced, and reachable for a dependency's use that an entry point reaches):\n  main.go:9:7: UNASSESSED unassessed: crypto/sha3.SumSHAKE128: No rule flags this use",
				"  main.go:11:7: UNASSESSED unassessed: crypto/sha3.SumSHAKE128: ",
				"    WAIVED non-security at main.go:10: a cache key\n",
				// Approved never fails, so it's still counted.
				"Approved uses by function, with positions and argument traces in the JSON report:\n  crypto/sha256.Sum256: 1 use\n",
			},
			wantNot: "Unassessed uses by function",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var stdout, stderr bytes.Buffer
			args := slices.Concat([]string{"scan", "-C", dir, "--gofips140", "v1.26.0", "--format", "text"}, validatedTarget, tt.args)
			if code := exitCode(run(args, &stdout, &stderr), &stderr); code != tt.wantCode {
				t.Errorf("exit code = %d, want %d\n%s", code, tt.wantCode, stderr.String())
			}
			for _, want := range tt.want {
				if !strings.Contains(stdout.String(), want) {
					t.Errorf("text output lacks %q:\n%s", want, stdout.String())
				}
			}
			if strings.Contains(stdout.String(), tt.wantNot) {
				t.Errorf("text output has %q:\n%s", tt.wantNot, stdout.String())
			}
		})
	}
}

// TestScan_usesExitCode checks that a use alone fails the scan, with no
// build-setting findings.
func TestScan_usesExitCode(t *testing.T) {
	t.Parallel()

	dir := writeTree(t, map[string]string{
		"go.mod":  "module u\n\ngo 1.27.5\n",
		"main.go": "package main\n\nimport \"crypto/sha1\"\n\nfunc main() { sha1.Sum(nil) }\n",
	})
	r, code, stderr := scanJSON(t, slices.Concat([]string{"-C", dir, "--gofips140", "v1.26.0"}, validatedTarget)...)
	if code != 1 || len(r.Uses) != 1 || len(r.Packages[0].Findings) != 0 {
		t.Errorf("exit code = %d, uses = %+v, findings = %+v; want 1, one use, no findings\n%s", code, r.Uses, r.Packages[0].Findings, stderr)
	}
}

// TestScan_typeError checks that a package that doesn't type-check is an
// error. The analyzer would skip it, and the report would look clean.
func TestScan_typeError(t *testing.T) {
	t.Parallel()

	dir := writeTree(t, map[string]string{
		"go.mod":     "module e\n\ngo 1.27.5\n",
		"main.go":    "package main\n\nfunc main() {}\n",
		"lib/lib.go": "package lib\n\nimport \"crypto/md5\"\n\nvar x int = md5.Sum(nil)\n",
	})
	_, code, stderr := scanJSON(t, slices.Concat([]string{"-C", dir, "--gofips140", "v1.26.0"}, validatedTarget)...)
	if code != 2 || !strings.Contains(stderr, "lib") {
		t.Errorf("exit code = %d, stderr = %q; want 2 and the package", code, stderr)
	}
}

func TestScan_textNoUses(t *testing.T) {
	t.Parallel()

	var stdout, stderr bytes.Buffer
	args := slices.Concat([]string{"scan", "-C", scanFixture, "--gofips140", "v1.26.0", "--format", "text"}, validatedTarget, []string{"./plain"})
	if err := run(args, &stdout, &stderr); err != nil {
		t.Fatalf("run: %v\n%s", err, stderr.String())
	}
	// The summary states the zeros too.
	if !strings.Contains(stdout.String(), "No uses in the scanned packages.\nUses by class: 0 not-allowed, 0 outside-module, 0 unknown, 0 unassessed, 0 approved\n") {
		t.Errorf("text output lacks the no-uses line:\n%s", stdout.String())
	}
}

// TestScan_noUsesJSON checks that no uses is an empty list, not null.
func TestScan_noUsesJSON(t *testing.T) {
	t.Parallel()

	var stdout, stderr bytes.Buffer
	args := slices.Concat([]string{"scan", "-C", scanFixture, "--gofips140", "v1.26.0"}, validatedTarget, []string{"./plain"})
	if err := run(args, &stdout, &stderr); err != nil {
		t.Fatalf("run: %v\n%s", err, stderr.String())
	}
	if !strings.Contains(stdout.String(), `"uses": [],`) {
		t.Errorf("JSON lacks an empty uses list:\n%s", stdout.String())
	}
}

// TestScan_testModulePath checks that a main package whose import path ends in
// ".test" is still a program, with and without test files. Generated test
// mains have such paths too.
func TestScan_testModulePath(t *testing.T) {
	t.Parallel()

	dir := writeTree(t, map[string]string{
		"go.mod":       "module example.test\n\ngo 1.27.5\n",
		"main.go":      "package main\n\nfunc main() {}\n",
		"main_test.go": "package main\n\nimport \"testing\"\n\nfunc TestMain(t *testing.T) {}\n",
	})
	for _, args := range [][]string{nil, {"--include-tests"}} {
		r, code, stderr := scanJSON(t, slices.Concat([]string{"-C", dir, "--gofips140", "v1.26.0"}, validatedTarget, args)...)
		if code != 0 || len(r.Packages) != 1 || r.Packages[0].Package != "example.test" {
			t.Errorf("args %q: exit code = %d, packages = %+v; want 0 and example.test\n%s", args, code, r.Packages, stderr)
		}
		// The test main the go command generates, example.test.test, isn't
		// scanned source.
		if !slices.Equal(r.Scope.Packages, []string{"example.test"}) {
			t.Errorf("args %q: scope packages = %q, want [example.test]", args, r.Scope.Packages)
		}
	}
}

// TestScan_registeredSHA3 checks crypto.SHA3_256.New() in a build with an
// x/crypto/sha3 that registers its own SHA-3. x/crypto is replaced by a local
// stub, whose version is unknown, so it counts as older than v0.44.0.
func TestScan_registeredSHA3(t *testing.T) {
	t.Parallel()

	files := map[string]string{
		"go.mod":            "module r\n\ngo 1.27.5\n\nrequire golang.org/x/crypto v0.43.0\n\nreplace golang.org/x/crypto => ./xcrypto\n",
		"xcrypto/go.mod":    "module golang.org/x/crypto\n\ngo 1.27.5\n",
		"xcrypto/sha3/a.go": "package sha3\n",
	}
	tests := []struct {
		name     string
		main     string
		wantRule string
	}{
		{
			name:     "x/crypto/sha3 in the build",
			main:     "package main\n\nimport (\n\t\"crypto\"\n\n\t_ \"golang.org/x/crypto/sha3\"\n)\n\nfunc main() { crypto.SHA3_256.New() }\n",
			wantRule: "hash-registered",
		},
		// Nothing else registers SHA3-256, so it's the standard library's.
		{
			name:     "x/crypto/sha3 not in the build",
			main:     "package main\n\nimport (\n\t\"crypto\"\n\t_ \"crypto/sha3\"\n)\n\nfunc main() { crypto.SHA3_256.New() }\n",
			wantRule: "hash-new-5581",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			tree := maps.Clone(files)
			tree["main.go"] = tt.main
			r, code, stderr := scanJSON(t, slices.Concat([]string{"-C", writeTree(t, tree), "--gofips140", "v1.26.0"}, validatedTarget, []string{"."})...)
			if code == 2 {
				t.Fatalf("exit code 2\n%s", stderr)
			}
			var rules []string
			for _, u := range r.Uses {
				rules = append(rules, u.Rule)
			}
			var want []string
			if tt.wantRule != "" {
				want = []string{tt.wantRule}
			}
			if !slices.Equal(rules, want) {
				t.Errorf("uses = %q, want %q", rules, want)
			}
			if !slices.Equal(r.Scope.Modules, []string{"r"}) {
				t.Errorf("scope modules = %q, want [r]", r.Scope.Modules)
			}
		})
	}
	// Scanning the replaced package names the replacement.
	tree := maps.Clone(files)
	tree["main.go"] = "package main\n\nimport _ \"golang.org/x/crypto/sha3\"\n\nfunc main() {}\n"
	r, _, stderr := scanJSON(t, slices.Concat([]string{"-C", writeTree(t, tree), "--gofips140", "v1.26.0"}, validatedTarget, []string{".", "golang.org/x/crypto/sha3"})...)
	if want := []string{"golang.org/x/crypto@v0.43.0 => ./xcrypto", "r"}; !slices.Equal(r.Scope.Modules, want) {
		t.Errorf("scope modules = %q, want %q\n%s", r.Scope.Modules, want, stderr)
	}
}

// TestScan_lineDirective checks that a //line directive naming a test file
// doesn't hide a program file's uses.
func TestScan_lineDirective(t *testing.T) {
	t.Parallel()

	dir := writeTree(t, map[string]string{
		"go.mod":  "module l\n\ngo 1.27.5\n",
		"main.go": "//line original_test.go:1\npackage main\n\nimport \"crypto/md5\"\n\nfunc main() { md5.Sum(nil) }\n",
	})
	r, code, stderr := scanJSON(t, slices.Concat([]string{"-C", dir, "--gofips140", "v1.26.0"}, validatedTarget)...)
	if code != 1 || len(r.Uses) != 1 || r.Uses[0].Rule != "md5" {
		t.Errorf("exit code = %d, uses = %+v; want 1 and the md5 use\n%s", code, r.Uses, stderr)
	}
}

// TestScan_moduleRules checks that the target's module version selects the
// rules: Security Policy 5581 (v1.26.0) sets a PBKDF2 iteration minimum and
// a key length minimum, and 5247 (v1.0.0) doesn't.
func TestScan_moduleRules(t *testing.T) {
	t.Parallel()

	dir := writeTree(t, map[string]string{
		"go.mod":  "module p\n\ngo 1.27.5\n",
		"main.go": "package main\n\nimport (\n\t\"crypto/pbkdf2\"\n\t\"crypto/sha256\"\n)\n\nfunc main() { pbkdf2.Key(sha256.New, \"pw\", make([]byte, 16), 1, 10) }\n",
	})
	tests := []struct {
		gofips140 string
		wantCode  int
		want      []string
	}{
		// sha256.New, a function value here, is approved. With v1.0.0,
		// pbkdf2.Key's iteration count and key length break no rule, but
		// they're below what an approval needs.
		{gofips140: "v1.26.0", wantCode: 1, want: []string{"pbkdf2-iterations", "pbkdf2-key", "sha256-5581"}},
		{gofips140: "v1.0.0-c2097c7c", wantCode: 0, want: []string{"sha256-5247", "unassessed"}},
	}
	for _, tt := range tests {
		t.Run(tt.gofips140, func(t *testing.T) {
			t.Parallel()

			r, code, stderr := scanJSON(t, slices.Concat([]string{"-C", dir, "--gofips140", tt.gofips140}, validatedTarget)...)
			var got []string
			for _, u := range r.Uses {
				got = append(got, u.Rule)
			}
			slices.Sort(got)
			if code != tt.wantCode || !slices.Equal(got, tt.want) {
				t.Errorf("exit code = %d, uses = %q; want %d and %q\n%s", code, got, tt.wantCode, tt.want, stderr)
			}
			// The summary counts entries, so the PBKDF2 call that breaks two
			// rules counts twice, as it's listed twice.
			for _, c := range r.Summary {
				if n := len(slices.DeleteFunc(slices.Clone(r.Uses), func(u policy.Use) bool { return u.Class != c.Class })); c.Uses != n {
					t.Errorf("summary for %s = %d, want %d", c.Class, c.Uses, n)
				}
			}
		})
	}
}

// TestScan_customRand checks that a random source other than
// crypto/rand.Reader counts only in programs where cryptocustomrand=1 makes
// Go use it, and is unknown in a package that no scanned program links.
func TestScan_customRand(t *testing.T) {
	t.Parallel()

	const gen = "\n\nimport (\n\t\"bytes\"\n\t\"crypto/rsa\"\n)\n\nfunc Gen() { rsa.GenerateKey(bytes.NewReader(nil), 2048) }\n"
	files := func(godebug string) map[string]string {
		return map[string]string{
			"go.mod":              "module c\n\ngo 1.27.5\n" + godebug,
			"main.go":             "package main\n\nimport \"c/lib\"\n\nfunc main() { lib.Gen() }\n",
			"lib/lib.go":          "package lib" + gen,
			"other/other.go":      "package other" + gen,
			"other/other_test.go": "//go:debug cryptocustomrand=1\n\npackage other\n\nimport \"testing\"\n\nfunc TestGen(t *testing.T) { Gen() }\n",
		}
	}
	tests := []struct {
		name    string
		godebug string
		args    []string
		want    map[string]string
	}{
		// Go ignores lib's random source, so its key generation is approved.
		{name: "default", want: map[string]string{"c/lib": "rsa-keygen-5581", "c/other": "rand-unknown"}},
		{name: "cryptocustomrand=1", godebug: "\ngodebug cryptocustomrand=1\n", want: map[string]string{"c/lib": "rand-custom", "c/other": "rand-unknown"}},
		// The //go:debug directive applies to other's test binary.
		{name: "with tests", args: []string{"--include-tests"}, want: map[string]string{"c/lib": "rsa-keygen-5581", "c/other": "rand-custom"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			dir := writeTree(t, files(tt.godebug))
			// lib and other are importable. With their exported API as an
			// entry point too, an importer could set cryptocustomrand=1, so
			// their random sources would be unknown
			// (TestScan_entryCustomRand).
			args := slices.Concat([]string{"-C", dir, "--gofips140", "v1.26.0", "--entry-points", "main"}, validatedTarget, tt.args)
			r, code, stderr := scanJSON(t, args...)
			got := map[string]string{}
			for _, u := range r.Uses {
				// An unassessed use says nothing about the random source.
				if u.Class != "unassessed" {
					got[u.Package] = u.Rule
				}
			}
			if code != 1 || !maps.Equal(got, tt.want) {
				t.Errorf("exit code = %d, uses = %v; want 1 and %v\n%s", code, got, tt.want, stderr)
			}
		})
	}
}

// TestScan_testRandom checks that a package a test binary links, when that
// binary also links testing/cryptotest, gets no approval that relies on the
// module's DRBG: SetGlobalRandom replaces its output for the rest of a test.
func TestScan_testRandom(t *testing.T) {
	t.Parallel()

	files := map[string]string{
		"go.mod":     "module c\n\ngo 1.27.5\n",
		"main.go":    "package main\n\nimport \"c/lib\"\n\nfunc main() { lib.Gen() }\n",
		"lib/lib.go": "package lib\n\nimport (\n\t\"crypto/rand\"\n\t\"crypto/rsa\"\n)\n\nfunc Gen() { rsa.GenerateKey(rand.Reader, 2048) }\n",
		// tool links testing/cryptotest, but SetGlobalRandom panics outside
		// a test binary.
		"tool/main.go": "package main\n\nimport (\n\t_ \"testing/cryptotest\"\n\n\t\"c/lib\"\n)\n\nfunc main() { lib.Gen() }\n",
		// check's test binary links lib and testing/cryptotest, but lib
		// itself doesn't import testing/cryptotest.
		"check/check.go":      "package check\n",
		"check/check_test.go": "package check\n\nimport (\n\t\"testing\"\n\t\"testing/cryptotest\"\n\n\t\"c/lib\"\n)\n\nfunc TestGen(t *testing.T) {\n\tcryptotest.SetGlobalRandom(t, 1)\n\tlib.Gen()\n}\n",
	}
	tests := []struct {
		name string
		args []string
		want string
	}{
		// Without tests, main and tool link lib.
		{name: "default", want: "rsa-keygen-5581"},
		// check's test binary links lib and testing/cryptotest.
		{name: "with tests", args: []string{"--include-tests"}, want: "unassessed"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			dir := writeTree(t, files)
			args := slices.Concat([]string{"-C", dir, "--gofips140", "v1.26.0", "--entry-points", "main"}, validatedTarget, tt.args)
			r, _, stderr := scanJSON(t, args...)
			var got []string
			for _, u := range r.Uses {
				if u.Function == "crypto/rsa.GenerateKey" {
					got = append(got, u.Rule)
				}
			}
			if len(got) != 1 || got[0] != tt.want {
				t.Errorf("crypto/rsa.GenerateKey uses = %v; want one %s\n%s", got, tt.want, stderr)
			}
		})
	}
}

// TestReplacesReader checks the ways a package's source can replace
// crypto/rand.Reader, and some that look alike but can't.
func TestReplacesReader(t *testing.T) {
	t.Parallel()

	const imp = "package p\n\nimport \"crypto/rand\"\n\n"
	tests := []struct {
		name  string
		files map[string]string
		want  bool
	}{
		{name: "assignment", files: map[string]string{"p.go": imp + "func init() { rand.Reader = nil }\n"}, want: true},
		{name: "parenthesized", files: map[string]string{"p.go": imp + "func init() { (rand.Reader) = nil }\n"}, want: true},
		{name: "one of several", files: map[string]string{"p.go": imp + "func init() { var x int; x, rand.Reader = 1, nil; _ = x }\n"}, want: true},
		{name: "address", files: map[string]string{"p.go": imp + "var p = &rand.Reader\n"}, want: true},
		{name: "range", files: map[string]string{"p.go": imp + "import \"io\"\n\nfunc init() { for _, rand.Reader = range []io.Reader{} {} }\n"}, want: true},
		{name: "renamed import", files: map[string]string{"p.go": "package p\n\nimport crand \"crypto/rand\"\n\nfunc init() { crand.Reader = nil }\n"}, want: true},
		{name: "dot import", files: map[string]string{"p.go": "package p\n\nimport . \"crypto/rand\"\n\nfunc init() { Reader = nil }\n"}, want: true},
		{name: "linkname", files: map[string]string{"p.go": "package p\n\nimport (\n\t_ \"crypto/rand\"\n\t\"io\"\n\t_ \"unsafe\"\n)\n\n//go:linkname reader crypto/rand.Reader\nvar reader io.Reader\n"}, want: true},
		{name: "linknamestd", files: map[string]string{"p.go": "package p\n\nimport (\n\t_ \"crypto/rand\"\n\t\"io\"\n\t_ \"unsafe\"\n)\n\n//go:linknamestd reader crypto/rand.Reader\nvar reader io.Reader\n"}, want: true},
		{name: "assembly", files: map[string]string{"p.go": "package p\n\nfunc f()\n", "p_amd64.s": "TEXT ·f(SB),0,$0\n\tMOVQ crypto∕rand·Reader(SB), AX\n\tRET\n"}, want: true},
		// The assembler reads included headers too, and fipsy can't check
		// one it can't find, or a prebuilt object.
		{name: "assembly header", files: map[string]string{"p.go": "package p\n\nfunc f()\n", "p_amd64.s": "#include \"textflag.h\"\n#include \"r.h\"\n\nTEXT ·f(SB),NOSPLIT,$0\n\tLOAD\n\tRET\n", "r.h": "#define LOAD MOVQ crypto∕rand·Reader(SB), AX\n"}, want: true},
		{name: "spaced assembly header", files: map[string]string{"p.go": "package p\n\nfunc f()\n", "p_amd64.s": "# include \"r.h\"\n#\tinclude /* a comment */ \"r.h\"\n\nTEXT ·f(SB),0,$0\n\tLOAD\n\tRET\n", "r.h": "#define LOAD MOVQ crypto∕rand·Reader(SB), AX\n"}, want: true},
		{name: "commented assembly header", files: map[string]string{"p.go": "package p\n\nfunc f()\n", "p_amd64.s": "/* a\ncomment */ #include \"r.h\"\n\nTEXT ·f(SB),0,$0\n\tLOAD\n\tRET\n", "r.h": "#define LOAD MOVQ crypto∕rand·Reader(SB), AX\n"}, want: true},
		// A comment marker in a string isn't a comment.
		{name: "quoted comment marker", files: map[string]string{"p.go": "package p\n\nfunc f()\n", "p_amd64.s": "#define UNUSED \"/*\"\n#include \"r.h\"\n\nTEXT ·f(SB),0,$0\n\tLOAD\n\tRET\n", "r.h": "#define LOAD MOVQ crypto∕rand·Reader(SB), AX\n"}, want: true},
		{name: "commented-out include", files: map[string]string{"p.go": "package p\n\nfunc f()\n", "p_amd64.s": "// #include \"r.h\"\n/* #include \"r.h\" */\n\nTEXT ·f(SB),0,$0\n\tRET\n", "r.h": "#define LOAD MOVQ crypto∕rand·Reader(SB), AX\n"}},
		{name: "missing assembly header", files: map[string]string{"p.go": "package p\n\nfunc f()\n", "p_amd64.s": "#include \"../elsewhere/r.h\"\n\nTEXT ·f(SB),0,$0\n\tRET\n"}, want: true},
		{name: "syso", files: map[string]string{"p.go": "package p\n", "p_amd64.syso": "\x7fELF"}, want: true},
		// An import path can be a raw string or use escapes.
		{name: "raw import", files: map[string]string{"p.go": "package p\n\nimport \"io\"\nimport `crypto/rand`\n\nfunc init() { rand.Reader = io.Reader(nil) }\n"}, want: true},
		{name: "escaped import", files: map[string]string{"p.go": "package p\n\nimport \"crypto\\x2frand\"\n\nfunc init() { rand.Reader = nil }\n"}, want: true},
		{name: "standard header", files: map[string]string{"p.go": "package p\n\nfunc f()\n", "p_amd64.s": "#include \"textflag.h\"\n\nTEXT ·f(SB),NOSPLIT,$0\n\tRET\n"}},
		// Reading the variable can't change it.
		{name: "read", files: map[string]string{"p.go": imp + "var r = rand.Reader\n"}},
		{name: "blank import", files: map[string]string{"p.go": "package p\n\nimport _ \"crypto/rand\"\n\nvar rand struct{ Reader any }\n\nfunc init() { rand.Reader = nil }\n"}},
		{name: "another package's Reader", files: map[string]string{"p.go": "package p\n\nimport \"strings\"\n\nvar r = &strings.Reader{}\n"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, err := replacesReader(listedFiles(t, tt.files))
			if err != nil || got != tt.want {
				t.Errorf("replacesReader = %t, %v; want %t", got, err, tt.want)
			}
		})
	}
}

// listedFiles writes files, by name, to a directory and returns package p
// there as go list would list it.
func listedFiles(t *testing.T, files map[string]string) listedPackage {
	t.Helper()

	dir := t.TempDir()
	p := listedPackage{ImportPath: "p", Dir: dir}
	for name, src := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
		switch filepath.Ext(name) {
		case ".s":
			p.SFiles = append(p.SFiles, name)
		case ".syso":
			p.SysoFiles = append(p.SysoFiles, name)
		case ".go":
			p.GoFiles = append(p.GoFiles, name)
		}
	}
	slices.Sort(p.GoFiles)
	return p
}

// TestRegistersHashes checks the ways a package's source can register a
// crypto.Hash implementation, and some that look alike but can't.
func TestRegistersHashes(t *testing.T) {
	t.Parallel()

	const imp = "package p\n\nimport (\n\t\"crypto\"\n\t\"crypto/md5\"\n\t\"hash\"\n)\n\nvar f = func() hash.Hash { return md5.New() }\n\n"
	tests := []struct {
		name   string
		files  map[string]string
		hashes []string
		all    bool
	}{
		{name: "call", files: map[string]string{"p.go": imp + "func init() { crypto.RegisterHash(crypto.SHA256, f) }\n"}, hashes: []string{"SHA256"}},
		{name: "parenthesized", files: map[string]string{"p.go": imp + "func init() { (crypto.RegisterHash)((crypto.SHA256), f) }\n"}, hashes: []string{"SHA256"}},
		{name: "two calls", files: map[string]string{"p.go": imp + "func init() {\n\tcrypto.RegisterHash(crypto.SHA256, f)\n\tdefer crypto.RegisterHash(crypto.SHA3_512, f)\n}\n"}, hashes: []string{"SHA256", "SHA3_512"}},
		{name: "renamed import", files: map[string]string{"p.go": "package p\n\nimport c \"crypto\"\n\nfunc init() { c.RegisterHash(c.SHA384, nil) }\n"}, hashes: []string{"SHA384"}},
		{name: "two files", files: map[string]string{"a.go": imp + "func init() { crypto.RegisterHash(crypto.SHA224, f) }\n", "b.go": "package p\n\nimport \"crypto\"\n\nfunc init() { crypto.RegisterHash(crypto.MD4, nil) }\n"}, hashes: []string{"SHA224", "MD4"}},
		// A hash fipsy can't name.
		{name: "variable", files: map[string]string{"p.go": imp + "func Register(h crypto.Hash) { crypto.RegisterHash(h, f) }\n"}, all: true},
		{name: "conversion", files: map[string]string{"p.go": imp + "func init() { crypto.RegisterHash(crypto.Hash(5), f) }\n"}, all: true},
		// A local variable named like the other import isn't the package.
		{name: "other import name", files: map[string]string{"p.go": "package p\n\nimport (\n\tc \"crypto\"\n\td \"crypto\"\n)\n\nfunc init() {\n\td := struct{ SHA256 c.Hash }{c.SHA1}\n\tc.RegisterHash(d.SHA256, nil)\n}\n"}, all: true},
		{name: "dot import", files: map[string]string{"p.go": "package p\n\nimport . \"crypto\"\n\nfunc init() { RegisterHash(SHA256, nil) }\n"}, all: true},
		{name: "function value", files: map[string]string{"p.go": imp + "var Register = crypto.RegisterHash\n"}, all: true},
		{name: "in the implementation", files: map[string]string{"p.go": imp + "func init() { crypto.RegisterHash(crypto.SHA256, func() hash.Hash { r := crypto.RegisterHash; _ = r; return f() }) }\n"}, all: true},
		{name: "spread arguments", files: map[string]string{"p.go": imp + "func args() (crypto.Hash, func() hash.Hash) { return crypto.SHA256, f }\n\nfunc init() { crypto.RegisterHash(args()) }\n"}, all: true},
		{name: "raw import", files: map[string]string{"p.go": "package p\n\nimport `crypto`\n\nfunc Register(h crypto.Hash) { crypto.RegisterHash(h, nil) }\n"}, all: true},
		{name: "linkname", files: map[string]string{"p.go": "package p\n\nimport (\n\t_ \"crypto\"\n\t_ \"unsafe\"\n)\n\n//go:linkname hashes crypto.hashes\nvar hashes []any\n"}, all: true},
		{name: "linknamestd", files: map[string]string{"p.go": "package p\n\nimport (\n\t\"crypto\"\n\t\"hash\"\n\t_ \"unsafe\"\n)\n\n//go:linknamestd register crypto.RegisterHash\nfunc register(crypto.Hash, func() hash.Hash)\n\nfunc init() { register(crypto.SHA256, nil) }\n"}, all: true},
		{name: "assembly", files: map[string]string{"p.go": "package p\n\nfunc f()\n", "p_amd64.s": "TEXT ·f(SB),0,$0\n\tMOVQ crypto·hashes(SB), AX\n\tRET\n"}, all: true},
		{name: "assembly header", files: map[string]string{"p.go": "package p\n\nfunc f()\n", "p_amd64.s": "#include \"h.h\"\n\nTEXT ·f(SB),0,$0\n\tLOAD\n\tRET\n", "h.h": "#define LOAD MOVQ crypto·hashes(SB), AX\n"}, all: true},
		{name: "syso", files: map[string]string{"p.go": "package p\n", "p_amd64.syso": "\x7fELF"}, all: true},
		// Calling New doesn't register, and neither does another package's
		// RegisterHash or symbol.
		{name: "New", files: map[string]string{"p.go": "package p\n\nimport \"crypto\"\n\nvar h = crypto.SHA256.New()\n"}},
		{name: "field", files: map[string]string{"p.go": "package p\n\nimport _ \"crypto\"\n\nvar crypto struct{ RegisterHash func() }\n\nfunc init() { crypto.RegisterHash() }\n"}},
		{name: "other linkname", files: map[string]string{"p.go": "package p\n\nimport _ \"unsafe\"\n\n//go:linkname now time.now\nfunc now() (int64, int32, int64)\n"}},
		{name: "other assembly", files: map[string]string{"p.go": "package p\n\nfunc f()\n", "p_amd64.s": "TEXT ·f(SB),0,$0\n\tCALL crypto∕sha256·block(SB)\n\tRET\n"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			hashes, all, err := registersHashes(listedFiles(t, tt.files))
			if err != nil || !slices.Equal(hashes, tt.hashes) || all != tt.all {
				t.Errorf("registersHashes = %q, %t, %v; want %q, %t", hashes, all, err, tt.hashes, tt.all)
			}
		})
	}
}

// TestScan_hashKept checks that (crypto.Hash).New is approved only when
// every program that links the use keeps the standard library's
// registration for the hash.
func TestScan_hashKept(t *testing.T) {
	t.Parallel()

	const register = "package reg\n\nimport (\n\t\"crypto\"\n\t\"crypto/md5\"\n\t\"hash\"\n)\n\nfunc init() { crypto.RegisterHash(crypto.%s, func() hash.Hash { return md5.New() }) }\n"
	const regMain = "package main\n\nimport (\n\t\"c/lib\"\n\t_ \"c/reg\"\n)\n\nfunc main() { lib.Hash() }\n"
	tests := []struct {
		name  string
		files map[string]string
		args  []string
		want  string
	}{
		{name: "kept", want: "hash-new-5581"},
		// Without crypto/sha256, nothing registers SHA-256, and New panics.
		{
			name:  "registrar not linked",
			files: map[string]string{"lib/lib.go": "package lib\n\nimport \"crypto\"\n\nfunc Hash() { crypto.SHA256.New() }\n"},
			want:  "unassessed",
		},
		// main initializes crypto/sha256, but not before lib, which doesn't
		// import it, so a call in lib's init could panic.
		{
			name: "registrar not imported",
			files: map[string]string{
				"main.go":    "package main\n\nimport (\n\t_ \"crypto/sha256\"\n\n\t\"c/lib\"\n)\n\nfunc main() { lib.Hash() }\n",
				"lib/lib.go": "package lib\n\nimport \"crypto\"\n\nfunc init() { Hash() }\n\nfunc Hash() { crypto.SHA256.New() }\n",
			},
			want: "unassessed",
		},
		// lib imports crypto/sha256 through another package.
		{
			name: "registrar imported indirectly",
			files: map[string]string{
				"dep/dep.go": "package dep\n\nimport _ \"crypto/sha256\"\n",
				"lib/lib.go": "package lib\n\nimport (\n\t\"crypto\"\n\n\t_ \"c/dep\"\n)\n\nfunc Hash() { crypto.SHA256.New() }\n",
			},
			want: "hash-new-5581",
		},
		{name: "another hash registered", files: map[string]string{"reg/reg.go": fmt.Sprintf(register, "SHA384"), "main.go": regMain}, want: "hash-new-5581"},
		{name: "registered by a linked package", files: map[string]string{"reg/reg.go": fmt.Sprintf(register, "SHA256"), "main.go": regMain}, want: "unassessed"},
		{
			name:  "a hash fipsy can't name",
			files: map[string]string{"reg/reg.go": "package reg\n\nimport \"crypto\"\n\nfunc Register(h crypto.Hash) { crypto.RegisterHash(h, nil) }\n", "main.go": regMain},
			want:  "unassessed",
		},
		// Another program that links lib doesn't register it, but this one
		// does.
		{
			name:  "registered in one of two programs",
			files: map[string]string{"reg/reg.go": fmt.Sprintf(register, "SHA256"), "cmd/b/main.go": regMain},
			want:  "unassessed",
		},
		{
			name:  "plugin",
			files: map[string]string{"main.go": "package main\n\nimport (\n\t_ \"plugin\"\n\n\t\"c/lib\"\n)\n\nfunc main() { lib.Hash() }\n"},
			want:  "unassessed",
		},
		// An importer of lib's exported API can register its own.
		{name: "exported API", args: []string{"--entry-points", "both"}, want: "unassessed"},
		{
			name:  "registered only in a test",
			files: map[string]string{"lib/lib_test.go": "package lib\n\nimport (\n\t\"crypto\"\n\t\"testing\"\n)\n\nfunc TestHash(t *testing.T) {\n\tcrypto.RegisterHash(crypto.SHA256, nil)\n\tHash()\n}\n"},
			want:  "hash-new-5581",
		},
		{
			name:  "registered in a test, with tests",
			files: map[string]string{"lib/lib_test.go": "package lib\n\nimport (\n\t\"crypto\"\n\t\"testing\"\n)\n\nfunc TestHash(t *testing.T) {\n\tcrypto.RegisterHash(crypto.SHA256, nil)\n\tHash()\n}\n"},
			args:  []string{"--include-tests"},
			want:  "unassessed",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			files := map[string]string{
				"go.mod":     "module c\n\ngo 1.27.5\n",
				"main.go":    "package main\n\nimport \"c/lib\"\n\nfunc main() { lib.Hash() }\n",
				"lib/lib.go": "package lib\n\nimport (\n\t\"crypto\"\n\t_ \"crypto/sha256\"\n)\n\nfunc Hash() { crypto.SHA256.New() }\n",
			}
			maps.Copy(files, tt.files)
			dir := writeTree(t, files)
			args := slices.Concat([]string{"-C", dir, "--gofips140", "v1.26.0", "--entry-points", "main"}, validatedTarget, tt.args)
			r, _, stderr := scanJSON(t, args...)
			var got []string
			for _, u := range r.Uses {
				if u.Function == "(crypto.Hash).New" && u.File == "lib/lib.go" {
					got = append(got, u.Rule)
				}
			}
			if len(got) != 1 || got[0] != tt.want {
				t.Errorf("(crypto.Hash).New uses in lib = %v; want one %s\n%s", got, tt.want, stderr)
			}
		})
	}
}

// TestScan_readerKept checks that a use that reads crypto/rand.Reader is
// approved only when every program that links it keeps the variable.
func TestScan_readerKept(t *testing.T) {
	t.Parallel()

	const lib = "package lib\n\nimport (\n\t\"crypto/ed25519\"\n\t\"crypto/rand\"\n)\n\nfunc Gen() { ed25519.GenerateKey(rand.Reader) }\n"
	tests := []struct {
		name  string
		files map[string]string
		args  []string
		want  string
	}{
		{name: "kept", want: "ed25519-keygen-5581"},
		// An importer of lib's exported API can replace it. With
		// cryptocustomrand=1 in main, the setting is known, and only the
		// variable's replacement keeps the use unassessed.
		{name: "exported API", args: []string{"--entry-points", "both"}, want: "unassessed"},
		{
			name:  "exported API, cryptocustomrand=1",
			files: map[string]string{"go.mod": "module c\n\ngo 1.27.5\n\ngodebug cryptocustomrand=1\n"},
			args:  []string{"--entry-points", "both"},
			want:  "unassessed",
		},
		{
			name:  "cryptocustomrand=1",
			files: map[string]string{"go.mod": "module c\n\ngo 1.27.5\n\ngodebug cryptocustomrand=1\n"},
			want:  "ed25519-keygen-5581",
		},
		{
			name:  "replaced by a linked package",
			files: map[string]string{"seed/seed.go": "package seed\n\nimport (\n\t\"bytes\"\n\t\"crypto/rand\"\n)\n\nfunc init() { rand.Reader = bytes.NewReader(make([]byte, 64)) }\n", "main.go": "package main\n\nimport (\n\t\"c/lib\"\n\t_ \"c/seed\"\n)\n\nfunc main() { lib.Gen() }\n"},
			want:  "unassessed",
		},
		{
			name:  "plugin",
			files: map[string]string{"main.go": "package main\n\nimport (\n\t_ \"plugin\"\n\n\t\"c/lib\"\n)\n\nfunc main() { lib.Gen() }\n"},
			want:  "unassessed",
		},
		{
			name:  "replaced only in a test",
			files: map[string]string{"lib/lib_test.go": "package lib\n\nimport (\n\t\"bytes\"\n\t\"crypto/rand\"\n\t\"testing\"\n)\n\nfunc TestGen(t *testing.T) {\n\trand.Reader = bytes.NewReader(make([]byte, 64))\n\tGen()\n}\n"},
			want:  "ed25519-keygen-5581",
		},
		{
			name:  "replaced in a test, with tests",
			files: map[string]string{"lib/lib_test.go": "package lib\n\nimport (\n\t\"bytes\"\n\t\"crypto/rand\"\n\t\"testing\"\n)\n\nfunc TestGen(t *testing.T) {\n\trand.Reader = bytes.NewReader(make([]byte, 64))\n\tGen()\n}\n"},
			args:  []string{"--include-tests"},
			want:  "unassessed",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			files := map[string]string{
				"go.mod":     "module c\n\ngo 1.27.5\n",
				"main.go":    "package main\n\nimport \"c/lib\"\n\nfunc main() { lib.Gen() }\n",
				"lib/lib.go": lib,
			}
			maps.Copy(files, tt.files)
			dir := writeTree(t, files)
			args := slices.Concat([]string{"-C", dir, "--gofips140", "v1.26.0", "--entry-points", "main"}, validatedTarget, tt.args)
			r, _, stderr := scanJSON(t, args...)
			var got []string
			for _, u := range r.Uses {
				if u.Function == "crypto/ed25519.GenerateKey" && !strings.HasSuffix(u.File, "_test.go") {
					got = append(got, u.Rule)
				}
			}
			if len(got) != 1 || got[0] != tt.want {
				t.Errorf("crypto/ed25519.GenerateKey uses = %v; want one %s\n%s", got, tt.want, stderr)
			}
		})
	}
}

// TestScan_readerKeptOverlay checks that with -overlay in GOFLAGS, nothing
// shows that a program keeps crypto/rand.Reader or a hash: the overlay can
// replace a file's source with one that replaces the variable or registers
// a hash.
//
// Not parallel: t.Setenv sets GOFLAGS for the go command that scan runs.
func TestScan_readerKeptOverlay(t *testing.T) {
	testReaderKeptFlags(t, "-overlay=", true)
}

// TestScan_readerKeptPlugin checks that with -buildmode=plugin in GOFLAGS,
// nothing shows that a program keeps crypto/rand.Reader or a hash: the
// host that loads the plugin isn't among the plugin's imports.
//
// Not parallel: t.Setenv sets GOFLAGS for the go command that scan runs.
func TestScan_readerKeptPlugin(t *testing.T) {
	t.Setenv("CGO_ENABLED", "1") // A plugin links externally.
	testReaderKeptFlags(t, "-buildmode=plugin", false)
}

// TestScanNotes_offline checks that the offline note names every variable
// that offline sets.
func TestScanNotes_offline(t *testing.T) {
	t.Parallel()

	i := slices.IndexFunc(scanNotes, func(n string) bool { return strings.HasPrefix(n, "Scans run the go command offline") })
	if i < 0 {
		t.Fatal("no offline note")
	}
	for k, v := range offline {
		if !strings.Contains(scanNotes[i], k+"="+v) {
			t.Errorf("offline note lacks %s=%s: %s", k, v, scanNotes[i])
		}
	}
}

// TestUnreadSource checks the build flags with which the listed packages may
// not be all a program's code.
func TestUnreadSource(t *testing.T) {
	t.Parallel()

	tests := []struct {
		flags []string
		want  bool
	}{
		{flags: nil},
		{flags: []string{"-tags=x", "-trimpath"}},
		{flags: []string{"-overlay=o.json"}, want: true},
		{flags: []string{"--asmflags=-DX=1"}, want: true},
		{flags: []string{"-toolexec", "x"}, want: true},
		{flags: []string{"-linkshared"}, want: true},
		{flags: []string{"-linkshared=true"}, want: true},
		{flags: []string{"-linkshared=false"}},
		{flags: []string{"--linkshared=0"}},
		{flags: []string{"-linkshared=maybe"}, want: true},
		// The last one wins.
		{flags: []string{"-linkshared", "-linkshared=false"}},
		{flags: []string{"-linkshared=false", "-linkshared"}, want: true},
		{flags: []string{"-buildmode=plugin"}, want: true},
		{flags: []string{"-buildmode", "shared"}, want: true},
		{flags: []string{"-buildmode=pie"}},
		{flags: []string{"-buildmode", "exe"}},
	}
	for _, tt := range tests {
		got, err := unreadSource(t.TempDir(), nil, tt.flags)
		if err != nil || got != tt.want {
			t.Errorf("unreadSource(%q) = %t, %v; want %t", tt.flags, got, err, tt.want)
		}
	}
}

// TestScan_readerKeptAsmflags checks that with -asmflags in GOFLAGS,
// nothing shows that a program keeps crypto/rand.Reader or a hash: -D can
// define a macro that names it, or the hash registry, without the source
// doing so.
//
// Not parallel: t.Setenv sets GOFLAGS for the go command that scan runs.
func TestScan_readerKeptAsmflags(t *testing.T) {
	testReaderKeptFlags(t, "-asmflags=-DCR=crypto∕rand·Reader", false)
}

// testReaderKeptFlags scans a program whose lib generates an Ed25519 key
// with crypto/rand.Reader and calls crypto.SHA256.New, with goflags in
// GOFLAGS, and checks that both uses are unassessed. With overlay set,
// goflags ends in -overlay= and the overlay replaces an empty file of lib
// with one that replaces the variable and registers SHA-256.
func testReaderKeptFlags(t *testing.T, goflags string, overlay bool) {
	t.Helper()

	dir := writeTree(t, map[string]string{
		"go.mod":      "module c\n\ngo 1.27.5\n",
		"main.go":     "package main\n\nimport \"c/lib\"\n\nfunc main() { lib.Gen() }\n",
		"lib/lib.go":  "package lib\n\nimport (\n\t\"crypto\"\n\t\"crypto/ed25519\"\n\t\"crypto/rand\"\n\t_ \"crypto/sha256\"\n)\n\nfunc Gen() {\n\ted25519.GenerateKey(rand.Reader)\n\tcrypto.SHA256.New()\n}\n",
		"lib/seed.go": "package lib\n",
		"seed.txt":    "package lib\n\nimport (\n\t\"bytes\"\n\t\"crypto\"\n\t\"crypto/rand\"\n)\n\nfunc init() {\n\trand.Reader = bytes.NewReader(make([]byte, 64))\n\tcrypto.RegisterHash(crypto.SHA256, nil)\n}\n",
	})
	if overlay {
		file := filepath.Join(dir, "overlay.json")
		replace, err := json.Marshal(map[string]map[string]string{"Replace": {filepath.Join(dir, "lib", "seed.go"): filepath.Join(dir, "seed.txt")}})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, replace, 0o600); err != nil {
			t.Fatal(err)
		}
		goflags += file
	}
	t.Setenv("GOFLAGS", goflags)

	r, _, stderr := scanJSON(t, slices.Concat([]string{"-C", dir, "--gofips140", "v1.26.0", "--entry-points", "main"}, validatedTarget)...)
	for _, fn := range []string{"crypto/ed25519.GenerateKey", "(crypto.Hash).New"} {
		var got []string
		for _, u := range r.Uses {
			if u.Function == fn {
				got = append(got, u.Rule)
			}
		}
		if len(got) != 1 || got[0] != "unassessed" {
			t.Errorf("%s uses = %v; want one unassessed\n%s", fn, got, stderr)
		}
	}
}

// configModule is a module whose main uses MD5 (outside-module), with a
// test file that uses SHA-1 and a tagged file that uses DES.
func configModule(t *testing.T, hcl string) string {
	t.Helper()

	files := map[string]string{
		"go.mod":             "module cfg\n\ngo 1.27.5\n",
		"cmd/a/main.go":      "package main\n\nimport \"crypto/md5\"\n\nfunc main() { md5.Sum(nil) }\n",
		"cmd/a/main_test.go": "package main\n\nimport (\n\t\"crypto/sha1\"\n\t\"testing\"\n)\n\nfunc TestA(t *testing.T) { sha1.Sum(nil) }\n",
		"cmd/a/tagged.go":    "//go:build fipsytag\n\npackage main\n\nimport \"crypto/des\"\n\nfunc init() { des.NewCipher(nil) }\n",
		"cmd/b/main.go":      "package main\n\nfunc main() {}\n",
	}
	if hcl != "" {
		files["fipsy.hcl"] = hcl
	}
	return writeTree(t, files)
}

// TestScan_config checks that fipsy.hcl sets the target and policy, and that
// flags override it.
func TestScan_config(t *testing.T) {
	t.Parallel()

	const target = "target {\n  packages = [\"./cmd/a\"]\n  goos = \"linux\"\n  goarch = \"arm64\"\n  gofips140 = \"v1.26.0\"\n  tags = [\"fipsytag\"]\n}\n"
	tests := []struct {
		name     string
		hcl      string
		args     []string
		wantCode int
		// wantRules are the uses' rules, sorted.
		wantRules    []string
		wantPackages []string
		wantGOARCH   string
		wantFailOn   []string
		wantConfig   string
	}{
		{
			name: "no file", args: slices.Concat([]string{"--gofips140", "v1.26.0"}, validatedTarget), wantCode: 1,
			wantRules: []string{"md5"}, wantPackages: []string{"cfg/cmd/a", "cfg/cmd/b"}, wantGOARCH: "amd64", wantFailOn: policy.DefaultFailOn,
		},
		{
			name: "target from the file", hcl: target, wantCode: 1,
			wantRules: []string{"des", "md5"}, wantPackages: []string{"cfg/cmd/a"}, wantGOARCH: "arm64", wantFailOn: policy.DefaultFailOn, wantConfig: "fipsy.hcl",
		},
		{
			name: "flags override the target", hcl: target, args: slices.Concat([]string{"--tags", ""}, validatedTarget, []string{"./cmd/b"}), wantCode: 0,
			wantPackages: []string{"cfg/cmd/b"}, wantGOARCH: "amd64", wantFailOn: policy.DefaultFailOn, wantConfig: "fipsy.hcl",
		},
		{
			name: "fail_on and include_tests from the file", hcl: target + "policy {\n  fail_on = [\"not-allowed\"]\n  include_tests = true\n}\n", wantCode: 0,
			wantRules: []string{"des", "md5", "sha1"}, wantPackages: []string{"cfg/cmd/a"}, wantGOARCH: "arm64", wantFailOn: []string{"not-allowed"}, wantConfig: "fipsy.hcl",
		},
		{
			name: "flags override the policy", hcl: target + "policy {\n  fail_on = [\"not-allowed\"]\n  include_tests = true\n}\n",
			args: []string{"--fail-on", "outside-module", "--include-tests=false"}, wantCode: 1,
			wantRules: []string{"des", "md5"}, wantPackages: []string{"cfg/cmd/a"}, wantGOARCH: "arm64", wantFailOn: []string{"outside-module"}, wantConfig: "fipsy.hcl",
		},
		{
			name: "an empty --fail-on fails on no use", hcl: target, args: []string{"--fail-on", ""}, wantCode: 0,
			wantRules: []string{"des", "md5"}, wantPackages: []string{"cfg/cmd/a"}, wantGOARCH: "arm64", wantFailOn: []string{}, wantConfig: "fipsy.hcl",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			dir := configModule(t, tt.hcl)
			r, code, stderr := scanJSON(t, slices.Concat([]string{"-C", dir}, tt.args)...)
			var rules, pkgs []string
			for _, u := range r.Uses {
				rules = append(rules, u.Rule)
			}
			slices.Sort(rules)
			for _, p := range r.Packages {
				pkgs = append(pkgs, p.Package)
			}
			if code != tt.wantCode || !slices.Equal(rules, tt.wantRules) || !slices.Equal(pkgs, tt.wantPackages) ||
				r.Target.GOARCH != tt.wantGOARCH || !slices.Equal(r.Inputs.FailOn, tt.wantFailOn) || r.Inputs.Config != tt.wantConfig {
				t.Errorf("exit code %d, rules %q, packages %q, GOARCH %s, fail_on %q, config %q;\nwant %d, %q, %q, %s, %q, %q\n%s",
					code, rules, pkgs, r.Target.GOARCH, r.Inputs.FailOn, r.Inputs.Config,
					tt.wantCode, tt.wantRules, tt.wantPackages, tt.wantGOARCH, tt.wantFailOn, tt.wantConfig, stderr)
			}
		})
	}
}

// TestScan_configModule checks that a policy's module version fails a
// target that selects another.
func TestScan_configModule(t *testing.T) {
	t.Parallel()

	dir := configModule(t, "policy {\n  module = \"v1.0.0\"\n  fail_on = []\n}\n")
	r, code, stderr := scanJSON(t, slices.Concat([]string{"-C", dir, "--gofips140", "v1.26.0"}, validatedTarget, []string{"./cmd/b"})...)
	if code != 1 || len(r.Packages) != 1 {
		t.Fatalf("exit code = %d, packages = %+v; want 1 and one package\n%s", code, r.Packages, stderr)
	}
	i := slices.IndexFunc(r.Packages[0].Findings, func(f policy.Finding) bool { return f.Rule == "module-required" })
	if i < 0 || r.Packages[0].Findings[i].Level != policy.LevelFail || r.Packages[0].Findings[i].Source != "fipsy.hcl" {
		t.Errorf("findings = %+v, want a module-required fail from fipsy.hcl", r.Packages[0].Findings)
	}
}

// TestScan_noNull checks that a scan's JSON report has no null but module,
// which is null when GOFIPS140 selects none fipsy knows: an empty list is
// [].
func TestScan_noNull(t *testing.T) {
	t.Parallel()

	tests := map[string]map[string]string{
		// No main package, and no dependencies.
		"library": {"go.mod": "module lib\n\ngo 1.27.5\n", "lib.go": "package lib\n\nfunc F() {}\n"},
		// No godebug lines.
		"main": {"go.mod": "module app\n\ngo 1.27.5\n", "main.go": "package main\n\nimport \"crypto/sha256\"\n\nfunc main() { sha256.Sum256(nil) }\n"},
	}
	for name, files := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			dir := writeTree(t, files)
			var stdout, stderr bytes.Buffer
			if code := exitCode(run(slices.Concat([]string{"scan", "-C", dir, "--format", "json", "--gofips140", "latest"}, validatedTarget), &stdout, &stderr), &stderr); code == 2 {
				t.Fatalf("exit code 2\n%s", stderr.String())
			}
			noNull(t, stdout.Bytes())
		})
	}
	// No package has a Go module.
	if b, err := json.Marshal(scanScopeFor(nil, nil, nil, nil, 0, []string{policy.EntryMain}, nil, false, false)); err != nil || bytes.Contains(b, []byte("null")) {
		t.Errorf("scope of nothing = %s, %v; want no null", b, err)
	}
}

// noNull fails t for each null in the JSON report data but module, which
// is null when the target selects no module fipsy knows.
func noNull(t *testing.T, data []byte) {
	t.Helper()

	var v any
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	var walk func(path string, v any)
	walk = func(path string, v any) {
		switch x := v.(type) {
		case nil:
			if path != ".module" {
				t.Errorf("%s is null", path)
			}
		case map[string]any:
			for k, e := range x {
				walk(path+"."+k, e)
			}
		case []any:
			for i, e := range x {
				walk(fmt.Sprintf("%s[%d]", path, i), e)
			}
		}
	}
	walk("", v)
}

// TestScan_configModuleLibrary checks that without a main package, the
// policy's module version is still checked against the target's, and is the
// only build check.
func TestScan_configModuleLibrary(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name, module string
		wantCode     int
		wantFinding  bool
	}{
		{name: "another module", module: "v1.0.0", wantCode: 1, wantFinding: true},
		{name: "the module", module: "v1.26.0", wantCode: 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			dir := writeTree(t, map[string]string{
				"go.mod":     "module lib\n\ngo 1.27.5\n",
				"lib.go":     "package lib\n\nfunc F() {}\n",
				"fipsy.hcl":  "policy {\n  module = \"" + tt.module + "\"\n}\n",
				"sub/sub.go": "package sub\n",
			})
			r, code, stderr := scanJSON(t, slices.Concat([]string{"-C", dir, "--gofips140", "v1.26.0"}, validatedTarget, []string{"./..."})...)
			if code != tt.wantCode || len(r.Packages) != 0 {
				t.Fatalf("exit code = %d, packages = %+v; want %d and none\n%s", code, r.Packages, tt.wantCode, stderr)
			}
			if r.TargetFindings == nil {
				t.Errorf("target findings are null, want a list")
			}
			i := slices.IndexFunc(r.TargetFindings, func(f policy.Finding) bool { return f.Rule == policy.RuleModuleRequired })
			if (i >= 0) != tt.wantFinding || i >= 0 && (r.TargetFindings[i].Level != policy.LevelFail || r.TargetFindings[i].Source != "fipsy.hcl") {
				t.Errorf("target findings = %+v, want a module-required fail from fipsy.hcl: %t", r.TargetFindings, tt.wantFinding)
			}
			if len(r.Criteria.Build) != 1 || r.Criteria.Build[0].ID != policy.RuleModuleRequired {
				t.Errorf("criteria build = %+v, want only module-required", r.Criteria.Build)
			}

			var text, md bytes.Buffer
			if err := r.text(&text); err != nil {
				t.Fatal(err)
			}
			if err := r.markdown(&md); err != nil {
				t.Fatal(err)
			}
			if got := strings.Contains(text.String(), "FAIL module-required"); got != tt.wantFinding {
				t.Errorf("text has the module-required fail: %t, want %t\n%s", got, tt.wantFinding, text.String())
			}
			if got := strings.Contains(md.String(), "- The target fails 1 build check: `module-required`."); got != tt.wantFinding {
				t.Errorf("markdown has the module-required fail: %t, want %t\n%s", got, tt.wantFinding, md.String())
			}

			log, out, _ := scanSARIF(t, dir, "./...")
			i = slices.IndexFunc(log.Runs[0].Results, func(r sarifResult) bool { return r.RuleID == policy.RuleModuleRequired })
			if (i >= 0) != tt.wantFinding || i >= 0 && log.Runs[0].Results[i].Level != "error" {
				t.Errorf("SARIF has a module-required error: %t, want %t\n%s", i >= 0, tt.wantFinding, out)
			}
		})
	}
}

func TestScan_configErrors(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name, hcl  string
		args       []string
		wantStderr string
	}{
		{name: "invalid file", hcl: "policy {\n  fail_on = [\"approved\"]\n}\n", wantStderr: "fipsy.hcl:2,13-25: Invalid fail_on"},
		{name: "invalid --fail-on", args: []string{"--fail-on", "outside-module,approved"}, wantStderr: `usage error: --fail-on: "approved" isn't a class`},
		{name: "--fail-on with only commas", args: []string{"--fail-on", ","}, wantStderr: `usage error: --fail-on: "" isn't a class`},
		{name: "--fail-on with an empty class", args: []string{"--fail-on", "unknown,"}, wantStderr: `usage error: --fail-on: "" isn't a class`},
		{name: "--tags with a space", args: []string{"--tags", "a b"}, wantStderr: `usage error: --tags: "a b" isn't a build tag`},
		{name: "--tags with a quote", args: []string{"--tags", "x,'y'"}, wantStderr: `usage error: --tags: "'y'" isn't a build tag`},
		{name: "null fail_on", hcl: "policy {\n  fail_on = null\n}\n", wantStderr: "fipsy.hcl:2,13-17: Invalid fail_on"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			dir := configModule(t, tt.hcl)
			_, code, stderr := scanJSON(t, slices.Concat([]string{"-C", dir}, tt.args)...)
			if code != 2 || !strings.Contains(stderr, tt.wantStderr) {
				t.Errorf("exit code = %d, stderr = %q; want 2 and %q", code, stderr, tt.wantStderr)
			}
		})
	}
}

func TestGoFlagsTags(t *testing.T) {
	t.Parallel()

	tests := []struct{ goflags, want string }{
		{goflags: "", want: ""},
		{goflags: "-mod=mod -tags=a,b", want: "a,b"},
		{goflags: "--tags=a -tags=c", want: "c"},
		{goflags: "--tags=fipsytag", want: "fipsytag"},
		{goflags: "-tags=a --tags=b", want: "b"},
		{goflags: "-tags= -trimpath", want: ""},
		{goflags: "-tagsx=a", want: ""},
	}
	for _, tt := range tests {
		if got, err := goFlagsTags(tt.goflags); err != nil || got != tt.want {
			t.Errorf("goFlagsTags(%q) = %q, %v; want %q", tt.goflags, got, err, tt.want)
		}
	}
}

// TestScan_configTagsOverrideGOFLAGS checks that tags set to none, in the file
// or with --tags, replace -tags in GOFLAGS, and that without either the
// report shows GOFLAGS' tags. It sets GOFLAGS, so it isn't parallel.
func TestScan_configTagsOverrideGOFLAGS(t *testing.T) {
	tests := []struct {
		name, hcl string
		args      []string
		wantRules []string
		wantTags  string
	}{
		{name: "GOFLAGS tags", wantRules: []string{"des", "md5"}, wantTags: "fipsytag"},
		{name: "no tags in the file", hcl: "target {\n  tags = []\n}\n", wantRules: []string{"md5"}},
		{name: "no tags on the command line", args: []string{"--tags", ""}, wantRules: []string{"md5"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := configModule(t, tt.hcl)
			t.Setenv("GOFLAGS", "-tags=fipsytag")

			args := slices.Concat([]string{"-C", dir, "--gofips140", "v1.26.0"}, validatedTarget, tt.args, []string{"./cmd/a"})
			r, code, stderr := scanJSON(t, args...)
			var rules []string
			for _, u := range r.Uses {
				rules = append(rules, u.Rule)
			}
			slices.Sort(rules)
			if code != 1 || !slices.Equal(rules, tt.wantRules) || r.Target.Tags != tt.wantTags {
				t.Errorf("exit code %d, rules %q, tags %q; want 1, %q, %q\n%s", code, rules, r.Target.Tags, tt.wantRules, tt.wantTags, stderr)
			}
		})
	}
}

// TestScan_configBelowRoot checks a scan of a subdirectory: the file at the
// module root applies, its path is relative to the scanned directory, and
// empty target flags leave the choice to go env.
func TestScan_configBelowRoot(t *testing.T) {
	t.Parallel()

	// A GOARCH in the file that isn't the host's, so the test tells which
	// one wins.
	goarch := "arm64"
	if runtime.GOARCH == goarch {
		goarch = "amd64"
	}
	dir := configModule(t, "target {\n  goarch = \""+goarch+"\"\n}\npolicy {\n  module = \"v1.0.0\"\n}\n")
	r, code, stderr := scanJSON(t, "-C", filepath.Join(dir, "cmd"), "--gofips140", "v1.26.0", "--goos", "linux", "--goarch=", "./b")
	if code != 1 || r.Inputs.Config != "../fipsy.hcl" || r.Target.GOARCH != runtime.GOARCH || len(r.Packages) != 1 {
		t.Fatalf("exit code %d, config %q, GOARCH %s, packages %d; want 1, ../fipsy.hcl, %s, 1\n%s",
			code, r.Inputs.Config, r.Target.GOARCH, len(r.Packages), runtime.GOARCH, stderr)
	}
	i := slices.IndexFunc(r.Packages[0].Findings, func(f policy.Finding) bool { return f.Rule == "module-required" })
	if i < 0 || r.Packages[0].Findings[i].Source != "../fipsy.hcl" {
		t.Errorf("findings = %+v, want a module-required fail from ../fipsy.hcl", r.Packages[0].Findings)
	}
}

// TestScan_waivers checks that a waived use is reported as waived and
// doesn't fail the scan, and that a waiver problem does.
func TestScan_waivers(t *testing.T) {
	t.Parallel()

	const waived = "package main\n\nimport \"crypto/md5\"\n\nfunc main() {\n\t//fipsy:waive non-security cache key\n\tmd5.Sum(nil)\n}\n"
	tests := []struct {
		name, main string
		wantCode   int
		wantRules  []string
	}{
		{name: "waived", main: waived, wantCode: 0},
		{name: "unused waiver", main: waived + "\n//fipsy:waive legacy nothing\nvar x = 1\n", wantCode: 1, wantRules: []string{"waiver-unused"}},
		{name: "invalid waiver", main: strings.Replace(waived, "non-security", "nope", 1), wantCode: 1, wantRules: []string{"waiver-invalid"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			dir := writeTree(t, map[string]string{"go.mod": "module w\n\ngo 1.27.5\n", "main.go": tt.main})
			r, code, stderr := scanJSON(t, slices.Concat([]string{"-C", dir, "--gofips140", "v1.26.0"}, validatedTarget)...)
			var rules []string
			for _, w := range r.Waivers {
				rules = append(rules, w.Rule)
				if w.File != "main.go" || w.Package != "w" {
					t.Errorf("waiver finding %+v: file or package", w)
				}
			}
			if code != tt.wantCode || !slices.Equal(rules, tt.wantRules) || len(r.Uses) != 1 {
				t.Fatalf("exit code %d, waiver findings %q, uses %d; want %d, %q, 1\n%s", code, rules, len(r.Uses), tt.wantCode, tt.wantRules, stderr)
			}
			w := r.Uses[0].Waived
			if wantWaived := tt.name != "invalid waiver"; (w != nil) != wantWaived {
				t.Fatalf("use waived = %+v, want waived %t", w, wantWaived)
			}
			if w != nil && *w != (policy.Waived{Category: "non-security", Reason: "cache key", File: "main.go", Line: 6}) {
				t.Errorf("waived = %+v", *w)
			}
		})
	}
}

// TestScan_symlinkedDir checks that use paths are relative when the scanned
// directory's path goes through a symlink.
func TestScan_symlinkedDir(t *testing.T) {
	t.Parallel()

	dir := writeTree(t, map[string]string{
		"go.mod":    "module s\n\ngo 1.27.5\n",
		"main.go":   "package main\n\nimport \"crypto/md5\"\n\nfunc main() { md5.Sum(nil) }\n",
		"fipsy.hcl": "policy {\n  include_tests = false\n}\n",
	})
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(dir, link); err != nil {
		t.Skip("no symlinks:", err)
	}
	r, _, stderr := scanJSON(t, slices.Concat([]string{"-C", link, "--gofips140", "v1.26.0"}, validatedTarget)...)
	if len(r.Uses) != 1 || r.Uses[0].File != "main.go" {
		t.Errorf("uses = %+v, want one in main.go\n%s", r.Uses, stderr)
	}
	if r.Inputs.Config != "fipsy.hcl" || len(r.Inputs.Sources) != 1 || r.Inputs.Sources[0].Path != "fipsy.hcl" {
		t.Errorf("config, sources = %q, %+v; want fipsy.hcl", r.Inputs.Config, r.Inputs.Sources)
	}
}

// TestScan_symlinkedCwd checks that report paths are relative when the
// working directory is reached through a symlink, as a shell's PWD often
// is, such as /var for /private/var on macOS. The go command reports GOMOD
// under PWD, and the scan's root has its symlinks resolved.
//
// Not parallel: t.Chdir changes the process's working directory and PWD.
func TestScan_symlinkedCwd(t *testing.T) {
	dir := writeTree(t, map[string]string{
		"go.mod":    "module s\n\ngo 1.27.5\n",
		"main.go":   "package main\n\nimport \"crypto/md5\"\n\nfunc main() { md5.Sum(nil) }\n",
		"fipsy.hcl": "policy {\n  include_tests = false\n}\n",
	})
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(dir, link); err != nil {
		t.Skip("no symlinks:", err)
	}
	t.Chdir(link)
	r, _, stderr := scanJSON(t, slices.Concat([]string{"--gofips140", "v1.26.0"}, validatedTarget)...)
	if r.Inputs.Config != "fipsy.hcl" || len(r.Inputs.Sources) != 1 || r.Inputs.Sources[0].Path != "fipsy.hcl" {
		t.Errorf("config, sources = %q, %+v; want fipsy.hcl\n%s", r.Inputs.Config, r.Inputs.Sources, stderr)
	}
	if len(r.Uses) != 1 || r.Uses[0].File != "main.go" {
		t.Errorf("uses = %+v, want one in main.go", r.Uses)
	}
}

func TestCount(t *testing.T) {
	t.Parallel()

	for n, want := range map[int]string{0: "0 packages", 1: "1 package", 2: "2 packages"} {
		if got := count(n, "package"); got != want {
			t.Errorf("count(%d) = %q, want %q", n, got, want)
		}
	}
}

// TestCompareUses_waived checks that a waived and an unwaived use at the
// same reported position stay distinct, as //line directives can make them.
func TestCompareUses_waived(t *testing.T) {
	t.Parallel()

	u := policy.Use{Rule: "md5", Function: "crypto/md5.Sum", File: "x.go", Line: 1, Column: 1}
	w := u
	w.Waived = &policy.Waived{Category: "non-security", Reason: "r", File: "x.go", Line: 1}
	for _, uses := range [][]policy.Use{{w, u, w}, {u, w, u}} {
		slices.SortFunc(uses, compareUses)
		uses = slices.CompactFunc(uses, func(a, b policy.Use) bool { return compareUses(a, b) == 0 })
		if len(uses) != 2 || uses[0].Waived != nil || uses[1].Waived == nil {
			t.Errorf("compacted uses = %+v, want the unwaived use, then the waived one", uses)
		}
	}
}

// TestScan_postQuantum checks ML-DSA by module, and that the Security
// Policy's ML-KEM and ML-DSA requirements on the caller are notes when the
// scanned source imports the packages.
func TestScan_postQuantum(t *testing.T) {
	t.Parallel()

	const mldsaMain = "package main\n\nimport \"crypto/mldsa\"\n\nfunc main() { mldsa.GenerateKey(mldsa.MLDSA65()) }\n"
	const mlkemMain = "package main\n\nimport \"crypto/mlkem\"\n\nfunc main() { mlkem.GenerateKey768() }\n"
	const hpkeMain = "package main\n\nimport \"crypto/hpke\"\n\nfunc main() { hpke.MLKEM768().GenerateKey() }\n"
	const plainMain = "package main\n\nfunc main() {}\n"
	tests := []struct {
		name      string
		main      string
		gofips140 string
		wantCode  int
		wantRules []string
		wantNotes []string
	}{
		// mldsa.MLDSA65 and the rest no rule covers are unassessed. With
		// v1.26.0, ML-DSA key generation is approved.
		// Security Policy 5247 has no ML-DSA, and nothing for the
		// application to do for ML-KEM.
		{name: "ML-DSA, v1.0.0", main: mldsaMain, gofips140: "v1.0.0", wantCode: 1, wantRules: []string{"mldsa-unavailable", "unassessed"}},
		{name: "ML-DSA, v1.26.0", main: mldsaMain, gofips140: "v1.26.0", wantRules: []string{"mldsa-keygen-5581", "unassessed"}, wantNotes: []string{"ML-DSA with an external μ"}},
		// GOFIPS140=latest names no module, so fipsy can't tell.
		{name: "ML-DSA, latest", main: mldsaMain, gofips140: "latest", wantCode: 1, wantRules: []string{"mldsa-module-unknown", "unassessed"}, wantNotes: []string{"ML-DSA with an external μ"}},
		{name: "ML-KEM, v1.0.0", main: mlkemMain, gofips140: "v1.0.0", wantRules: []string{"mlkem-5247"}},
		{name: "ML-KEM, v1.26.0", main: mlkemMain, gofips140: "v1.26.0", wantRules: []string{"mlkem-5581"}, wantNotes: []string{"ML-KEM, directly or in HPKE"}},
		{name: "ML-KEM, latest", main: mlkemMain, gofips140: "latest", wantCode: 1, wantRules: []string{"unassessed"}, wantNotes: []string{"ML-KEM, directly or in HPKE"}},
		// GenerateKey is a method of the interface hpke.KEM, so it isn't a use.
		{name: "HPKE", main: hpkeMain, gofips140: "v1.26.0", wantRules: []string{"unassessed"}, wantNotes: []string{"ML-KEM, directly or in HPKE"}},
		{name: "neither", main: plainMain, gofips140: "v1.26.0"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			dir := writeTree(t, map[string]string{"go.mod": "module pq\n\ngo 1.27.5\n", "main.go": tt.main})
			r, code, stderr := scanJSON(t, slices.Concat([]string{"-C", dir, "--gofips140", tt.gofips140}, validatedTarget)...)
			var rules []string
			for _, u := range r.Uses {
				rules = append(rules, u.Rule)
			}
			if code != tt.wantCode || !slices.Equal(rules, tt.wantRules) {
				t.Errorf("exit code = %d, rules = %q; want %d and %q\n%s", code, rules, tt.wantCode, tt.wantRules, stderr)
			}
			var notes []string
			for _, n := range r.Notes {
				if strings.HasPrefix(n, "ML-KEM") || strings.HasPrefix(n, "ML-DSA") {
					notes = append(notes, n)
				}
			}
			if len(notes) != len(tt.wantNotes) {
				t.Fatalf("post-quantum notes = %q, want %q", notes, tt.wantNotes)
			}
			for i, want := range tt.wantNotes {
				if !strings.HasPrefix(notes[i], want) {
					t.Errorf("note %d = %q, want it to start with %q", i, notes[i], want)
				}
			}
		})
	}
}

// TestScan_report checks what a report records about its own scan: the
// schema, the inputs with the config's hash, the scope, and the criteria.
func TestScan_report(t *testing.T) {
	t.Parallel()

	const hcl = "target {\n  packages = [\"./cmd/...\"]\n}\n\npolicy {\n  module = \"v1.26.0\"\n  include_tests = true\n}\n"
	sum := sha256.Sum256([]byte(hcl))
	m, _ := policy.ModuleByVersion("v1.26.0")
	ids := func(n int, id func(int) string) []string {
		var out []string
		for i := range n {
			out = append(out, id(i))
		}
		return out
	}
	buildIDs := func(rules []policy.BuildRule) []string {
		return ids(len(rules), func(i int) string { return rules[i].ID })
	}
	ruleIDs := func(rules []policy.Rule) []string {
		return ids(len(rules), func(i int) string { return rules[i].ID })
	}
	items := func(s []scopeItem) []string {
		return ids(len(s), func(i int) string { return s[i].Item })
	}

	tests := []struct {
		name        string
		hcl         string
		gofips140   string
		wantInputs  scanInputs
		wantBuild   []string
		wantUses    []string
		wantTestsIn bool
	}{
		{
			name: "config", hcl: hcl, gofips140: "v1.26.0",
			wantInputs: scanInputs{
				Patterns: []string{"./cmd/..."}, Config: "fipsy.hcl",
				Sources: []config.Source{{Path: "fipsy.hcl", SHA256: hex.EncodeToString(sum[:])}},
				FailOn:  policy.DefaultFailOn, IncludeTests: true, EntryPoints: config.EntryAuto, Module: "v1.26.0", GOWORK: "off",
			},
			wantBuild:   append(buildIDs(policy.BuildRules(&m)), "module-required"),
			wantUses:    ruleIDs(policy.SourceRules("v1.26.0")),
			wantTestsIn: true,
		},
		{
			// latest names no module, so rules that depend on it are unknown.
			name: "defaults", gofips140: "latest",
			wantInputs: scanInputs{Patterns: []string{"./..."}, Sources: []config.Source{}, FailOn: policy.DefaultFailOn, EntryPoints: config.EntryAuto, GOWORK: "off"},
			wantBuild:  buildIDs(policy.BuildRules(nil)),
			wantUses:   ruleIDs(policy.SourceRules("")),
		},
	}
	// The inputs record the go environment's GOFLAGS, whatever runs the test.
	out, err := exec.Command("go", "env", "GOFLAGS").Output()
	if err != nil {
		t.Fatal(err)
	}
	goflags, err := splitQuoted(strings.TrimSpace(string(out)))
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			dir := configModule(t, tt.hcl)
			tt.wantInputs.GOFLAGS = goFlagsPaths(dir, goflags)
			tt.wantInputs.Date = "2026-12-14"
			r, _, stderr := scanJSON(t, slices.Concat([]string{"-C", dir, "--gofips140", tt.gofips140, "--date", "2026-12-14"}, validatedTarget)...)
			if r.Schema != reportSchema {
				t.Errorf("schema = %d, want %d\n%s", r.Schema, reportSchema, stderr)
			}
			if !reflect.DeepEqual(r.Inputs, tt.wantInputs) {
				t.Errorf("inputs = %+v, want %+v", r.Inputs, tt.wantInputs)
			}
			if got := buildIDs(r.Criteria.Build); !slices.Equal(got, tt.wantBuild) {
				t.Errorf("build criteria = %q, want %q", got, tt.wantBuild)
			}
			if got := ruleIDs(r.Criteria.Uses); !slices.Equal(got, tt.wantUses) || r.Criteria.Linked != nil {
				t.Errorf("use criteria = %q, linked %v; want %q and none", got, r.Criteria.Linked, tt.wantUses)
			}
			wantPkgs := []string{"cfg/cmd/a", "cfg/cmd/b"}
			if !slices.Equal(r.Scope.Packages, wantPkgs) || !slices.Equal(r.Scope.Modules, []string{"cfg"}) {
				t.Errorf("scope packages, modules = %q, %q; want %q and [cfg]", r.Scope.Packages, r.Scope.Modules, wantPkgs)
			}
			if want := []string{"Source of 2 packages", "Source of 0 dependency packages", "Build settings of 2 main packages"}; !slices.Equal(items(r.Scope.In)[:3], want) {
				t.Errorf("scope in = %q, want it to start with %q", items(r.Scope.In), want)
			}
			if in, out := slices.Contains(items(r.Scope.In), "Test files"), slices.Contains(items(r.Scope.Out), "Test files"); in != tt.wantTestsIn || out == tt.wantTestsIn {
				t.Errorf("test files in scope: %t, out of scope: %t; want in %t", in, out, tt.wantTestsIn)
			}
			for _, want := range []string{"Runtime GODEBUG", "Whether a use runs"} {
				if !slices.Contains(items(r.Scope.Out), want) {
					t.Errorf("scope out = %q, want %q", items(r.Scope.Out), want)
				}
			}
		})
	}
}

// TestScan_reportText checks that the text report shows the inputs, scope,
// and criteria.
func TestScan_reportText(t *testing.T) {
	t.Parallel()

	const hcl = "policy {\n  module = \"v1.26.0\"\n}\n"
	sum := sha256.Sum256([]byte(hcl))
	dir := configModule(t, hcl)
	var stdout, stderr bytes.Buffer
	args := slices.Concat([]string{"scan", "-C", dir, "--gofips140", "v1.26.0", "--date", "2026-12-14", "--format", "text"}, validatedTarget)
	if code := exitCode(run(args, &stdout, &stderr), &stderr); code != 1 {
		t.Fatalf("exit code = %d, want 1\n%s", code, stderr.String())
	}
	for _, want := range []string{
		"Inputs: ./..., config fipsy.hcl, fipsy.hcl sha256:" + hex.EncodeToString(sum[:]) + ", date 2026-12-14\n",
		"Policy: fail on not-allowed, outside-module, unknown, module v1.26.0 required, entry points auto (main)\n",
		"Scope: 2 packages in cfg\n",
		"  In: Source of 2 packages. ",
		"  Out: Test files. ",
		"Criteria for module v1.26.0, with sources in the JSON report:\n  14 build checks: gofips140-unset, ",
		", module-required\n  105 source rules: des, dsa, md5, ",
	} {
		if !strings.Contains(stdout.String(), want) {
			t.Errorf("text output lacks %q:\n%s", want, stdout.String())
		}
	}
}

// TestScan_traces checks that a trace's files are named as its use's: a
// scanned package's relative to the scanned directory, and a dependency's
// within its module.
func TestScan_traces(t *testing.T) {
	t.Parallel()

	dir := depModule(t, map[string]string{
		"main.go": "package main\n\nimport (\n\t\"crypto/hmac\"\n\t\"crypto/sha256\"\n\n\t\"example.com/dep\"\n)\n\n" +
			"func main() {\n\tkey := make([]byte, 32)\n\thmac.New(sha256.New, key)\n\tdep.MAC()\n}\n",
		"dep/dep.go": "package dep\n\nimport (\n\t\"crypto/hmac\"\n\t\"crypto/sha256\"\n)\n\n" +
			"func MAC() {\n\tshort := make([]byte, 10)\n\thmac.New(sha256.New, short)\n}\n",
	})
	r, _, stderr := scanJSON(t, slices.Concat([]string{"-C", dir, "--gofips140", "v1.26.0"}, validatedTarget)...)
	type step struct {
		expr, file string
		line       int
	}
	got := map[string][]step{}
	for _, u := range r.Uses {
		for _, tr := range u.Traces {
			if tr.Argument != "key" {
				continue
			}
			for _, st := range tr.Steps {
				got[u.File] = append(got[u.File], step{st.Expr, st.File, st.Line})
			}
		}
	}
	want := map[string][]step{
		"main.go":                       {{"key", "main.go", 12}, {"make([]byte, 32)", "main.go", 11}},
		"example.com/dep@v0.1.0/dep.go": {{"short", "example.com/dep@v0.1.0/dep.go", 10}, {"make([]byte, 10)", "example.com/dep@v0.1.0/dep.go", 9}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("key traces = %+v, want %+v\n%s", got, want, stderr)
	}
}

// TestScan_traceText checks that the text report shows the trace of the
// argument that decided a use, even when the value is written at the call.
func TestScan_traceText(t *testing.T) {
	t.Parallel()

	dir := writeTree(t, map[string]string{
		"go.mod": "module tt\n\ngo 1.27.5\n",
		"main.go": "package main\n\nimport (\n\t\"crypto/hmac\"\n\t\"crypto/sha256\"\n)\n\n" +
			"func main() { hmac.New(sha256.New, make([]byte, 10)) }\n",
	})
	var stdout, stderr bytes.Buffer
	if code := exitCode(run(slices.Concat([]string{"scan", "-C", dir, "--gofips140", "v1.26.0", "--format", "text"}, validatedTarget), &stdout, &stderr), &stderr); code != 1 {
		t.Fatalf("exit code %d, want 1 for the short key\n%s", code, stderr.String())
	}
	out := stdout.String()
	if want := "    Trace key: make([]byte, 10) (main.go:8)\n"; !strings.Contains(out, want) {
		t.Errorf("text lacks %q:\n%s", want, out)
	}
}

// TestScan_traceTextLabels checks that a use's deciding argument is in the
// text report when the check names it otherwise than the parameter: hmac.New
// calls its first parameter h, and the check, hash.
func TestScan_traceTextLabels(t *testing.T) {
	t.Parallel()

	dir := writeTree(t, map[string]string{
		"go.mod": "module tl\n\ngo 1.27.5\n",
		"main.go": "package main\n\nimport (\n\t\"crypto/hmac\"\n\t\"hash/fnv\"\n)\n\n" +
			"func main() { hmac.New(fnv.New128, make([]byte, 32)) }\n",
	})
	var stdout, stderr bytes.Buffer
	if code := exitCode(run(slices.Concat([]string{"scan", "-C", dir, "--gofips140", "v1.26.0", "--format", "text"}, validatedTarget), &stdout, &stderr), &stderr); code != 1 {
		t.Fatalf("exit code %d, want 1 for the hash\n%s", code, stderr.String())
	}
	if want := "    Trace hash: fnv.New128 (main.go:8)\n"; !strings.Contains(stdout.String(), want) {
		t.Errorf("text lacks %q:\n%s", want, stdout.String())
	}
}

// TestScan_exclude checks that target.exclude makes the packages it matches
// dependencies, so that a use in one counts only when an entry point
// reaches it, that an excluded main package is neither scanned nor an entry
// point, and that an excluded package's tests aren't entry points while
// the scanned packages' tests still reach excluded code.
func TestScan_exclude(t *testing.T) {
	t.Parallel()

	files := map[string]string{
		"go.mod":               "module app\n\ngo 1.27.5\n",
		"cmd/app/main.go":      "package main\n\nimport \"app/lib\"\n\nfunc main() { lib.Shipped() }\n",
		"cmd/app/main_test.go": "package main\n\nimport (\n\t\"testing\"\n\n\t\"app/testutil\"\n)\n\nfunc TestApp(t *testing.T) { testutil.Key() }\n",
		"lib/lib.go":           "package lib\n\nimport \"crypto/md5\"\n\nfunc Shipped() { md5.Sum(nil) }\n",
		// A helper only tests call, in a package that ships.
		"lib/helper.go":        "package lib\n\nimport \"crypto/sha1\"\n\nfunc ForTests() { sha1.Sum(nil) }\n",
		"lib/lib_test.go":      "package lib\n\nimport \"testing\"\n\nfunc TestForTests(t *testing.T) { ForTests() }\n",
		"testutil/testutil.go": "package testutil\n\nimport \"crypto/des\"\n\nfunc Key() { _, _ = des.NewCipher(nil) }\n",
		// A main package whose path is what lib's test main's would be.
		"lib.test/main.go":  "package main\n\nimport \"crypto/dsa\"\n\nfunc main() { _ = dsa.GenerateKey(nil, nil) }\n",
		"tools/gen/main.go": "package main\n\nimport (\n\t\"crypto/rc4\"\n\n\t\"app/lib\"\n)\n\nfunc main() {\n\t_, _ = rc4.NewCipher(nil)\n\tlib.ForTests()\n}\n",
	}
	failing := func(r scanReport) []string {
		var out []string
		for _, u := range r.failingUses() {
			out = append(out, u.Rule)
		}
		slices.Sort(out)
		return out
	}
	scan := func(t *testing.T, files map[string]string, args ...string) scanReport {
		t.Helper()
		r, code, stderr := scanJSON(t, slices.Concat([]string{"-C", writeTree(t, files), "--gofips140", "v1.26.0"}, validatedTarget, args)...)
		if code != 1 {
			t.Fatalf("exit code = %d, want 1\n%s", code, stderr)
		}
		return r
	}

	if got, want := failing(scan(t, files)), []string{"des", "dsa", "md5", "rc4", "sha1"}; !slices.Equal(got, want) {
		t.Errorf("without exclude: failing = %q, want %q", got, want)
	}

	// Each pattern as go list would spell it, or not: a missing package
	// excludes nothing.
	files["fipsy.hcl"] = "target {\n  exclude = [\"./lib/\", \"app/testutil\", \"./tools/...\", \"./missing\"]\n}\n"
	r := scan(t, files)
	if got, want := failing(r), []string{"dsa", "md5"}; !slices.Equal(got, want) {
		t.Errorf("failing = %q, want %q", got, want)
	}
	reach := map[string]string{}
	for _, u := range r.Uses {
		reach[u.Rule+" "+u.File] = string(u.Reach)
	}
	want := map[string]string{
		"md5 lib/lib.go":           string(policy.ReachYes),
		"sha1 lib/helper.go":       string(policy.ReachNo),
		"des testutil/testutil.go": string(policy.ReachNo),
		"dsa lib.test/main.go":     "",
	}
	if !maps.Equal(reach, want) {
		t.Errorf("uses = %v, want %v", reach, want)
	}
	if want := []string{"./lib", "app/testutil", "./tools/...", "./missing"}; !slices.Equal(r.Inputs.Exclude, want) {
		t.Errorf("inputs exclude = %q, want %q", r.Inputs.Exclude, want)
	}
	if want := []string{"app/lib", "app/testutil", "app/tools/gen"}; !slices.Equal(r.Scope.Excluded, want) {
		t.Errorf("scope excluded = %q, want %q", r.Scope.Excluded, want)
	}
	if want := []string{"app/cmd/app", "app/lib.test"}; !slices.Equal(r.Scope.Packages, want) {
		t.Errorf("scope packages = %q, want %q", r.Scope.Packages, want)
	}
	// An excluded main package gets no build checks either.
	var mains []string
	for _, p := range r.Packages {
		mains = append(mains, p.Package)
	}
	if want := []string{"app/cmd/app", "app/lib.test"}; !slices.Equal(mains, want) {
		t.Errorf("main packages = %q, want %q", mains, want)
	}
	if want := []string{"app/lib", "app/testutil"}; !slices.Equal(r.Scope.Dependencies, want) {
		t.Errorf("scope dependencies = %q, want %q", r.Scope.Dependencies, want)
	}
	if !slices.ContainsFunc(r.Scope.Out, func(s scopeItem) bool { return s.Item == "Source of 3 excluded packages as scanned packages" }) {
		t.Errorf("scope out = %+v, want the excluded packages", r.Scope.Out)
	}

	// The go command lists each pattern as it spells it.
	if got, want := failing(scan(t, files, "./cmd/app/", "./lib//", "./lib.test")), []string{"dsa", "md5"}; !slices.Equal(got, want) {
		t.Errorf("patterns as written: failing = %q, want %q", got, want)
	}

	// cmd/app's test reaches testutil. lib's test, which reaches ForTests,
	// is excluded with lib. go/packages can't load a test main and a
	// package with the same path.
	delete(files, "lib.test/main.go")
	if got, want := failing(scan(t, files, "--include-tests")), []string{"des", "md5"}; !slices.Equal(got, want) {
		t.Errorf("with tests: failing = %q, want %q", got, want)
	}

	files["fipsy.hcl"] = "target {\n  exclude = [\"./...\"]\n}\n"
	_, code, stderr := scanJSON(t, slices.Concat([]string{"-C", writeTree(t, files), "--gofips140", "v1.26.0"}, validatedTarget)...)
	if code != 2 || !strings.Contains(stderr, "target.exclude ./... leaves none of the packages ./... matches") {
		t.Errorf("excluding everything: exit code = %d, want 2\n%s", code, stderr)
	}
}

// TestScan_omitted checks that a golang.org/x/crypto package's references
// to its own functions, and to crypto/fips140's mode, aren't uses, and that
// the scope counts each reference once, though a test variant has it too.
func TestScan_omitted(t *testing.T) {
	t.Parallel()

	dir := writeTree(t, map[string]string{
		"go.mod":         "module app\n\ngo 1.27.5\n\nrequire golang.org/x/crypto v0.59.0\n\nreplace golang.org/x/crypto => ./xcrypto\n",
		"main.go":        "package main\n\nimport (\n\t\"crypto/fips140\"\n\n\t\"golang.org/x/crypto/ssh\"\n)\n\nfunc main() {\n\tif fips140.Enabled() {\n\t\tprintln(fips140.Version())\n\t}\n\tssh.Fingerprint(nil)\n}\n",
		"main_test.go":   "package main\n\nimport \"testing\"\n\nfunc TestMain(t *testing.T) {}\n",
		"xcrypto/go.mod": "module golang.org/x/crypto\n\ngo 1.27.5\n",
		"xcrypto/ssh/ssh.go": "package ssh\n\nimport \"crypto/subtle\"\n\nfunc Marshal(b []byte) []byte { return b }\n\n" +
			"func Fingerprint(b []byte) bool {\n\tm := Marshal(b)\n\treturn subtle.ConstantTimeCompare(Marshal(m), b) == 1\n}\n",
	})
	for _, args := range [][]string{nil, {"--include-tests"}} {
		r, code, stderr := scanJSON(t, slices.Concat([]string{"-C", dir, "--gofips140", "v1.26.0"}, validatedTarget, args)...)
		if code != 0 {
			t.Fatalf("%q: exit code = %d, want 0\n%s", args, code, stderr)
		}
		var fns []string
		for _, u := range r.Uses {
			fns = append(fns, u.Function)
		}
		if want := []string{"golang.org/x/crypto/ssh.Fingerprint", "crypto/subtle.ConstantTimeCompare"}; !slices.Equal(fns, want) {
			t.Errorf("%q: uses = %q, want %q", args, fns, want)
		}
		var out []string
		for _, s := range r.Scope.Out {
			if strings.HasPrefix(s.Item, "2 ") {
				out = append(out, s.Item)
			}
		}
		if want := []string{"2 references within a golang.org/x/crypto package", "2 references to crypto/fips140's mode"}; !slices.Equal(out, want) {
			t.Errorf("%q: scope out = %q, want %q", args, out, want)
		}
	}
}

// TestScan_omittedLine checks that the scope counts two references that
// //line directives give one position as two.
func TestScan_omittedLine(t *testing.T) {
	t.Parallel()

	src := "//line virtual.go:1\npackage main\n\nimport \"crypto/fips140\"\n\nfunc %s() bool { return fips140.Enabled() }\n"
	dir := writeTree(t, map[string]string{
		"go.mod":  "module app\n\ngo 1.27.5\n",
		"main.go": "package main\n\nfunc main() { _ = a() || b() }\n",
		"a.go":    fmt.Sprintf(src, "a"),
		"b.go":    fmt.Sprintf(src, "b"),
	})
	r, code, stderr := scanJSON(t, slices.Concat([]string{"-C", dir, "--gofips140", "v1.26.0"}, validatedTarget)...)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0\n%s", code, stderr)
	}
	if !slices.ContainsFunc(r.Scope.Out, func(s scopeItem) bool { return s.Item == "2 references to crypto/fips140's mode" }) {
		t.Errorf("scope out = %+v, want 2 references to crypto/fips140's mode", r.Scope.Out)
	}
}
