package main

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
)

// vetBinary builds fipsy-vet once for the tests that run it.
var vetBinary = sync.OnceValues(func() (string, error) {
	dir, err := os.MkdirTemp("", "fipsy-vet")
	if err != nil {
		return "", err
	}
	bin := filepath.Join(dir, "fipsy-vet")
	out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput()
	if err != nil {
		return "", errors.New(string(out))
	}
	return bin, nil
})

func TestMain(m *testing.M) {
	code := m.Run()
	if bin, err := vetBinary(); err == nil {
		if err := os.RemoveAll(filepath.Dir(bin)); err != nil {
			fmt.Fprintln(os.Stderr, "removing fipsy-vet:", err)
		}
	}
	os.Exit(code)
}

// writeModule writes files under a new temporary directory and returns it.
func writeModule(t *testing.T, files map[string]string) string {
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

const mainGo = `package main

import (
	"crypto/md5"
	"crypto/sha1"
)

func main() {
	md5.Sum(nil) //fipsy:waive non-security cache key
	sha1.Sum(nil)
}
`

const testGo = `package main

import (
	"crypto/md5"
	"testing"
)

func TestMD5(t *testing.T) { md5.New() }
`

// run runs fipsy-vet in dir, standalone or under go vet, with args, and
// returns its exit code and output. Each run has its own build cache, because go vet
// caches results by source, not by fipsy.hcl.
func run(t *testing.T, dir string, goVet bool, args ...string) (int, string) {
	t.Helper()

	return runPattern(t, dir, goVet, "./...", args...)
}

// runPattern is run with pattern in place of ./....
func runPattern(t *testing.T, dir string, goVet bool, pattern string, args ...string) (int, string) {
	t.Helper()

	// Arguments that look like KEY=VALUE are environment variables.
	var env []string
	args = slices.DeleteFunc(slices.Clone(args), func(a string) bool {
		if k, _, ok := strings.Cut(a, "="); ok && k != "" && !strings.HasPrefix(k, "-") {
			env = append(env, a)
			return true
		}
		return false
	})

	bin, err := vetBinary()
	if err != nil {
		t.Fatalf("building fipsy-vet: %v", err)
	}
	var cmd *exec.Cmd
	if goVet {
		cmd = exec.Command("go", slices.Concat([]string{"vet", "-vettool=" + bin}, args, []string{pattern})...)
	} else {
		cmd = exec.Command(bin, slices.Concat(args, []string{pattern})...)
	}
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOCACHE="+t.TempDir(), "GOFLAGS=", "GOPROXY=off", "GOTOOLCHAIN=local", "GOWORK=off")
	cmd.Env = append(cmd.Env, env...)
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	switch {
	case err == nil:
		return 0, string(out)
	case errors.As(err, &exit):
		return exit.ExitCode(), string(out)
	}
	t.Fatalf("running fipsy-vet: %v", err)
	return 0, ""
}

// mldsaGo calls ML-DSA, which only module v1.26.0 has.
const mldsaGo = "package main\n\nimport \"crypto/mldsa\"\n\nfunc main() { mldsa.GenerateKey(mldsa.MLDSA65()) }\n"

// sha3HashGo makes SHA3-256 with (crypto.Hash).New, which an old
// golang.org/x/crypto/sha3 in the build would replace.
const sha3HashGo = "package main\n\nimport (\n\t\"crypto\"\n\t_ \"crypto/sha3\"\n)\n\nfunc main() {\n\t_ = crypto.SHA3_256.New()\n}\n"

// vetCase is a module that fipsy-vet checks and what it should report.
type vetCase struct {
	name  string
	files map[string]string
	args  []string
	// want and notWant are substrings of the output.
	want, notWant []string
	// failed means diagnostics, and errored an analysis error, which exits
	// 1 standalone too.
	failed, errored bool
	// standalone skips go vet, for settings that both modes read the same
	// way. Each go vet run builds the module again.
	standalone bool
}

// TestVet runs fipsy-vet standalone and under go vet. Standalone, it exits
// 3 for diagnostics, as multichecker does. go vet exits 1.
func TestVet(t *testing.T) {
	t.Parallel()

	tests := []vetCase{
		{
			name:    "defaults",
			want:    []string{"main.go:10:7: crypto/sha1.Sum (outside-module)"},
			notWant: []string{"md5"},
			failed:  true,
		},
		{
			name:  "fail_on from fipsy.hcl",
			files: map[string]string{"fipsy.hcl": "policy {\n  fail_on = [\"not-allowed\"]\n}\n"},
		},
		{
			name:   "include_tests from fipsy.hcl",
			files:  map[string]string{"fipsy.hcl": "policy {\n  include_tests = true\n}\n"},
			want:   []string{"main_test.go:8:34: crypto/md5.New (outside-module)", "crypto/sha1.Sum"},
			failed: true,
		},
		{
			name:   "invalid waiver",
			files:  map[string]string{"bad.go": "package main\n\n//fipsy:waive nope reason\nvar _ = 1\n"},
			want:   []string{`bad.go:3:1: "nope" isn't a waiver category`, "crypto/sha1.Sum"},
			failed: true,
		},
		{
			name:    "waiver block",
			files:   map[string]string{"fipsy.hcl": "waiver \"hashes\" {\n  uses     = [\"crypto/sha1.Sum\"]\n  category = \"non-security\"\n  reason   = \"A cache key.\"\n  owner    = \"@team\"\n}\n"},
			notWant: []string{"sha1"},
		},
		{
			// A package at a time can't show a block matches nothing, so
			// vet reports an expired block at each use it matches.
			name:   "expired waiver block",
			files:  map[string]string{"fipsy.hcl": "waiver \"hashes\" {\n  uses     = [\"crypto/sha1.Sum\"]\n  category = \"non-security\"\n  reason   = \"A cache key.\"\n  owner    = \"@team\"\n  expires  = \"2020-01-01\"\n}\n"},
			want:   []string{`main.go:10:7: Waiver "hashes" expired on 2020-01-01`, "main.go:10:7: crypto/sha1.Sum (outside-module)"},
			failed: true,
		},
		{
			name:    "waiver block before its expiry",
			files:   map[string]string{"fipsy.hcl": "waiver \"hashes\" {\n  uses     = [\"crypto/sha1.Sum\"]\n  category = \"non-security\"\n  reason   = \"A cache key.\"\n  owner    = \"@team\"\n  expires  = \"2020-01-01\"\n}\n"},
			args:    []string{"-fipsy.date=2020-01-01"},
			notWant: []string{"sha1", "expired"},
		},
		{
			name:    "bad -fipsy.date",
			args:    []string{"-fipsy.date=today"},
			want:    []string{`-fipsy.date "today" isn't a date`},
			errored: true,
		},
		{
			// crypto/cipher's own modes implement cipher.Block and
			// cipher.Stream, but they're the module's.
			name:    "a standard library package",
			args:    []string{"crypto/cipher"},
			want:    []string{"crypto/sha1.Sum"},
			notWant: []string{"outside the standard library"},
			failed:  true,
		},
		{
			// Only GOROOT's std module is the standard library.
			name: "a module named std",
			files: map[string]string{
				"go.mod":       "module std\n\ngo 1.27.5\n",
				"main.go":      "//go:build ignore\n\npackage main\n",
				"main_test.go": "//go:build ignore\n\npackage main\n",
				"sub/sub.go": "package sub\n\ntype digest struct{}\n\n" +
					"func (digest) Write(p []byte) (int, error) { return len(p), nil }\n" +
					"func (digest) Sum(b []byte) []byte         { return b }\n" +
					"func (digest) Reset()                      {}\n" +
					"func (digest) Size() int                   { return 0 }\n" +
					"func (digest) BlockSize() int              { return 1 }\n",
			},
			want:   []string{"sub/sub.go:6:15: (std/sub.digest).Sum (unknown)"},
			failed: true,
		},
		{
			name:    "unused waiver block",
			files:   map[string]string{"fipsy.hcl": "waiver \"nothing\" {\n  uses     = [\"crypto/des.NewCipher\"]\n  category = \"legacy\"\n  reason   = \"Old data.\"\n  owner    = \"@team\"\n}\n"},
			want:    []string{"crypto/sha1.Sum"},
			notWant: []string{"nothing"},
			failed:  true,
		},
		{
			name:  "-fipsy.config",
			files: map[string]string{"other.hcl": "policy {\n  fail_on = []\n}\n"},
			args:  []string{"-fipsy.config=other.hcl"},
		},
		{
			// Since Go 1.17, go.mod lists every module that provides a
			// package to the build, so no x/crypto/sha3 can register SHA-3.
			name:       "SHA-3 from crypto.Hash without x/crypto",
			standalone: true,
			files:      map[string]string{"main.go": sha3HashGo},
			notWant:    []string{"SHA3_256"},
		},
		{
			// Before Go 1.17, go.mod needn't list an indirect dependency.
			name:       "SHA-3 from crypto.Hash with go 1.16",
			standalone: true,
			files:      map[string]string{"go.mod": "module demo\n\ngo 1.16\n", "main.go": sha3HashGo},
			want:       []string{"main.go:9:22: (crypto.Hash).New with crypto.SHA3_256 (unknown)"},
			failed:     true,
		},
		{
			// In GOPATH mode, go.mod doesn't choose the build's packages.
			name:       "SHA-3 from crypto.Hash in GOPATH mode",
			standalone: true,
			files:      map[string]string{"main.go": sha3HashGo},
			args:       []string{"GO111MODULE=off"},
			want:       []string{"main.go:9:22: (crypto.Hash).New with crypto.SHA3_256 (unknown)"},
			failed:     true,
		},
		{
			// A dependency's go.mod lists its own build's modules, not the
			// main module's.
			name: "SHA-3 from crypto.Hash in a dependency",
			files: map[string]string{
				"go.mod":     "module demo\n\ngo 1.27.5\n\nrequire example.com/lib v0.0.0\n\nreplace example.com/lib => ./lib\n",
				"main.go":    "package main\n\nimport \"example.com/lib\"\n\nfunc main() { lib.F() }\n",
				"lib/go.mod": "module example.com/lib\n\ngo 1.27.5\n",
				"lib/lib.go": "package lib\n\nimport (\n\t\"crypto\"\n\t_ \"crypto/sha3\"\n)\n\nfunc F() {\n\t_ = crypto.SHA3_256.New()\n}\n",
			},
			args:   []string{"example.com/lib"},
			want:   []string{"lib.go:9:22: (crypto.Hash).New with crypto.SHA3_256 (unknown)"},
			failed: true,
		},
		{
			name:       "ML-DSA with target module v1.0.0",
			standalone: true,
			files: map[string]string{
				"fipsy.hcl": "target {\n  gofips140 = \"v1.0.0\"\n}\n",
				"main.go":   mldsaGo,
			},
			want:   []string{"main.go:5:21: crypto/mldsa.GenerateKey (not-allowed)"},
			failed: true,
		},
		{
			name:       "ML-DSA with policy module v1.26.0",
			standalone: true,
			files: map[string]string{
				"fipsy.hcl": "policy {\n  module = \"v1.26.0\"\n}\n",
				"main.go":   mldsaGo,
			},
			notWant: []string{"mldsa"},
		},
		{
			name:       "ML-DSA with no module",
			standalone: true,
			files:      map[string]string{"main.go": mldsaGo},
			want:       []string{"main.go:5:21: crypto/mldsa.GenerateKey (unknown)"},
			failed:     true,
		},
		{
			name:       "target and policy modules disagree",
			standalone: true,
			files: map[string]string{
				"fipsy.hcl": "target {\n  gofips140 = \"v1.0.0-c2097c7c\"\n}\n\npolicy {\n  module = \"v1.26.0\"\n}\n",
				"main.go":   mldsaGo,
			},
			want:    []string{`target.gofips140 "v1.0.0-c2097c7c" selects v1.0.0, but policy.module requires v1.26.0`},
			errored: true,
		},
		{
			// latest builds with the toolchain's own code, not a module.
			name:       "latest target and a policy module",
			standalone: true,
			files: map[string]string{
				"fipsy.hcl": "target {\n  gofips140 = \"latest\"\n}\n\npolicy {\n  module = \"v1.0.0\"\n}\n",
				"main.go":   mldsaGo,
			},
			want:    []string{`target.gofips140 "latest" selects no module fipsy knows, but policy.module requires v1.0.0`},
			errored: true,
		},
		{
			name:       "ML-DSA with a latest target",
			standalone: true,
			files: map[string]string{
				"fipsy.hcl": "target {\n  gofips140 = \"latest\"\n}\n",
				"main.go":   mldsaGo,
			},
			want:   []string{"main.go:5:21: crypto/mldsa.GenerateKey (unknown)"},
			failed: true,
		},
		{
			name:       "snapshot the toolchain doesn't have",
			standalone: true,
			files:      map[string]string{"fipsy.hcl": "target {\n  gofips140 = \"v1.26.0-typo\"\n}\n", "main.go": mldsaGo},
			want:       []string{`target.gofips140: GOFIPS140 "v1.26.0-typo" isn't a module snapshot in this Go toolchain`},
			errored:    true,
		},
		{
			name:       "unknown GOFIPS140 alias",
			standalone: true,
			files:      map[string]string{"fipsy.hcl": "target {\n  gofips140 = \"nope\"\n}\n"},
			want:       []string{`target.gofips140: GOFIPS140 "nope" isn't a module snapshot in this Go toolchain`},
			errored:    true,
		},
		{
			name:    "invalid fipsy.hcl",
			files:   map[string]string{"fipsy.hcl": "policy {\n  fail_on = [\"approved\"]\n}\n"},
			want:    []string{`fipsy.hcl:2,13-25: Invalid fail_on`},
			errored: true,
		},
	}
	// What certified selects depends on the toolchain: v1.0.0 on Go 1.27.
	certified, err := targetModule("certified")
	if err != nil {
		t.Fatal(err)
	}
	other := "v1.26.0"
	if certified == other {
		other = "v1.0.0"
	}
	conflict := vetCase{
		name: "certified target and policy module disagree",
		files: map[string]string{
			"fipsy.hcl": "target {\n  gofips140 = \"certified\"\n}\n\npolicy {\n  module = \"" + other + "\"\n}\n",
			"main.go":   mldsaGo,
		},
		want:       []string{`target.gofips140 "certified" selects ` + certified + ", but policy.module requires " + other},
		errored:    true,
		standalone: true,
	}
	withCertified := conflict
	withCertified.name = "ML-DSA with a certified target"
	withCertified.files = map[string]string{"fipsy.hcl": "target {\n  gofips140 = \"certified\"\n}\n", "main.go": mldsaGo}
	withCertified.errored = false
	if certified == "v1.26.0" {
		withCertified.want, withCertified.notWant = nil, []string{"mldsa"}
	} else {
		withCertified.want, withCertified.failed = []string{"main.go:5:21: crypto/mldsa.GenerateKey (not-allowed)"}, true
	}
	tests = append(tests, conflict, withCertified)

	for _, tt := range tests {
		for _, goVet := range []bool{false, true} {
			if goVet && tt.standalone {
				continue
			}
			name := tt.name + "/standalone"
			if goVet {
				name = tt.name + "/go vet"
			}
			t.Run(name, func(t *testing.T) {
				t.Parallel()

				files := map[string]string{"go.mod": "module demo\n\ngo 1.27.5\n", "main.go": mainGo, "main_test.go": testGo}
				maps.Copy(files, tt.files)
				dir := writeModule(t, files)
				args := slices.Clone(tt.args)
				for i, a := range args {
					// A relative -fipsy.config is relative to where the tool
					// runs, which go vet sets to each package's directory.
					if v, ok := strings.CutPrefix(a, "-fipsy.config="); ok {
						args[i] = "-fipsy.config=" + filepath.Join(dir, v)
					}
				}
				code, out := run(t, dir, goVet, args...)
				wantCode := 0
				switch {
				case tt.errored, tt.failed && goVet:
					wantCode = 1
				case tt.failed:
					wantCode = 3
				}
				if code != wantCode {
					t.Errorf("exit code = %d, want %d\n%s", code, wantCode, out)
				}
				for _, w := range tt.want {
					if !strings.Contains(out, w) {
						t.Errorf("output doesn't have %q\n%s", w, out)
					}
				}
				for _, w := range tt.notWant {
					if strings.Contains(out, w) {
						t.Errorf("output has %q\n%s", w, out)
					}
				}
			})
		}
	}
}

func TestBuildDeps(t *testing.T) {
	t.Parallel()

	module := writeModule(t, map[string]string{"go.mod": `module m

go 1.27.5

require (
	golang.org/x/crypto v0.43.0
	example.com/a v1.0.0
	example.com/b v1.0.0
	example.com/c v1.2.0
	example.com/d v1.0.0
)

replace example.com/a => example.com/a v1.1.0

// A replacement for another module's replacement doesn't chain.
replace example.com/b => example.com/d v2.0.0

// A replacement for exactly the required version wins over a wildcard,
// in either order.
replace example.com/c => ../wildcard

replace example.com/c v1.2.0 => example.com/c v1.3.0

replace golang.org/x/crypto v0.1.0 => golang.org/x/crypto v0.59.0

replace example.com/unused => ../unused
`})
	workspace := writeModule(t, map[string]string{
		"go.work": `go 1.27.5

use (
	./a
	./b
	./crypto
)

replace example.com/r => ../work-r
`,
		"a/go.mod": "module a\n\ngo 1.27.5\n\nrequire (\n\tgolang.org/x/crypto v0.43.0\n\texample.com/r v1.0.0\n)\n\nreplace example.com/r => ../mod-r\n",
		"b/go.mod": "module b\n\ngo 1.27.5\n\nrequire golang.org/x/crypto v0.59.0\n",
		// A local x/crypto, which is a main module of the workspace.
		"crypto/go.mod": "module golang.org/x/crypto\n\ngo 1.27.5\n",
	})
	old := writeModule(t, map[string]string{"go.mod": "module old\n\ngo 1.16\n\nrequire golang.org/x/crypto v0.43.0\n"})
	none := writeModule(t, map[string]string{"go.mod": "module none\n"})
	oldWorkspace := writeModule(t, map[string]string{
		"go.work":  "go 1.27.5\n\nuse (\n\t./a\n\t./b\n)\n",
		"a/go.mod": "module a\n\ngo 1.27.5\n",
		"b/go.mod": "module b\n\ngo 1.16\n",
	})
	tests := []struct {
		name, mod, work string
		want            map[string]string
		wantAll         bool
	}{
		{
			name: "module", mod: module, wantAll: true,
			want: map[string]string{
				// The replacement is for another version.
				"golang.org/x/crypto": "v0.43.0",
				"m":                   "",
				"example.com/a":       "v1.1.0",
				"example.com/b":       "=> example.com/d v2.0.0",
				"example.com/c":       "v1.3.0",
				"example.com/d":       "v1.0.0",
			},
		},
		{
			// The workspace can select versions no go.mod lists.
			name: "workspace", mod: filepath.Join(workspace, "a"), work: filepath.Join(workspace, "go.work"),
			want: map[string]string{
				// The workspace has x/crypto's source, which has no version,
				// whatever its modules require.
				"golang.org/x/crypto": "",
				// go.work's replacement comes first.
				"example.com/r": "=> ../work-r",
				"a":             "",
				"b":             "",
			},
		},
		// Before go 1.17, go.mod needn't list every module in the build. A
		// go.mod without a go directive is go 1.16.
		{name: "go 1.16", mod: old, want: map[string]string{"golang.org/x/crypto": "v0.43.0", "old": ""}},
		{name: "no go directive", mod: none, want: map[string]string{"none": ""}},
		{
			name: "workspace with a go 1.16 module", mod: filepath.Join(oldWorkspace, "a"), work: filepath.Join(oldWorkspace, "go.work"),
			want: map[string]string{"a": "", "b": ""},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, all, err := buildDeps(tt.mod, tt.work)
			if err != nil {
				t.Fatal(err)
			}
			if !maps.Equal(got, tt.want) || all != tt.wantAll {
				t.Errorf("buildDeps = %v, %t; want %v, %t", got, all, tt.want, tt.wantAll)
			}
		})
	}
}

// TestFindRoots sets GOWORK, so it isn't parallel.
func TestFindRoots(t *testing.T) {
	dir := writeModule(t, map[string]string{
		"go.work":       "go 1.27.5\n\nuse ./m\n",
		"m/go.mod":      "module m\n",
		"m/pkg/x.go":    "package pkg\n",
		"other/go.work": "go 1.27.5\n",
	})
	m, pkg := filepath.Join(dir, "m"), filepath.Join(dir, "m", "pkg")
	other := filepath.Join(dir, "other", "go.work")
	tests := []struct {
		name, gowork, dir string
		mod, work         string
	}{
		{name: "workspace", dir: pkg, mod: m, work: filepath.Join(dir, "go.work")},
		{name: "GOWORK=off", gowork: "off", dir: pkg, mod: m},
		{name: "GOWORK path", gowork: other, dir: pkg, mod: m, work: other},
		{name: "no module", dir: filepath.Join(dir, "other")},
		{name: "no directory"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("GOWORK", tt.gowork)
			mod, work := findRoots(tt.dir)
			if mod != tt.mod || work != tt.work {
				t.Errorf("findRoots(%s) = %s, %s; want %s, %s", tt.dir, mod, work, tt.mod, tt.work)
			}
		})
	}
}

// TestVet_noGoOnPath checks that under go vet, fipsy-vet resolves a
// GOFIPS140 alias with the toolchain that go vet runs, from the GOROOT it
// sets, without a go command on PATH.
func TestVet_noGoOnPath(t *testing.T) {
	t.Parallel()

	files := map[string]string{
		"go.mod":    "module demo\n\ngo 1.27.5\n",
		"fipsy.hcl": "target {\n  gofips140 = \"certified\"\n}\n",
		"main.go":   mldsaGo,
	}
	certified, err := targetModule("certified")
	if err != nil {
		t.Fatal(err)
	}
	code, out := run(t, writeModule(t, files), true, "PATH="+t.TempDir())
	if strings.Contains(out, "finding GOROOT") || (certified == "v1.26.0") != (code == 0) {
		t.Errorf("exit code = %d with certified selecting %s\n%s", code, certified, out)
	}
}

// TestVet_cgo checks that a cgo-only package, whose analyzed files are
// generated in a build directory, gets its module's fipsy.hcl.
func TestVet_cgo(t *testing.T) {
	t.Parallel()

	if _, err := exec.LookPath("cc"); err != nil {
		t.Skip("no C compiler:", err)
	}
	for _, goVet := range []bool{false, true} {
		t.Run(fmt.Sprintf("go vet %t", goVet), func(t *testing.T) {
			t.Parallel()

			dir := writeModule(t, map[string]string{
				"go.mod":    "module cgo\n\ngo 1.27.5\n",
				"fipsy.hcl": "policy {\n  fail_on = []\n}\n",
				"c/c.go":    "package c\n\n// int one(void) { return 1; }\nimport \"C\"\n\nimport \"crypto/md5\"\n\nfunc F() { md5.Sum(nil); _ = C.one() }\n",
			})
			if code, out := run(t, dir, goVet, "CGO_ENABLED=1"); code != 0 {
				t.Errorf("exit code = %d, want 0: fail_on = [] from fipsy.hcl\n%s", code, out)
			}
		})
	}
}

// TestBuildDeps_workspaceVersions checks that a workspace without a module's
// source gets the highest version its modules require.
func TestBuildDeps_workspaceVersions(t *testing.T) {
	t.Parallel()

	dir := writeModule(t, map[string]string{
		"go.work":  "go 1.27.5\n\nuse (\n\t./a\n\t./b\n)\n",
		"a/go.mod": "module a\n\ngo 1.27.5\n\nrequire golang.org/x/crypto v0.43.0\n",
		"b/go.mod": "module b\n\ngo 1.27.5\n\nrequire golang.org/x/crypto v0.59.0\n",
	})
	got, _, err := buildDeps(filepath.Join(dir, "a"), filepath.Join(dir, "go.work"))
	if err != nil {
		t.Fatal(err)
	}
	if v := got["golang.org/x/crypto"]; v != "v0.59.0" {
		t.Errorf("x/crypto = %q, want v0.59.0", v)
	}
}

// TestBuildDeps_modfile checks that -modfile in GOFLAGS picks the module
// file, from the environment or from the go env file when GOFLAGS is empty.
// It sets GOFLAGS, so it isn't parallel.
func TestBuildDeps_modfile(t *testing.T) {
	tests := []struct{ name, goflags, envFile string }{
		{name: "environment", goflags: "-modfile=alt.mod"},
		{name: "go env file", envFile: "GOFLAGS=-modfile=alt.mod\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := writeModule(t, map[string]string{
				"go.mod":  "module m\n\ngo 1.27.5\n\nrequire golang.org/x/crypto v0.59.0\n",
				"alt.mod": "module m\n\ngo 1.27.5\n\nrequire golang.org/x/crypto v0.43.0\n",
			})
			goenv := filepath.Join(t.TempDir(), "env")
			if err := os.WriteFile(goenv, []byte(tt.envFile), 0o600); err != nil {
				t.Fatal(err)
			}
			t.Setenv("GOENV", goenv)
			t.Setenv("GOFLAGS", tt.goflags)
			t.Setenv("GOPROXY", "off")
			t.Setenv("GOWORK", "off")
			got, _, err := buildDeps(dir, "")
			if err != nil {
				t.Fatal(err)
			}
			if v := got["golang.org/x/crypto"]; v != "v0.43.0" {
				t.Errorf("x/crypto = %q, want v0.43.0 from alt.mod", v)
			}
		})
	}
}

// TestVet_relativeConfig checks that a relative -fipsy.config is relative
// to the current directory standalone, and an error under go vet, which runs
// the tool in each package's directory. sub has its own other.hcl, which a
// relative path there would name instead.
func TestVet_relativeConfig(t *testing.T) {
	t.Parallel()

	for _, goVet := range []bool{false, true} {
		t.Run(fmt.Sprintf("go vet %t", goVet), func(t *testing.T) {
			t.Parallel()

			dir := writeModule(t, map[string]string{
				"go.mod":        "module demo\n\ngo 1.27.5\n",
				"other.hcl":     "policy {\n  fail_on = []\n}\n",
				"sub/sub.go":    "package sub\n\nimport \"crypto/md5\"\n\nfunc F() { md5.Sum(nil) }\n",
				"sub/other.hcl": "policy {\n  fail_on = [\"outside-module\"]\n}\n",
			})
			code, out := run(t, dir, goVet, "--fipsy.config=other.hcl")
			want, wantCode := "", 0
			if goVet {
				want, wantCode = `-fipsy.config "other.hcl" is relative`, 1
			}
			if code != wantCode || !strings.Contains(out, want) {
				t.Errorf("exit code = %d, want %d and %q\n%s", code, wantCode, want, out)
			}
		})
	}
}

// TestVet_cachedConfig checks that go vet doesn't print a cached result
// after a change to fipsy.hcl or a waiver file: each change is a new tool
// ID, so go vet runs fipsy-vet again. The runs share a build cache. go vet
// runs in the module's root, or in a workspace's root, which has no go.mod,
// or analyzes a module with its own config: one that a local directory
// replaces, or a workspace's module outside the workspace's directory.
func TestVet_cachedConfig(t *testing.T) {
	t.Parallel()

	waiver := "waiver \"hashes\" {\n  uses     = [\"crypto/sha1.Sum\"]\n  category = \"non-security\"\n  reason   = \"A cache key.\"\n  owner    = \"@team\"\n}\n"
	for _, tt := range []struct {
		name, dir, pattern, conf string
		files                    map[string]string
		env                      string
	}{
		{name: "module", pattern: "./...", files: map[string]string{"go.mod": "module demo\n\ngo 1.27.5\n", "main.go": mainGo}, env: "GOWORK=off"},
		{
			name: "workspace", pattern: "./m/...",
			files: map[string]string{"go.work": "go 1.27.5\n\nuse ./m\n", "m/go.mod": "module demo\n\ngo 1.27.5\n", "m/main.go": mainGo},
			env:   "GOWORK=",
		},
		{
			name: "local replacement", dir: "app", pattern: "example.com/lib", conf: "lib/",
			files: map[string]string{
				"app/go.mod":  "module app\n\ngo 1.27.5\n\nrequire example.com/lib v0.1.0\n\nreplace example.com/lib => ../lib\n",
				"app/main.go": "package main\n\nimport \"example.com/lib\"\n\nfunc main() { lib.F() }\n",
				"lib/go.mod":  "module example.com/lib\n\ngo 1.27.5\n",
				"lib/lib.go":  "package lib\n\nimport \"crypto/sha1\"\n\nfunc F() { sha1.Sum(nil) }\n",
			},
			env: "GOWORK=off",
		},
		{
			name: "workspace module outside the workspace", dir: "work", pattern: "example.com/lib", conf: "lib/",
			files: map[string]string{
				"work/go.work":     "go 1.27.5\n\nuse (\n\t./app\n\t../lib\n)\n",
				"work/app/go.mod":  "module app\n\ngo 1.27.5\n",
				"work/app/main.go": "package main\n\nimport \"example.com/lib\"\n\nfunc main() { lib.F() }\n",
				"lib/go.mod":       "module example.com/lib\n\ngo 1.27.5\n",
				"lib/lib.go":       "package lib\n\nimport \"crypto/sha1\"\n\nfunc F() { sha1.Sum(nil) }\n",
			},
			env: "GOWORK=",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			tt.files[tt.conf+"fipsy.hcl"], tt.files[tt.conf+"waivers.hcl"] = "waiver_files = [\"waivers.hcl\"]\n", waiver
			dir := writeModule(t, tt.files)
			cache := "GOCACHE=" + t.TempDir()
			for _, st := range []struct {
				name, file, data string
				wantCode         int
			}{
				{name: "waived", wantCode: 0},
				{name: "waiver file changed", file: "waivers.hcl", data: "", wantCode: 1},
				{name: "fipsy.hcl changed", file: "fipsy.hcl", data: "policy {\n  fail_on = []\n}\n", wantCode: 0},
			} {
				if st.file != "" {
					if err := os.WriteFile(filepath.Join(dir, filepath.FromSlash(tt.conf+st.file)), []byte(st.data), 0o600); err != nil {
						t.Fatal(err)
					}
				}
				if code, out := runPattern(t, filepath.Join(dir, tt.dir), true, tt.pattern, cache, tt.env); code != st.wantCode {
					t.Errorf("%s: exit code = %d, want %d\n%s", st.name, code, st.wantCode, out)
				}
			}
		})
	}
}

// TestToolID checks that the build ID that -V=full prints changes with the
// executable, with fipsy.hcl, and with a waiver file, and is the same for
// the same files.
func TestToolID(t *testing.T) {
	t.Parallel()

	dir := writeModule(t, map[string]string{
		"go.mod":      "module demo\n\ngo 1.27.5\n",
		"exe":         "one",
		"fipsy.hcl":   "waiver_files = [\"waivers.hcl\"]\n",
		"waivers.hcl": "",
	})
	exe := filepath.Join(dir, "exe")
	id := func() string {
		t.Helper()

		got, err := toolID(exe, dir)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	seen := map[string]string{"first": id()}
	if again := id(); again != seen["first"] {
		t.Errorf("same files: build ID %s, then %s", seen["first"], again)
	}
	for _, change := range []struct {
		name, file, data string
		remove           bool
	}{
		{name: "executable", file: "exe", data: "two"},
		{name: "waiver file", file: "waivers.hcl", data: "# changed\n"},
		{name: "fipsy.hcl", file: "fipsy.hcl", data: "waiver_files = [\"waivers.hcl\"]\n# changed\n"},
		{name: "a broken waiver file", file: "waivers.hcl", data: "waiver {"},
		{name: "no fipsy.hcl", file: "fipsy.hcl", remove: true},
	} {
		path := filepath.Join(dir, change.file)
		var err error
		if change.remove {
			err = os.Remove(path)
		} else {
			err = os.WriteFile(path, []byte(change.data), 0o600)
		}
		if err != nil {
			t.Fatal(err)
		}
		got := id()
		for name, prev := range seen {
			if got == prev {
				t.Errorf("after %s: build ID %s, the same as after %s", change.name, got, name)
			}
		}
		seen[change.name] = got
	}
}

// TestVet_spacedPath checks that go vet runs fipsy-vet installed in a
// directory whose name has a space. go vet splits the -V=full line on
// white space and needs "version" in the second field.
func TestVet_spacedPath(t *testing.T) {
	t.Parallel()

	bin, err := vetBinary()
	if err != nil {
		t.Fatalf("building fipsy-vet: %v", err)
	}
	data, err := os.ReadFile(bin) //nolint:gosec // G304: the fipsy-vet the test built.
	if err != nil {
		t.Fatal(err)
	}
	spaced := filepath.Join(t.TempDir(), "Ada Lovelace", "fipsy-vet")
	if err := os.MkdirAll(filepath.Dir(spaced), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(spaced, data, 0o700); err != nil { //nolint:gosec // G306: an executable.
		t.Fatal(err)
	}
	cmd := exec.Command("go", "vet", "-vettool="+spaced, "./...")
	cmd.Dir = writeModule(t, map[string]string{
		"go.mod":  "module demo\n\ngo 1.27.5\n",
		"main.go": mainGo,
	})
	cmd.Env = append(os.Environ(), "GOCACHE="+t.TempDir(), "GOFLAGS=", "GOPROXY=off", "GOTOOLCHAIN=local", "GOWORK=off")
	out, err := cmd.CombinedOutput()
	if !strings.Contains(string(out), "crypto/sha1") {
		t.Errorf("go vet: %v, no sha1 diagnostic\n%s", err, out)
	}
}

// TestVet_cfgPackage checks that a standalone run whose last package
// pattern ends in .cfg isn't taken for go vet's: go vet passes one .cfg
// file and nothing else.
func TestVet_cfgPackage(t *testing.T) {
	t.Parallel()

	dir := writeModule(t, map[string]string{
		"go.mod":     "module demo\n\ngo 1.27.5\n",
		"other.hcl":  "policy {\n  fail_on = []\n}\n",
		"a/a.go":     "package a\n",
		"x.cfg/x.go": "package x\n\nimport \"crypto/md5\"\n\nfunc F() { md5.Sum(nil) }\n",
	})
	bin, err := vetBinary()
	if err != nil {
		t.Fatalf("building fipsy-vet: %v", err)
	}
	cmd := exec.Command(bin, "--fipsy.config=other.hcl", "./a", "./x.cfg")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOCACHE="+t.TempDir(), "GOFLAGS=", "GOPROXY=off", "GOTOOLCHAIN=local", "GOWORK=off")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Errorf("fipsy-vet ./a ./x.cfg: %v, want success with fail_on = [] from other.hcl\n%s", err, out)
	}
}

// TestVet_lineDirective checks that a //line directive in an ordinary file
// can't point fipsy-vet at another module's fipsy.hcl.
func TestVet_lineDirective(t *testing.T) {
	t.Parallel()

	for _, goVet := range []bool{false, true} {
		t.Run(fmt.Sprintf("go vet %t", goVet), func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()
			files := map[string]string{
				"go.mod":          "module demo\n\ngo 1.27.5\n",
				"main.go":         mainGo,
				"other/go.mod":    "module other\n\ngo 1.27.5\n",
				"other/fipsy.hcl": "policy {\n  fail_on = []\n}\n",
				// First in file order, so the old lookup took it.
				"a.go": "//line " + filepath.Join(dir, "other", "generated.go") + ":1\npackage main\n",
			}
			for name, data := range files {
				path := filepath.Join(dir, filepath.FromSlash(name))
				if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			code, out := run(t, dir, goVet)
			if code == 0 || !strings.Contains(out, "crypto/sha1.Sum") {
				t.Errorf("exit code = %d, want the sha1 diagnostic from demo's defaults\n%s", code, out)
			}
		})
	}
}
