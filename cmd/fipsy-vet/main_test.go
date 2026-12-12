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

// run runs fipsy-vet in dir, standalone or under go vet, and returns its
// exit code and output. Each run has its own build cache, because go vet
// caches results by source, not by fipsy.hcl.
func run(t *testing.T, dir string, goVet bool, args ...string) (int, string) {
	t.Helper()

	bin, err := vetBinary()
	if err != nil {
		t.Fatalf("building fipsy-vet: %v", err)
	}
	var cmd *exec.Cmd
	if goVet {
		cmd = exec.Command("go", slices.Concat([]string{"vet", "-vettool=" + bin}, args, []string{"./..."})...)
	} else {
		cmd = exec.Command(bin, slices.Concat(args, []string{"./..."})...)
	}
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOCACHE="+t.TempDir(), "GOFLAGS=", "GOPROXY=off", "GOTOOLCHAIN=local", "GOWORK=off")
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

// TestVet runs fipsy-vet standalone and under go vet. Standalone, it exits
// 3 for diagnostics, as multichecker does. go vet exits 1.
func TestVet(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		files map[string]string
		args  []string
		// want and notWant are substrings of the output.
		want, notWant []string
		// failed means diagnostics, and errored an analysis error, which
		// exits 1 standalone too.
		failed, errored bool
	}{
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
			name:  "-fipsy.config",
			files: map[string]string{"other.hcl": "policy {\n  fail_on = []\n}\n"},
			args:  []string{"-fipsy.config=other.hcl"},
		},
		{
			name:    "invalid fipsy.hcl",
			files:   map[string]string{"fipsy.hcl": "policy {\n  fail_on = [\"approved\"]\n}\n"},
			want:    []string{`fipsy.hcl:2,13-25: Invalid fail_on`},
			errored: true,
		},
	}
	for _, tt := range tests {
		for _, goVet := range []bool{false, true} {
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

func TestGoModDeps(t *testing.T) {
	t.Parallel()

	dir := writeModule(t, map[string]string{"go.mod": `module m

go 1.27.5

require (
	golang.org/x/crypto v0.59.0
	example.com/a v1.0.0
	example.com/b v1.0.0
	example.com/c v1.2.0
)

replace example.com/a => example.com/a v1.1.0

replace example.com/b => ../b

replace example.com/c v1.0.0 => example.com/c v9.9.9

replace example.com/unused => ../unused
`})
	got, err := goModDeps(dir)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"golang.org/x/crypto": "v0.59.0",
		"example.com/a":       "v1.1.0",
		"example.com/b":       "=> ../b",
		// The replacement is for another version.
		"example.com/c": "v1.2.0",
	}
	if !maps.Equal(got, want) {
		t.Errorf("goModDeps = %v, want %v", got, want)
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
	tests := []struct {
		name, gowork, dir string
		mod, root         string
	}{
		{name: "workspace", dir: pkg, mod: m, root: dir},
		{name: "GOWORK=off", gowork: "off", dir: pkg, mod: m, root: m},
		{name: "GOWORK path", gowork: filepath.Join(dir, "other", "go.work"), dir: pkg, mod: m, root: filepath.Join(dir, "other")},
		{name: "no module", dir: filepath.Join(dir, "other"), mod: "", root: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("GOWORK", tt.gowork)
			mod, root := findRoots(tt.dir)
			if mod != tt.mod || root != tt.root {
				t.Errorf("findRoots(%s) = %s, %s; want %s, %s", tt.dir, mod, root, tt.mod, tt.root)
			}
		})
	}
}
