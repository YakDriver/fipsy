package main

import (
	"bytes"
	"debug/elf"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"testing"
)

// buildHello builds testdata/hello for linux/amd64 with GOFIPS140 set.
func buildHello(t *testing.T, gofips140 string) string {
	t.Helper()
	return buildFixture(t, "hello", map[string]string{"GOFIPS140": gofips140})
}

// fixtureEnv is the default build environment for fixtures: linux/amd64
// without cgo, so results don't depend on the host. Fixtures are inspected,
// never run.
var fixtureEnv = map[string]string{"GOFIPS140": "v1.26.0", "GOOS": "linux", "GOARCH": "amd64", "CGO_ENABLED": "0"}

// buildFixture builds testdata/<name> in a subprocess, so the test process's
// environment is never changed. env overrides fixtureEnv, and args are extra
// go build flags.
func buildFixture(t *testing.T, name string, env map[string]string, args ...string) string {
	t.Helper()

	set := maps.Clone(fixtureEnv)
	maps.Copy(set, env)
	cmdEnv := slices.DeleteFunc(os.Environ(), func(kv string) bool {
		k, _, _ := strings.Cut(kv, "=")
		_, ok := set[k]
		return ok
	})
	for _, k := range slices.Sorted(maps.Keys(set)) {
		cmdEnv = append(cmdEnv, k+"="+set[k])
	}

	out := filepath.Join(t.TempDir(), name)
	cmd := exec.Command("go", append(append([]string{"build"}, args...), "-o", out, ".")...)
	cmd.Dir = filepath.Join("testdata", name)
	cmd.Env = cmdEnv
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("building %s with %v %q: %v\n%s", name, set, args, err, b)
	}
	return out
}

func TestBinary(t *testing.T) {
	t.Parallel()

	tests := []struct {
		gofips140 string
		wantCode  int
		// wantFails are the fail rules expected. Warnings depend on which
		// module the Go toolchain's aliases select, so they aren't checked.
		wantFails  []string
		wantModule bool
	}{
		{gofips140: "off", wantCode: 1, wantFails: []string{"gofips140-unset", "fips-mode-off"}},
		{gofips140: "latest", wantCode: 1, wantFails: []string{"gofips140-latest"}},
		{gofips140: "certified", wantCode: 0, wantModule: true},
		{gofips140: "v1.26.0", wantCode: 0, wantModule: true},
	}
	for _, tt := range tests {
		t.Run(tt.gofips140, func(t *testing.T) {
			t.Parallel()

			bin := buildHello(t, tt.gofips140)
			var stdout, stderr bytes.Buffer
			if code := exitCode(run([]string{"binary", bin}, &stdout, &stderr), &stderr); code != tt.wantCode {
				t.Errorf("exit code = %d, want %d\nstdout: %s\nstderr: %s", code, tt.wantCode, stdout.String(), stderr.String())
			}

			var r binaryReport
			if err := json.Unmarshal(stdout.Bytes(), &r); err != nil {
				t.Fatalf("stdout isn't JSON: %v\n%s", err, stdout.String())
			}
			var fails []string
			for _, f := range r.Findings {
				if f.Level == "fail" {
					fails = append(fails, f.Rule)
				}
			}
			if !slices.Equal(fails, tt.wantFails) {
				t.Errorf("fail rules = %q, want %q", fails, tt.wantFails)
			}
			if (r.Module != nil) != tt.wantModule {
				t.Errorf("module = %+v, want a module: %t", r.Module, tt.wantModule)
			}
			if want := thisFipsy(); !reflect.DeepEqual(r.Fipsy, want) {
				t.Errorf("fipsy = %+v, want %+v", r.Fipsy, want)
			}
			if r.File != bin || !strings.HasPrefix(r.Main, "hello ") {
				t.Errorf("file, main = %q, %q; want %q, %q and a version", r.File, r.Main, bin, "hello")
			}
		})
	}
}

func TestBinary_text(t *testing.T) {
	t.Parallel()

	bin := buildHello(t, "v1.26.0")
	var stdout, stderr bytes.Buffer
	if err := run([]string{"binary", "--format", "text", bin}, &stdout, &stderr); err != nil {
		t.Fatalf("run: %v\n%s", err, stderr.String())
	}
	if want := thisFipsy().String() + "\n" + bin + ": hello "; !strings.HasPrefix(stdout.String(), want) {
		t.Errorf("text output doesn't start with %q:\n%s", want, stdout.String())
	}
	for _, want := range []string{"GOFIPS140=v1.26.0-cd900eea", "linux/amd64", "CMVP 5581", "No findings.", "Note: "} {
		if !strings.Contains(stdout.String(), want) {
			t.Errorf("text output lacks %q:\n%s", want, stdout.String())
		}
	}
}

func TestBinary_errors(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		args       []string
		wantStderr string
	}{
		{name: "no file", args: []string{"binary"}, wantStderr: "takes one file"},
		{name: "two files", args: []string{"binary", "a", "b"}, wantStderr: "takes one file"},
		{name: "missing file", args: []string{"binary", filepath.Join("testdata", "nope")}, wantStderr: "reading build info"},
		{name: "not a Go binary", args: []string{"binary", filepath.Join("testdata", "hello", "go.mod")}, wantStderr: "reading build info"},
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

func TestBinary_textFindings(t *testing.T) {
	t.Parallel()

	bin := buildHello(t, "latest")
	var stdout, stderr bytes.Buffer
	if code := exitCode(run([]string{"binary", "--format", "text", bin}, &stdout, &stderr), &stderr); code != 1 {
		t.Fatalf("exit code = %d, want 1\n%s", code, stderr.String())
	}
	for _, want := range []string{"FAIL gofips140-latest (declared): ", "  Source: https://go.dev/doc/security/fips140"} {
		if !strings.Contains(stdout.String(), want) {
			t.Errorf("text output lacks %q:\n%s", want, stdout.String())
		}
	}
}

func TestBinary_linked(t *testing.T) {
	t.Parallel()

	tests := []struct {
		fixture string
		want    []string
	}{
		{fixture: "hello", want: nil},
		{fixture: "md5", want: []string{"crypto/md5"}},
	}
	for _, tt := range tests {
		for _, platform := range []string{"linux/amd64", "darwin/arm64", "windows/amd64"} {
			for _, stripped := range []bool{false, true} {
				var args []string
				if stripped {
					args = []string{"-ldflags=-s -w"}
				}
				t.Run(fmt.Sprintf("%s %s stripped=%t", tt.fixture, platform, stripped), func(t *testing.T) {
					t.Parallel()

					goos, goarch, _ := strings.Cut(platform, "/")
					bin := buildFixture(t, tt.fixture, map[string]string{"GOOS": goos, "GOARCH": goarch}, args...)
					var stdout, stderr bytes.Buffer
					if err := run([]string{"binary", bin}, &stdout, &stderr); err != nil {
						t.Fatalf("run: %v\n%s", err, stderr.String())
					}
					var r binaryReport
					if err := json.Unmarshal(stdout.Bytes(), &r); err != nil {
						t.Fatalf("stdout isn't JSON: %v", err)
					}
					var got []string
					for _, l := range r.Linked {
						got = append(got, l.Package)
						if len(l.Functions) == 0 {
							t.Errorf("%s has no functions", l.Package)
						}
					}
					if !slices.Equal(got, tt.want) {
						t.Errorf("linked = %q, want %q", got, tt.want)
					}
				})
			}
		}
	}
}

func TestBinary_linkedText(t *testing.T) {
	t.Parallel()

	bin := buildFixture(t, "md5", nil)
	var stdout, stderr bytes.Buffer
	if err := run([]string{"binary", "--format", "text", bin}, &stdout, &stderr); err != nil {
		t.Fatalf("run: %v\n%s", err, stderr.String())
	}
	for _, want := range []string{"Linked outside the module (evidence: linked):", "  crypto/md5, ", "doesn't mean they run"} {
		if !strings.Contains(stdout.String(), want) {
			t.Errorf("text output lacks %q:\n%s", want, stdout.String())
		}
	}
}

// TestBinary_externalPIE checks a cgo PIE binary from the system linker,
// which can merge the pclntab into .data.rel.ro. It needs Linux and a C
// compiler, which CI has.
func TestBinary_externalPIE(t *testing.T) {
	t.Parallel()

	if runtime.GOOS != "linux" {
		t.Skip("external linking for linux needs a linux host")
	}
	if _, err := exec.LookPath("cc"); err != nil {
		t.Skip("no C compiler")
	}
	for _, stripped := range []bool{false, true} {
		t.Run(fmt.Sprintf("stripped=%t", stripped), func(t *testing.T) {
			t.Parallel()

			ldflags := "-ldflags=-linkmode=external"
			if stripped {
				ldflags += " -s -w"
			}
			env := map[string]string{"GOOS": runtime.GOOS, "GOARCH": runtime.GOARCH, "CGO_ENABLED": "1"}
			bin := buildFixture(t, "md5", env, "-buildmode=pie", ldflags)
			if f, err := elf.Open(bin); err == nil {
				t.Logf(".gopclntab section present: %t", f.Section(".gopclntab") != nil || f.Section(".data.rel.ro.gopclntab") != nil)
				if err := f.Close(); err != nil {
					t.Fatal(err)
				}
			}
			var stdout, stderr bytes.Buffer
			if code := exitCode(run([]string{"binary", bin}, &stdout, &stderr), &stderr); code == 2 {
				t.Fatalf("exit code 2\n%s", stderr.String())
			}
			var r binaryReport
			if err := json.Unmarshal(stdout.Bytes(), &r); err != nil {
				t.Fatalf("stdout isn't JSON: %v", err)
			}
			if len(r.Linked) != 1 || r.Linked[0].Package != "crypto/md5" {
				t.Errorf("linked = %+v, want crypto/md5", r.Linked)
			}
		})
	}
}

func TestModuleVersions(t *testing.T) {
	t.Parallel()

	info := &debug.BuildInfo{
		Main: debug.Module{Path: "github.com/cloudflare/circl", Version: "v1.6.5"},
		Deps: []*debug.Module{
			{Path: "example.com/plain", Version: "v1.0.0"},
			{Path: "example.com/same", Version: "v1.0.0", Replace: &debug.Module{Path: "example.com/same", Version: "v1.2.0"}},
			{Path: "golang.org/x/crypto", Version: "v0.59.0", Replace: &debug.Module{Path: "../crypto"}},
			{Path: "example.com/forked", Version: "v1.0.0", Replace: &debug.Module{Path: "example.com/fork", Version: "v9.0.0"}},
		},
	}
	want := map[string]string{
		"github.com/cloudflare/circl": "v1.6.5",
		"example.com/plain":           "v1.0.0",
		"example.com/same":            "v1.2.0",
		"golang.org/x/crypto":         "=> ../crypto",
		"example.com/forked":          "=> example.com/fork v9.0.0",
	}
	if got := moduleVersions(info); !maps.Equal(got, want) {
		t.Errorf("moduleVersions = %v, want %v", got, want)
	}
}

// TestBinary_unreadablePclntab checks that a damaged pclntab fails the
// command instead of giving an empty linked inventory.
func TestBinary_unreadablePclntab(t *testing.T) {
	t.Parallel()

	bin := buildFixture(t, "md5", nil)
	f, err := elf.Open(bin)
	if err != nil {
		t.Fatal(err)
	}
	off := f.Section(".gopclntab").Offset
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	dir, err := os.OpenRoot(filepath.Dir(bin))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := dir.Close(); err != nil {
			t.Error(err)
		}
	})
	data, err := dir.ReadFile(filepath.Base(bin))
	if err != nil {
		t.Fatal(err)
	}
	copy(data[off:], make([]byte, 8)) // zero the magic number and header
	if err := dir.WriteFile(filepath.Base(bin), data, 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	if code := exitCode(run([]string{"binary", bin}, &stdout, &stderr), &stderr); code != 2 {
		t.Errorf("exit code = %d, want 2\nstdout: %s", code, stdout.String())
	}
	if !strings.Contains(stderr.String(), "pclntab") {
		t.Errorf("stderr = %q, want a pclntab error", stderr.String())
	}
}

// TestFindPclntab checks the header search used for stripped PE binaries and
// external PIE links, in both byte orders.
func TestFindPclntab(t *testing.T) {
	t.Parallel()

	for _, arch := range []string{"amd64", "s390x"} {
		t.Run(arch, func(t *testing.T) {
			t.Parallel()

			bin := buildFixture(t, "md5", map[string]string{"GOARCH": arch}, "-ldflags=-s -w")
			f, err := elf.Open(bin)
			if err != nil {
				t.Fatal(err)
			}
			pclntab, err := f.Section(".gopclntab").Data()
			if err != nil {
				t.Fatal(err)
			}
			if err := f.Close(); err != nil {
				t.Fatal(err)
			}

			// Bytes that look like a header but don't parse come first.
			junk := []byte{0xf1, 0xff, 0xff, 0xff, 0, 0, 1, 8, 0, 0, 0, 0}
			data := slices.Concat([]byte("leading data"), junk, pclntab)
			got := findPclntab(data)
			if len(got) != len(pclntab) || !bytes.Equal(got[:16], pclntab[:16]) {
				t.Errorf("findPclntab found %d bytes, want the %d-byte table", len(got), len(pclntab))
			}
			if findPclntab(slices.Concat([]byte("leading data"), junk)) != nil {
				t.Error("findPclntab accepted a header that doesn't parse")
			}
		})
	}
}
