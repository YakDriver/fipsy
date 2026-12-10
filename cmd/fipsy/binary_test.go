package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// buildHello builds testdata/hello for linux/amd64 with GOFIPS140 set.
func buildHello(t *testing.T, gofips140 string) string {
	t.Helper()
	return buildFixture(t, "hello", "linux/amd64", gofips140, "")
}

// buildFixture builds testdata/<name> in a subprocess, so the test process's
// environment is never changed. It builds for platform without cgo, so
// results don't depend on the host: the binary is inspected, never run.
func buildFixture(t *testing.T, name, platform, gofips140, ldflags string) string {
	t.Helper()

	goos, goarch, _ := strings.Cut(platform, "/")
	set := map[string]string{"GOFIPS140": gofips140, "GOOS": goos, "GOARCH": goarch, "CGO_ENABLED": "0"}
	env := slices.DeleteFunc(os.Environ(), func(kv string) bool {
		k, _, _ := strings.Cut(kv, "=")
		_, ok := set[k]
		return ok
	})
	for _, k := range slices.Sorted(maps.Keys(set)) {
		env = append(env, k+"="+set[k])
	}

	out := filepath.Join(t.TempDir(), name)
	cmd := exec.Command("go", "build", "-ldflags="+ldflags, "-o", out, ".")
	cmd.Dir = filepath.Join("testdata", name)
	cmd.Env = env
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("building %s for %s with GOFIPS140=%s: %v\n%s", name, platform, gofips140, err, b)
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
				ldflags := ""
				if stripped {
					ldflags = "-s -w"
				}
				t.Run(fmt.Sprintf("%s %s stripped=%t", tt.fixture, platform, stripped), func(t *testing.T) {
					t.Parallel()

					bin := buildFixture(t, tt.fixture, platform, "v1.26.0", ldflags)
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

	bin := buildFixture(t, "md5", "linux/amd64", "v1.26.0", "")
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
