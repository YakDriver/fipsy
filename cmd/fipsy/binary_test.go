package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// buildHello builds testdata/hello with GOFIPS140 set to gofips140 in a
// subprocess, so the test process's environment is never changed.
func buildHello(t *testing.T, gofips140 string) string {
	t.Helper()

	out := filepath.Join(t.TempDir(), "hello")
	cmd := exec.Command("go", "build", "-o", out, ".")
	cmd.Dir = filepath.Join("testdata", "hello")
	cmd.Env = append(slices.DeleteFunc(os.Environ(), func(kv string) bool {
		return strings.HasPrefix(kv, "GOFIPS140=")
	}), "GOFIPS140="+gofips140)
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("building with GOFIPS140=%s: %v\n%s", gofips140, err, b)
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
	for _, want := range []string{"GOFIPS140=v1.26.0-cd900eea", "CMVP 5581", "No findings.", "Note: "} {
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
