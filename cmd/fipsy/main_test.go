package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"testing"
)

func TestRun(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		args       []string
		wantCode   int
		wantStdout string
		wantStderr string
	}{
		{name: "no command", args: nil, wantCode: 2, wantStderr: "Usage:"},
		{name: "help", args: []string{"help"}, wantCode: 0, wantStdout: "Usage:"},
		{name: "-h", args: []string{"-h"}, wantCode: 0, wantStdout: "Usage:"},
		{name: "--help", args: []string{"--help"}, wantCode: 0, wantStdout: "Usage:"},
		{name: "unknown command", args: []string{"scna"}, wantCode: 2, wantStderr: `unknown command "scna"`},
		{name: "version text", args: []string{"version", "--format", "text"}, wantCode: 0, wantStdout: runtime.Version()},
		{name: "version help", args: []string{"version", "-h"}, wantCode: 0, wantStderr: "-format"},
		{name: "version bad format", args: []string{"version", "--format", "yaml"}, wantCode: 2, wantStderr: `unknown format "yaml"`},
		{name: "version bad flag", args: []string{"version", "--nope"}, wantCode: 2, wantStderr: "nope"},
		{name: "version extra argument", args: []string{"version", "extra"}, wantCode: 2, wantStderr: "takes no arguments"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var stdout, stderr bytes.Buffer
			code := exitCode(run(tt.args, &stdout, &stderr), &stderr)
			if code != tt.wantCode {
				t.Errorf("exit code = %d, want %d\nstderr: %s", code, tt.wantCode, stderr.String())
			}
			if !strings.Contains(stdout.String(), tt.wantStdout) {
				t.Errorf("stdout = %q, want it to contain %q", stdout.String(), tt.wantStdout)
			}
			if !strings.Contains(stderr.String(), tt.wantStderr) {
				t.Errorf("stderr = %q, want it to contain %q", stderr.String(), tt.wantStderr)
			}
		})
	}
}

func TestRun_versionJSON(t *testing.T) {
	t.Parallel()

	for _, args := range [][]string{{"version"}, {"version", "--format", "json"}} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			t.Parallel()

			var stdout, stderr bytes.Buffer
			if err := run(args, &stdout, &stderr); err != nil {
				t.Fatalf("run: %v", err)
			}
			var got versionInfo
			if err := json.Unmarshal(stdout.Bytes(), &got); err != nil {
				t.Fatalf("stdout isn't JSON: %v\n%s", err, stdout.String())
			}
			if got.Version == "" {
				t.Error("version is empty")
			}
			if got.Go != runtime.Version() {
				t.Errorf("go = %q, want %q", got.Go, runtime.Version())
			}
		})
	}
}

func TestExitCode(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		err        error
		wantCode   int
		wantStderr string
	}{
		{name: "nil", err: nil, wantCode: 0},
		{name: "findings", err: errFindings, wantCode: 1},
		{name: "wrapped findings", err: fmt.Errorf("scan: %w", errFindings), wantCode: 1},
		{name: "usage", err: fmt.Errorf("%w: bad", errUsage), wantCode: 2, wantStderr: "fipsy: usage error: bad\n"},
		{name: "other error", err: errors.New("reading binary"), wantCode: 2, wantStderr: "fipsy: reading binary\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var stderr bytes.Buffer
			if got := exitCode(tt.err, &stderr); got != tt.wantCode {
				t.Errorf("exitCode = %d, want %d", got, tt.wantCode)
			}
			if stderr.String() != tt.wantStderr {
				t.Errorf("stderr = %q, want %q", stderr.String(), tt.wantStderr)
			}
		})
	}
}

// failWriter fails every write, like a closed pipe.
type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("broken pipe") }

func TestRun_writeFails(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		args []string
	}{
		{name: "help", args: []string{"help"}},
		{name: "usage", args: nil},
		{name: "version", args: []string{"version"}},
		{name: "version help", args: []string{"version", "-h"}},
		{name: "version bad flag", args: []string{"version", "--nope"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var stderr bytes.Buffer
			err := run(tt.args, failWriter{}, failWriter{})
			if code := exitCode(err, &stderr); code != 2 {
				t.Errorf("exit code = %d, want 2", code)
			}
			if !strings.Contains(stderr.String(), "broken pipe") {
				t.Errorf("stderr = %q, want the write error", stderr.String())
			}
		})
	}
}
