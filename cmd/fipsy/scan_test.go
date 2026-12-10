package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

var scanFixture = filepath.Join("testdata", "scan")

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

			args := slices.Concat([]string{"scan", "-C", scanFixture}, tt.args)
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
	if code := exitCode(run([]string{"scan", "-C", scanFixture, "--gofips140", "certified", "./plain"}, &stdout, &stderr), &stderr); code != 0 {
		t.Fatalf("exit code = %d\n%s", code, stderr.String())
	}
	var r scanReport
	if err := json.Unmarshal(stdout.Bytes(), &r); err != nil {
		t.Fatalf("stdout isn't JSON: %v", err)
	}
	// Which snapshot "certified" selects depends on the Go toolchain.
	if r.Module == nil || r.Target.GOFIPS140 != r.Module.Snapshot {
		t.Errorf("certified resolved to %q, module %+v; want a known snapshot", r.Target.GOFIPS140, r.Module)
	}
}

func TestScan_text(t *testing.T) {
	t.Parallel()

	var stdout, stderr bytes.Buffer
	if err := run([]string{"scan", "-C", scanFixture, "--gofips140", "v1.26.0", "--format", "text", "./..."}, &stdout, &stderr); err == nil {
		t.Fatal("run succeeded, want findings")
	}
	for _, want := range []string{
		"GOFIPS140=v1.26.0-cd900eea",
		"scan/off: DefaultGODEBUG=cryptocustomrand=1,fips140=off",
		"  fips140=off at off/main.go:3",
		"  FAIL fips-mode-off (declared): ",
		"scan/plain: DefaultGODEBUG=cryptocustomrand=1,fips140=on",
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
		{name: "no main packages", args: []string{"scan", "-C", scanFixture, "./lib"}, wantStderr: "no main packages"},
		{name: "unknown GOFIPS140", args: []string{"scan", "-C", scanFixture, "--gofips140", "v9.9.9", "./plain"}, wantStderr: "GOFIPS140"},
		{name: "no such package", args: []string{"scan", "-C", scanFixture, "./nope"}, wantStderr: "go list"},
		{name: "pattern is not a flag", args: []string{"scan", "-C", scanFixture, "--", "-toolexec=x"}, wantStderr: "go list"},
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

	src := `// Copyright notice.

//go:debug fips140=off
//go:debug	cryptocustomrand=1
//go:debugx ignored=1
//go:debug
//go:build linux

package main

//go:debug after=package
`
	got, err := fileGoDebug(strings.NewReader(src), "main.go")
	if err != nil {
		t.Fatal(err)
	}
	want := []goDebugLine{
		{Key: "fips140", Value: "off", File: "main.go", Line: 3},
		{Key: "cryptocustomrand", Value: "1", File: "main.go", Line: 4},
	}
	if !slices.Equal(got, want) {
		t.Errorf("fileGoDebug = %+v, want %+v", got, want)
	}
}

func TestResolveGOFIPS140(t *testing.T) {
	t.Parallel()

	goroot := t.TempDir()
	lib := filepath.Join(goroot, "lib", "fips140")
	if err := os.MkdirAll(lib, 0o750); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string]string{
		"v1.26.0-cd900eea.zip": "",
		"v1.26.0.txt":          "v1.26.0-cd900eea\n",
		"inprocess.txt":        "v1.26.0-cd900eea\n",
		"broken.txt":           "v9.9.9-00000000\n",
	} {
		if err := os.WriteFile(filepath.Join(lib, name), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	tests := []struct {
		in, want string
		wantErr  bool
	}{
		{in: "", want: ""},
		{in: "off", want: ""},
		{in: "latest", want: "latest"},
		{in: "v1.26.0", want: "v1.26.0-cd900eea"},
		{in: "inprocess", want: "v1.26.0-cd900eea"},
		{in: "v1.26.0-cd900eea", want: "v1.26.0-cd900eea"},
		{in: "broken", wantErr: true},
		{in: "v9.9.9", wantErr: true},
		{in: "../etc/passwd", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			t.Parallel()

			got, err := resolveGOFIPS140(goroot, tt.in)
			if (err != nil) != tt.wantErr || got != tt.want {
				t.Errorf("resolveGOFIPS140(%q) = %q, %v; want %q, error %t", tt.in, got, err, tt.want, tt.wantErr)
			}
		})
	}
}
