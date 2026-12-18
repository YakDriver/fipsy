package main

import (
	"bytes"
	"crypto/sha256"
	"debug/elf"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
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

	"github.com/YakDriver/fipsy/internal/policy"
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
			// hello links nothing outside the module.
			noNull(t, stdout.Bytes())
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
			if sum := fileSum(t, bin); r.Schema != reportSchema || r.Inputs.SHA256 != sum {
				t.Errorf("schema, sha256 = %d, %s; want %d, %s", r.Schema, r.Inputs.SHA256, reportSchema, sum)
			}
			// Rules carry unexported fields that JSON doesn't, so compare IDs.
			var linked, want []string
			for _, l := range r.Criteria.Linked {
				linked = append(linked, l.ID)
			}
			for _, l := range policy.LinkedRules() {
				want = append(want, l.ID)
			}
			if !reflect.DeepEqual(r.Criteria.Build, policy.BuildRules(r.Module)) || !slices.Equal(linked, want) || r.Criteria.Uses != nil {
				t.Errorf("criteria = %+v, want the build rules for the module and the linked rules", r.Criteria)
			}
			if !reflect.DeepEqual(r.Scope, binaryScopeItems) {
				t.Errorf("scope = %+v, want %+v", r.Scope, binaryScopeItems)
			}
			if r.Inputs.File != bin || !strings.HasPrefix(r.Main, "hello ") {
				t.Errorf("file, main = %q, %q; want %q, %q and a version", r.Inputs.File, r.Main, bin, "hello")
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
	for _, want := range []string{"GOFIPS140=v1.26.0-cd900eea", "linux/amd64", "CMVP 5581", "No findings.", "Note: ", "\n  sha256:", "Scope:\n  In: Build info. ", "  Out: Whether linked functions run. ", "Criteria for module v1.26.0, with sources in the JSON report:\n  12 build checks: gofips140-unset, ", "\n  41 linked rules: des, ", ", c-crypto\n"} {
		if !strings.Contains(stdout.String(), want) {
			t.Errorf("text output lacks %q:\n%s", want, stdout.String())
		}
	}
}

// fileSum returns the hex SHA-256 of the file at path.
func fileSum(t *testing.T, path string) string {
	t.Helper()

	dir, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	data, err := dir.ReadFile(filepath.Base(path))
	if err := errors.Join(err, dir.Close()); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// TestBinary_symlink checks a binary named by a symlink in another
// directory, as /usr/local/bin/app -> /opt/app/app.
func TestBinary_symlink(t *testing.T) {
	t.Parallel()

	bin := buildHello(t, "v1.26.0")
	link := filepath.Join(t.TempDir(), "app")
	if err := os.Symlink(bin, link); err != nil {
		t.Skip("no symlinks:", err)
	}
	want := fileSum(t, bin)
	var stdout, stderr bytes.Buffer
	if err := run([]string{"binary", link}, &stdout, &stderr); err != nil {
		t.Fatalf("run: %v\n%s", err, stderr.String())
	}
	var r binaryReport
	if err := json.Unmarshal(stdout.Bytes(), &r); err != nil {
		t.Fatalf("stdout isn't JSON: %v", err)
	}
	if r.Inputs.File != link || r.Inputs.SHA256 != want {
		t.Errorf("inputs = %+v, want %s with sha256 %s", r.Inputs, link, want)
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

// TestBinary_wasm checks that build info and linked functions come from Wasm
// modules, which debug/buildinfo can't read (go.dev/issue/73741).
func TestBinary_wasm(t *testing.T) {
	t.Parallel()

	for _, goos := range []string{"js", "wasip1"} {
		for _, stripped := range []bool{false, true} {
			var args []string
			if stripped {
				args = []string{"-ldflags=-s -w"}
			}
			t.Run(fmt.Sprintf("%s stripped=%t", goos, stripped), func(t *testing.T) {
				t.Parallel()

				bin := buildFixture(t, "md5", map[string]string{"GOOS": goos, "GOARCH": "wasm"}, args...)
				var stdout, stderr bytes.Buffer
				if code := exitCode(run([]string{"binary", bin}, &stdout, &stderr), &stderr); code != 1 {
					t.Fatalf("exit code = %d, want 1\nstderr: %s", code, stderr.String())
				}
				var r binaryReport
				if err := json.Unmarshal(stdout.Bytes(), &r); err != nil {
					t.Fatalf("stdout isn't JSON: %v", err)
				}
				s := r.Settings
				if s.GOOS != goos || s.GOARCH != "wasm" || s.GOFIPS140 != "v1.26.0-cd900eea" || !strings.HasPrefix(s.GoVersion, "go1.") {
					t.Errorf("settings = %+v, want %s/wasm, GOFIPS140=v1.26.0-cd900eea, and a Go version", s, goos)
				}
				if !strings.HasPrefix(r.Main, "md5 ") {
					t.Errorf("main = %q, want md5 and a version", r.Main)
				}
				var fails []string
				for _, f := range r.Findings {
					if f.Level == "fail" {
						fails = append(fails, f.Rule)
					}
				}
				if want := []string{"platform"}; !slices.Equal(fails, want) {
					t.Errorf("fail rules = %q, want %q", fails, want)
				}
				if len(r.Linked) != 1 || r.Linked[0].Package != "crypto/md5" {
					t.Errorf("linked = %+v, want crypto/md5", r.Linked)
				}
			})
		}
	}
}

// appendWasmSection appends a section with id and body to b.
func appendWasmSection(b []byte, id byte, body ...[]byte) []byte {
	cat := slices.Concat(body...)
	b = append(b, id)
	b = binary.AppendUvarint(b, uint64(len(cat)))
	return append(b, cat...)
}

// wasmName encodes a Wasm name: a length, then the bytes.
func wasmName(s string) []byte {
	return append(binary.AppendUvarint(nil, uint64(len(s))), s...)
}

// wasmDataSegment encodes an active data segment for memory 0 at offset.
func wasmDataSegment(offset int32, data []byte) []byte {
	b := []byte{0, 0x41}
	for {
		c := byte(offset & 0x7f)
		offset >>= 7
		if offset == 0 && c&0x40 == 0 || offset == -1 && c&0x40 != 0 {
			b = append(b, c)
			break
		}
		b = append(b, c|0x80)
	}
	b = append(b, 0x0b)
	b = binary.AppendUvarint(b, uint64(len(data)))
	return append(b, data...)
}

func TestParseWasm(t *testing.T) {
	t.Parallel()

	producers := slices.Concat(wasmName("producers"), []byte{2},
		wasmName("language"), []byte{1}, wasmName("Go"), wasmName("go1.27.5"),
		wasmName("processed-by"), []byte{1}, wasmName("Go cmd/compile"), wasmName("go1.27.5"))
	modInfo := slices.Concat(modInfoStart, []byte("path\tm\nmod\tm\t(devel)\t\nbuild\tGOOS=js\nbuild\tGOARCH=wasm\n"), modInfoEnd)

	tests := []struct {
		name string
		// sections follow the header.
		sections []byte
		// wantMemory is the assembled memory, if parsing succeeds.
		wantMemory []byte
		// wantErr is a substring of the error from parsing or, if parsing
		// succeeds, from reading build info. Empty means no error.
		wantErr string
	}{
		{
			name: "modinfo split by zeros",
			sections: slices.Concat(appendWasmSection(nil, 0, producers),
				appendWasmSection(nil, 11, []byte{2}, wasmDataSegment(4, []byte("ab")), wasmDataSegment(16, modInfo))),
			wantMemory: slices.Concat([]byte("ab"), make([]byte, 10), modInfo),
		},
		{
			name:       "offset that needs two bytes",
			sections:   slices.Concat(appendWasmSection(nil, 0, producers), appendWasmSection(nil, 11, []byte{1}, wasmDataSegment(4096, modInfo))),
			wantMemory: modInfo,
		},
		{
			name:     "no producers section",
			sections: appendWasmSection(nil, 11, []byte{1}, wasmDataSegment(0, modInfo)),
			wantErr:  "no Go version",
		},
		{
			name:     "two module info strings",
			sections: slices.Concat(appendWasmSection(nil, 0, producers), appendWasmSection(nil, 11, []byte{1}, wasmDataSegment(0, slices.Concat(modInfo, modInfo)))),
			wantErr:  "found 2 module info strings",
		},
		{
			name:     "no module info",
			sections: slices.Concat(appendWasmSection(nil, 0, producers), appendWasmSection(nil, 11, []byte{1}, wasmDataSegment(0, []byte("ab")))),
			wantErr:  "found 0 module info strings",
		},
		{
			name:     "module info without an end",
			sections: slices.Concat(appendWasmSection(nil, 0, producers), appendWasmSection(nil, 11, []byte{1}, wasmDataSegment(0, modInfo[:len(modInfo)-1]))),
			wantErr:  "found 0 module info strings",
		},
		{
			// A program that reads build info itself, such as fipsy, has the
			// sentinels as constants.
			name: "sentinel constants",
			sections: slices.Concat(appendWasmSection(nil, 0, producers),
				appendWasmSection(nil, 11, []byte{1}, wasmDataSegment(0, slices.Concat(modInfoStart, modInfoEnd, modInfoStart, []byte("x"), modInfo, modInfoEnd)))),
			wantMemory: slices.Concat(modInfoStart, modInfoEnd, modInfoStart, []byte("x"), modInfo, modInfoEnd),
		},
		{
			// Searching for an end sentinel after each start would read about
			// 2 GiB here.
			name:     "many unmatched start sentinels",
			sections: slices.Concat(appendWasmSection(nil, 0, producers), appendWasmSection(nil, 11, []byte{1}, wasmDataSegment(0, bytes.Repeat(modInfoStart, 1<<14)))),
			wantErr:  "found 0 module info strings",
		},
		{
			name:     "passive segment",
			sections: appendWasmSection(nil, 11, []byte{1, 1, 2}, []byte("ab")),
			wantErr:  "kind 1",
		},
		{
			name:     "offset from a global",
			sections: appendWasmSection(nil, 11, []byte{1, 0, 0x23, 0, 0x0b, 2}, []byte("ab")),
			wantErr:  "not i32.const",
		},
		{
			name:     "segments too far apart",
			sections: appendWasmSection(nil, 11, []byte{2}, wasmDataSegment(0, []byte("a")), wasmDataSegment(-1, []byte("a"))),
			wantErr:  "data segments span",
		},
		{
			name:     "largest offset",
			sections: slices.Concat(appendWasmSection(nil, 0, producers), appendWasmSection(nil, 11, []byte{1, 0, 0x41, 0xff, 0xff, 0xff, 0xff, 0x7f, 0x0b, 1}, []byte("a"))),
			wantErr:  "found 0 module info strings",
		},
		{
			// 0x80 0x80 0x80 0x80 0x10 sets bit 32, which an i32 doesn't have.
			name:     "offset that overflows",
			sections: appendWasmSection(nil, 11, []byte{1, 0, 0x41, 0x80, 0x80, 0x80, 0x80, 0x10, 0x0b, 1}, []byte("a")),
			wantErr:  "bad i32",
		},
		{
			// 0x08 sets bit 31 without the sign bits, so the value is 2^31.
			name:     "offset past MaxInt32",
			sections: appendWasmSection(nil, 11, []byte{1, 0, 0x41, 0x80, 0x80, 0x80, 0x80, 0x08, 0x0b, 1}, []byte("a")),
			wantErr:  "bad i32",
		},
		{
			name:     "offset longer than five bytes",
			sections: appendWasmSection(nil, 11, []byte{1, 0, 0x41, 0x80, 0x80, 0x80, 0x80, 0x80, 0, 0x0b, 1}, []byte("a")),
			wantErr:  "bad i32",
		},
		{
			// Without stopping at the first error, this loops 2^32 times.
			name:     "producers count past the end",
			sections: appendWasmSection(nil, 0, wasmName("producers"), []byte{0xff, 0xff, 0xff, 0xff, 0x0f}),
			wantErr:  "truncated",
		},
		{
			name:     "producers value count past the end",
			sections: appendWasmSection(nil, 0, wasmName("producers"), []byte{1}, wasmName("language"), []byte{0xff, 0xff, 0xff, 0xff, 0x0f}),
			wantErr:  "truncated",
		},
		{
			name:     "no data section",
			sections: appendWasmSection(nil, 0, producers),
			wantErr:  "no data segments",
		},
		{
			name:     "truncated section",
			sections: appendWasmSection(nil, 11, []byte{1}, wasmDataSegment(0, modInfo))[:20],
			wantErr:  "truncated",
		},
		{
			name:     "truncated segment",
			sections: appendWasmSection(nil, 11, []byte{2}, wasmDataSegment(0, modInfo)),
			wantErr:  "truncated",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			m, err := parseWasm(tt.sections)
			if err == nil {
				if tt.wantMemory != nil && !bytes.Equal(m.memory, tt.wantMemory) {
					t.Errorf("memory = %q, want %q", m.memory, tt.wantMemory)
				}
				var info *debug.BuildInfo
				info, err = m.buildInfo()
				if err == nil && (info.GoVersion != "go1.27.5" || info.Main.Path != "m" || len(info.Settings) != 2) {
					t.Errorf("build info = %+v, want go1.27.5, main module m, and two settings", info)
				}
			}
			switch {
			case tt.wantErr == "" && err != nil:
				t.Errorf("error = %v, want none", err)
			case tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)):
				t.Errorf("error = %v, want one containing %q", err, tt.wantErr)
			}
		})
	}
}

func TestReadWasm_notWasm(t *testing.T) {
	t.Parallel()

	for name, data := range map[string]string{"empty": "", "short": "\x00as", "elf": "\x7fELF\x02\x01\x01\x00", "wasm v2": "\x00asm\x02\x00\x00\x00"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if _, err := readWasm(strings.NewReader(data)); !errors.Is(err, errNotWasm) {
				t.Errorf("readWasm error = %v, want errNotWasm", err)
			}
		})
	}
}
