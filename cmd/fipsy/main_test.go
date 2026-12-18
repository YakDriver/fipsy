package main

import (
	"bytes"
	"debug/buildinfo"
	"encoding/json"
	"errors"
	"fmt"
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
		{name: "rules text", args: []string{"rules", "--format", "text"}, wantCode: 0, wantStdout: "Build checks (evidence: declared):\n  gofips140-unset (fail)"},
		{name: "rules text c-crypto", args: []string{"rules", "--format", "text"}, wantCode: 0, wantStdout: "Linked rules (evidence: linked):\n  c-crypto (outside-module, v1.26.0 v1.0.1 v1.0.0): OpenSSL or BoringSSL symbols"},
		{name: "rules for a module", args: []string{"rules", "--module", "v1.0.0", "--format", "text"}, wantCode: 0, wantStdout: "Rules for module v1.0.0.\n"},
		{name: "rules approved service", args: []string{"rules", "--module", "v1.26.0", "--format", "text"}, wantCode: 0, wantStdout: "  sha256-5581 (approved, v1.26.0): SHA-2 (SHA2-224, SHA2-256, SHA2-384, SHA2-512, SHA2-512/224, SHA2-512/256): the Message Digest service of module v1.26.0, CAVP A8028 (Security Policy 5581 Table 6 and Table 14).\n    Source: https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp5581.pdf Table 6\n    Functions: crypto/sha256 New, New224, Sum224, Sum256\n"},
		{name: "rules unknown module", args: []string{"rules", "--module", "v9.9.9"}, wantCode: 2, wantStderr: `--module "v9.9.9" isn't a module version fipsy knows`},
		{name: "rules extra argument", args: []string{"rules", "extra"}, wantCode: 2, wantStderr: "takes no arguments"},
		{name: "explain", args: []string{"explain", "hmac-key"}, wantCode: 0, wantStdout: "hmac-key (not-allowed, v1.26.0 v1.0.1 v1.0.0): HMAC keys shorter than 112 bits (14 bytes) aren't allowed.\n"},
		{name: "explain json", args: []string{"explain", "--format", "json", "hmac-key"}, wantCode: 0, wantStdout: `"fix": "Use a key of at least 14 bytes (112 bits)."`},
		{name: "explain no rule", args: []string{"explain"}, wantCode: 2, wantStderr: "explain takes one rule ID"},
		{name: "explain unknown rule", args: []string{"explain", "hmac-kye"}, wantCode: 2, wantStderr: `no rule "hmac-kye". Close matches: hmac-key`},
		{name: "explain markdown", args: []string{"explain", "--format", "markdown", "md5"}, wantCode: 2, wantStderr: `unknown format "markdown"`},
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
			var got fipsyInfo
			if err := json.Unmarshal(stdout.Bytes(), &got); err != nil {
				t.Fatalf("stdout isn't JSON: %v\n%s", err, stdout.String())
			}
			if want := thisFipsy(); !reflect.DeepEqual(got, want) {
				t.Errorf("version = %+v, want %+v", got, want)
			}
		})
	}
}

func TestRun_rulesJSON(t *testing.T) {
	t.Parallel()

	ids := func(rules []policy.Rule) []string {
		var out []string
		for _, r := range rules {
			out = append(out, r.ID)
		}
		return out
	}
	all := ids(slices.DeleteFunc(policy.Rules(), func(r policy.Rule) bool { return r.ID == "c-crypto" }))
	tests := []struct {
		module    string
		wantBuild []policy.BuildRule
		wantUses  []string
	}{
		{module: "", wantBuild: policy.AllBuildRules(), wantUses: all},
		{module: "v1.0.0", wantUses: ids(policy.SourceRules("v1.0.0"))},
		{module: "v1.26.0", wantUses: ids(policy.SourceRules("v1.26.0"))},
	}
	for _, tt := range tests {
		t.Run(tt.module, func(t *testing.T) {
			t.Parallel()

			if tt.module != "" {
				m, _ := policy.ModuleByVersion(tt.module)
				tt.wantBuild = policy.BuildRules(&m)
			}
			var stdout, stderr bytes.Buffer
			if err := run([]string{"rules", "--module", tt.module}, &stdout, &stderr); err != nil {
				t.Fatalf("run: %v\n%s", err, stderr.String())
			}
			var got rulesReport
			if err := json.Unmarshal(stdout.Bytes(), &got); err != nil {
				t.Fatalf("stdout isn't JSON: %v", err)
			}
			if got.Schema != reportSchema || got.Module != tt.module {
				t.Errorf("schema, module = %d, %q", got.Schema, got.Module)
			}
			if !reflect.DeepEqual(got.Build, tt.wantBuild) {
				t.Errorf("build = %+v, want %+v", got.Build, tt.wantBuild)
			}
			if !slices.Equal(ids(got.Uses), tt.wantUses) || !slices.Equal(ids(got.Linked), ids(policy.LinkedRules())) {
				t.Errorf("uses = %q, linked = %q; want %q and the linked rules", ids(got.Uses), ids(got.Linked), tt.wantUses)
			}
			if !reflect.DeepEqual(got.Run, policy.RunRules) {
				t.Errorf("run = %+v, want the run checks", got.Run)
			}
		})
	}
}

func TestFipsyFrom(t *testing.T) {
	t.Parallel()

	vcs := func(modified string) []debug.BuildSetting {
		return []debug.BuildSetting{
			{Key: "-trimpath", Value: "true"},
			{Key: "vcs", Value: "git"},
			{Key: "vcs.revision", Value: "3b17abb305c2a2a6b5d3c0c6f2e0d63f3d6f0b1e"},
			{Key: "vcs.time", Value: "2026-12-11T21:18:16Z"},
			{Key: "vcs.modified", Value: modified},
		}
	}
	const checked = ", policy data checked " + policy.LastChecked
	tests := []struct {
		name     string
		info     *debug.BuildInfo
		want     fipsyInfo
		wantText string
	}{
		{
			name:     "no build info",
			want:     fipsyInfo{Version: "(devel)"},
			wantText: "fipsy (devel) " + runtime.Version() + checked,
		},
		{
			name:     "go run",
			info:     &debug.BuildInfo{Main: debug.Module{Path: "github.com/YakDriver/fipsy", Version: "(devel)"}},
			want:     fipsyInfo{Version: "(devel)"},
			wantText: "fipsy (devel) " + runtime.Version() + checked,
		},
		{
			name:     "go install",
			info:     &debug.BuildInfo{Main: debug.Module{Path: "github.com/YakDriver/fipsy", Version: "v1.2.3"}},
			want:     fipsyInfo{Version: "v1.2.3"},
			wantText: "fipsy v1.2.3 " + runtime.Version() + checked,
		},
		{
			name: "checkout",
			info: &debug.BuildInfo{
				Main:     debug.Module{Path: "github.com/YakDriver/fipsy", Version: "v0.0.0-20261211211816-3b17abb305c2"},
				Settings: vcs("false"),
			},
			want: fipsyInfo{
				Version:  "v0.0.0-20261211211816-3b17abb305c2",
				Revision: "3b17abb305c2a2a6b5d3c0c6f2e0d63f3d6f0b1e",
				Time:     "2026-12-11T21:18:16Z",
				Modified: new(false),
			},
			wantText: "fipsy v0.0.0-20261211211816-3b17abb305c2 " + runtime.Version() + checked +
				", revision 3b17abb305c2a2a6b5d3c0c6f2e0d63f3d6f0b1e at 2026-12-11T21:18:16Z",
		},
		{
			name: "modified checkout",
			info: &debug.BuildInfo{
				Main:     debug.Module{Path: "github.com/YakDriver/fipsy", Version: "v0.0.0-20261211211816-3b17abb305c2+dirty"},
				Settings: vcs("true"),
			},
			want: fipsyInfo{
				Version:  "v0.0.0-20261211211816-3b17abb305c2+dirty",
				Revision: "3b17abb305c2a2a6b5d3c0c6f2e0d63f3d6f0b1e",
				Time:     "2026-12-11T21:18:16Z",
				Modified: new(true),
			},
			wantText: "fipsy v0.0.0-20261211211816-3b17abb305c2+dirty " + runtime.Version() + checked +
				", revision 3b17abb305c2a2a6b5d3c0c6f2e0d63f3d6f0b1e at 2026-12-11T21:18:16Z, modified",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			tt.want.Go, tt.want.PolicyChecked = runtime.Version(), policy.LastChecked
			got := fipsyFrom(tt.info)
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("fipsyFrom = %+v, want %+v", got, tt.want)
			}
			if got.String() != tt.wantText {
				t.Errorf("text = %q, want %q", got.String(), tt.wantText)
			}
		})
	}
}

// TestFipsy_buildInfo builds fipsy from this checkout and checks that its
// version and VCS details are the ones the go command stamped.
func TestFipsy_buildInfo(t *testing.T) {
	t.Parallel()

	head, err := exec.Command("git", "rev-parse", "HEAD").Output()
	if err != nil {
		t.Skipf("not a git checkout: %v", err)
	}
	bin := filepath.Join(t.TempDir(), "fipsy")
	build := exec.Command("go", "build", "-buildvcs=true", "-o", bin, ".")
	// Build offline, as scans run, so missing modules fail instead of
	// downloading.
	build.Env = append(goEnvOverrides{}.environ(), "GOFLAGS=")
	if b, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building fipsy: %v\n%s", err, b)
	}
	info, err := buildinfo.ReadFile(bin)
	if err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(bin, "version").Output()
	if err != nil {
		t.Fatalf("fipsy version: %v", err)
	}
	var got fipsyInfo
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("output isn't JSON: %v\n%s", err, out)
	}
	if got.Version != info.Main.Version || got.Version == "(devel)" {
		t.Errorf("version = %q, want the stamped %q", got.Version, info.Main.Version)
	}
	if want := strings.TrimSpace(string(head)); got.Revision != want {
		t.Errorf("revision = %q, want %q", got.Revision, want)
	}
	if got.Time == "" || got.Modified == nil {
		t.Errorf("vcs time, modified = %q, %v; want both", got.Time, got.Modified)
	}
	if got.Go != info.GoVersion || got.PolicyChecked != policy.LastChecked {
		t.Errorf("go, policy checked = %q, %q; want %q, %q", got.Go, got.PolicyChecked, info.GoVersion, policy.LastChecked)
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
