package config_test

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/YakDriver/fipsy/internal/config"
	"github.com/YakDriver/fipsy/internal/policy"
)

// write writes files under a new temporary directory and returns it.
func write(t *testing.T, files map[string]string) string {
	t.Helper()

	dir := t.TempDir()
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

const full = `target {
  packages  = [".", "./cmd/...", "example.com/x/..."]
  exclude   = ["./internal/testutil/..."]
  goos      = "linux"
  goarch    = "amd64"
  tags      = ["netgo", "osusergo"]
  gofips140 = "v1.26.0"
}

policy {
  module        = "v1.26.0"
  fail_on       = ["not-allowed", "outside-module"]
  include_tests = true
  entry_points  = "both"
}

waiver_files = ["fipsy-waivers.hcl"]

waiver "aws-checksums" {
  package  = "github.com/aws/aws-sdk-go-v2/service/internal/checksum"
  uses     = ["crypto/md5.New", "crypto/sha1.New"]
  category = "non-security"
  reason   = "Integrity checksums that the S3 API requires. No security is claimed."
  owner    = "@YakDriver"
  expires  = "2027-06-30"
}
`

const waivers = `waiver "websocket" {
  uses     = ["crypto/sha1.Sum"]
  category = "protocol"
  reason   = "RFC 6455 handshake."
  owner    = "@YakDriver"
}
`

func TestLoad(t *testing.T) {
	t.Parallel()

	dir := write(t, map[string]string{config.FileName: full, "fipsy-waivers.hcl": waivers})
	path := filepath.Join(dir, config.FileName)
	c, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	sum := func(s string) string {
		h := sha256.Sum256([]byte(s))
		return hex.EncodeToString(h[:])
	}
	want := config.Config{
		File: path,
		Sources: []config.Source{
			{Path: path, SHA256: sum(full)},
			{Path: filepath.Join(dir, "fipsy-waivers.hcl"), SHA256: sum(waivers)},
		},
		Target: config.Target{
			Packages: []string{".", "./cmd/...", "example.com/x/..."},
			Exclude:  []string{"./internal/testutil/..."},
			GOOS:     "linux", GOARCH: "amd64", Tags: []string{"netgo", "osusergo"}, TagsSet: true, GOFIPS140: "v1.26.0",
		},
		Policy: config.Policy{Module: "v1.26.0", FailOn: []string{"not-allowed", "outside-module"}, IncludeTests: true, EntryPoints: config.EntryBoth},
		Waivers: []config.Waiver{
			{
				Name: "aws-checksums", Package: "github.com/aws/aws-sdk-go-v2/service/internal/checksum",
				Uses: []string{"crypto/md5.New", "crypto/sha1.New"}, Category: "non-security",
				Reason: "Integrity checksums that the S3 API requires. No security is claimed.",
				Owner:  "@YakDriver", Expires: "2027-06-30", File: path, Line: 19,
			},
			{
				Name: "websocket", Uses: []string{"crypto/sha1.Sum"}, Category: "protocol",
				Reason: "RFC 6455 handshake.", Owner: "@YakDriver", File: filepath.Join(dir, "fipsy-waivers.hcl"), Line: 1,
			},
		},
	}
	if !reflect.DeepEqual(c, want) {
		t.Errorf("Load =\n%+v\nwant\n%+v", c, want)
	}
}

func TestConfig_Patterns(t *testing.T) {
	t.Parallel()

	dir := write(t, map[string]string{config.FileName: "target {\n  packages = [\".\", \"./cmd/...\", \"../other\", \"example.com/x\"]\n  exclude = [\"./cmd/gen\", \"example.com/x/testutil\"]\n}\n"})
	sub := filepath.Join(dir, "cmd")
	if err := os.Mkdir(sub, 0o750); err != nil {
		t.Fatal(err)
	}
	c, err := config.LoadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		dir           string
		want, exclude []string
	}{
		{dir: dir, want: []string{".", "./cmd/...", "../other", "example.com/x"}, exclude: []string{"./cmd/gen", "example.com/x/testutil"}},
		{dir: sub, want: []string{"..", "./...", "../../other", "example.com/x"}, exclude: []string{"./gen", "example.com/x/testutil"}},
	}
	for _, tt := range tests {
		got, exclude, err := c.Patterns(tt.dir)
		if err != nil || !reflect.DeepEqual(got, tt.want) || !reflect.DeepEqual(exclude, tt.exclude) {
			t.Errorf("Patterns(%s) = %q, %q, %v; want %q, %q", tt.dir, got, exclude, err, tt.want, tt.exclude)
		}
	}
}

// TestLoad_defaults checks that a file sets only what it names, and that a
// directory without one gets the defaults.
func TestLoad_defaults(t *testing.T) {
	t.Parallel()

	dir := write(t, map[string]string{config.FileName: "policy {\n  include_tests = true\n}\n"})
	c, err := config.LoadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(c.Policy.FailOn, policy.DefaultFailOn) || !c.Policy.IncludeTests || c.Policy.Module != "" || c.Target.Packages != nil {
		t.Errorf("LoadDir = %+v; want the default fail_on and include_tests", c)
	}

	c, err = config.LoadDir(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(c, config.Default()) || c.File != "" {
		t.Errorf("LoadDir without a file = %+v, want the defaults", c)
	}

	// An empty fail_on fails on no class of use.
	dir = write(t, map[string]string{config.FileName: "policy {\n  fail_on = []\n}\n"})
	if c, err = config.LoadDir(dir); err != nil || c.Policy.FailOn == nil || len(c.Policy.FailOn) != 0 {
		t.Errorf("LoadDir with fail_on = [] = %+v, %v; want an empty list", c.Policy.FailOn, err)
	}
}

func TestLoad_errors(t *testing.T) {
	t.Parallel()

	const waiver = "waiver \"w\" {\n  uses     = [\"crypto/md5.Sum\"]\n  category = \"legacy\"\n  reason   = \"r\"\n  owner    = \"o\"\n}\n"
	tests := []struct {
		name  string
		files map[string]string
		// want is the start of the error: the file, the line, and the
		// summary.
		want string
	}{
		{name: "syntax", files: map[string]string{config.FileName: "target {\n"}, want: "fipsy.hcl:1,"},
		{name: "unknown attribute", files: map[string]string{config.FileName: "target {\n  goarm = \"7\"\n}\n"}, want: "fipsy.hcl:2,3-8: Unsupported argument"},
		{name: "unknown block", files: map[string]string{config.FileName: "rules {\n}\n"}, want: "fipsy.hcl:1,1-6: Unsupported block type"},
		{name: "duplicate block", files: map[string]string{config.FileName: "policy {\n}\npolicy {\n}\n"}, want: "fipsy.hcl:3,1-7: Duplicate policy block"},
		{name: "wrong type", files: map[string]string{config.FileName: "policy {\n  include_tests = [true]\n}\n"}, want: "fipsy.hcl:2,"},
		{name: "null fail_on", files: map[string]string{config.FileName: "policy {\n  fail_on = null\n}\n"}, want: "fipsy.hcl:2,13-17: Invalid fail_on"},
		{name: "null tags", files: map[string]string{config.FileName: "target {\n  tags = null\n}\n"}, want: "fipsy.hcl:2,10-14: Invalid tags"},
		{name: "null element", files: map[string]string{config.FileName: "policy {\n  fail_on = [null]\n}\n"}, want: "fipsy.hcl:2,"},
		{name: "unknown class", files: map[string]string{config.FileName: "policy {\n  fail_on = [\"approved\"]\n}\n"}, want: "fipsy.hcl:2,13-25: Invalid fail_on"},
		{name: "repeated class", files: map[string]string{config.FileName: "policy {\n  fail_on = [\"unknown\", \"unknown\"]\n}\n"}, want: "fipsy.hcl:2,13-35: Invalid fail_on"},
		{name: "unknown entry points", files: map[string]string{config.FileName: "policy {\n  entry_points = \"init\"\n}\n"}, want: "fipsy.hcl:2,18-24: Invalid entry_points"},
		{name: "unknown module", files: map[string]string{config.FileName: "policy {\n  module = \"v9.9.9\"\n}\n"}, want: "fipsy.hcl:2,12-20: Invalid module"},
		{name: "bad tag", files: map[string]string{config.FileName: "target {\n  tags = [\"a,b\"]\n}\n"}, want: "fipsy.hcl:2,10-17: Invalid tags"},
		{name: "tag with a quote", files: map[string]string{config.FileName: "target {\n  tags = [\"a'b\"]\n}\n"}, want: "fipsy.hcl:2,10-17: Invalid tags"},
		{name: "empty package", files: map[string]string{config.FileName: "target {\n  packages = [\"\"]\n}\n"}, want: "fipsy.hcl:2,14-18: Invalid packages"},
		{name: "empty exclude", files: map[string]string{config.FileName: "target {\n  exclude = [\"./x\", \"\"]\n}\n"}, want: "fipsy.hcl:2,13-24: Invalid exclude"},
		{name: "null exclude", files: map[string]string{config.FileName: "target {\n  exclude = null\n}\n"}, want: "fipsy.hcl:2,13-17: Invalid exclude"},
		{name: "unknown category", files: map[string]string{config.FileName: strings.Replace(waiver, "legacy", "fine", 1)}, want: "fipsy.hcl:3,14-20: Invalid category"},
		{name: "missing reason", files: map[string]string{config.FileName: strings.Replace(waiver, "  reason   = \"r\"\n", "", 1)}, want: "fipsy.hcl:1,"},
		{name: "blank reason", files: map[string]string{config.FileName: strings.Replace(waiver, "\"r\"", "\" \"", 1)}, want: "fipsy.hcl:4,14-17: Invalid reason"},
		{name: "bad expiry", files: map[string]string{config.FileName: strings.Replace(waiver, "  reason", "  expires  = \"June\"\n  reason", 1)}, want: "fipsy.hcl:4,14-20: Invalid expires"},
		{name: "missing owner", files: map[string]string{config.FileName: strings.Replace(waiver, "  owner    = \"o\"\n", "", 1)}, want: "fipsy.hcl:1,"},
		{name: "blank owner", files: map[string]string{config.FileName: strings.Replace(waiver, "\"o\"", "\"  \"", 1)}, want: "fipsy.hcl:5,14-18: Invalid owner"},
		{name: "matches nothing", files: map[string]string{config.FileName: strings.Replace(waiver, "  uses     = [\"crypto/md5.Sum\"]\n", "", 1)}, want: "fipsy.hcl:1,1-11: Waiver matches nothing"},
		{name: "empty name", files: map[string]string{config.FileName: strings.Replace(waiver, "\"w\"", "\" \"", 1)}, want: "fipsy.hcl:1,1-11: Invalid waiver name"},
		{name: "empty use", files: map[string]string{config.FileName: strings.Replace(waiver, "crypto/md5.Sum", "", 1)}, want: "fipsy.hcl:2,14-18: Invalid uses"},
		{
			name:  "duplicate waiver across files",
			files: map[string]string{config.FileName: "waiver_files = [\"more.hcl\"]\n" + waiver, "more.hcl": waiver},
			want:  "more.hcl:1,1-1: Duplicate waiver",
		},
		{name: "missing waiver file", files: map[string]string{config.FileName: "waiver_files = [\"none.hcl\"]\n"}, want: "fipsy.hcl:1,16-28: Invalid waiver_files"},
		{name: "waiver file outside the directory", files: map[string]string{config.FileName: "waiver_files = [\"../w.hcl\"]\n"}, want: "fipsy.hcl:1,16-28: Invalid waiver_files"},
		{
			name:  "waiver file with other blocks",
			files: map[string]string{config.FileName: "waiver_files = [\"more.hcl\"]\n", "more.hcl": "target {\n}\n"},
			want:  "more.hcl:1,1-7: Unsupported block type",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			dir := write(t, tt.files)
			_, err := config.Load(filepath.Join(dir, config.FileName))
			if err == nil {
				t.Fatalf("Load succeeded, want an error starting %q", tt.want)
			}
			if got := strings.TrimPrefix(err.Error(), dir+string(filepath.Separator)); !strings.HasPrefix(got, tt.want) {
				t.Errorf("Load error = %q, want it to start %q", got, tt.want)
			}
		})
	}
}

// TestLoad_allErrors checks that every error is reported, one to a line.
func TestLoad_allErrors(t *testing.T) {
	t.Parallel()

	dir := write(t, map[string]string{config.FileName: "policy {\n  fail_on = [\"approved\"]\n  module  = \"v9\"\n}\n"})
	_, err := config.Load(filepath.Join(dir, config.FileName))
	if err == nil {
		t.Fatal("Load succeeded")
	}
	lines := strings.Split(err.Error(), "\n")
	if len(lines) != 2 || !strings.Contains(lines[0], "fipsy.hcl:2,") || !strings.Contains(lines[1], "fipsy.hcl:3,") {
		t.Errorf("Load error = %q, want one line for each of 2 errors", err)
	}
}

func TestCheckClasses(t *testing.T) {
	t.Parallel()

	if err := config.CheckClasses(policy.FailClasses); err != nil {
		t.Errorf("CheckClasses(%q) = %v", policy.FailClasses, err)
	}
	// Approved never fails a scan.
	if err := config.CheckClasses([]string{"approved"}); err == nil {
		t.Error("CheckClasses accepted approved")
	}
}
