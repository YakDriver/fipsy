package policy_test

import (
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"testing"

	"github.com/YakDriver/fipsy/internal/policy"
)

// valid is a build that passes every rule.
var valid = policy.Settings{
	GoVersion:      "go1.27.5",
	GOFIPS140:      "v1.26.0-cd900eea",
	DefaultGODEBUG: "fips140=on",
	CGOEnabled:     "0",
	GOOS:           "linux",
	GOARCH:         "amd64",
}

func TestCheckBuild(t *testing.T) {
	t.Parallel()

	with := func(change func(*policy.Settings)) policy.Settings {
		s := valid
		change(&s)
		return s
	}
	tests := []struct {
		name       string
		settings   policy.Settings
		want       []string // rule:level, in order
		wantModule string
	}{
		{name: "valid", settings: valid, want: nil, wantModule: "v1.26.0"},
		{
			name:     "unset",
			settings: with(func(s *policy.Settings) { s.GOFIPS140, s.DefaultGODEBUG = "", "" }),
			want:     []string{"gofips140-unset:fail", "fips-mode-off:fail"},
		},
		{
			name:     "unset with fips140=on from go.mod",
			settings: with(func(s *policy.Settings) { s.GOFIPS140 = "" }),
			want:     []string{"gofips140-unset:fail"},
		},
		{
			name:     "latest",
			settings: with(func(s *policy.Settings) { s.GOFIPS140 = "latest" }),
			want:     []string{"gofips140-latest:fail"},
		},
		{
			name:     "unknown version",
			settings: with(func(s *policy.Settings) { s.GOFIPS140 = "v9.9.9-00000000" }),
			want:     []string{"gofips140-unknown:fail"},
		},
		{
			name:       "earlier iteration of a known version",
			settings:   with(func(s *policy.Settings) { s.GOFIPS140 = "v1.26.0-0badc0de" }),
			want:       []string{"module-snapshot:fail"},
			wantModule: "v1.26.0",
		},
		{
			name:       "version without snapshot hash",
			settings:   with(func(s *policy.Settings) { s.GOFIPS140 = "v1.26.0" }),
			want:       []string{"module-snapshot:fail"},
			wantModule: "v1.26.0",
		},
		{
			name:       "older certified module",
			settings:   with(func(s *policy.Settings) { s.GOFIPS140 = "v1.0.0-c2097c7c" }),
			want:       []string{"module-not-newest:warn"},
			wantModule: "v1.0.0",
		},
		{
			name:       "v1.0.1 without a hash",
			settings:   with(func(s *policy.Settings) { s.GOFIPS140 = "v1.0.1" }),
			want:       []string{"module-not-newest:warn"},
			wantModule: "v1.0.1",
		},
		{
			name: "v1.0.1 on js/wasm",
			settings: with(func(s *policy.Settings) {
				s.GOFIPS140, s.GOOS, s.GOARCH = "v1.0.1", "js", "wasm"
			}),
			want:       []string{"wasm-startup:warn"},
			wantModule: "v1.0.1",
		},
		{
			name:       "v1.26.0 on js/wasm",
			settings:   with(func(s *policy.Settings) { s.GOOS, s.GOARCH = "js", "wasm" }),
			want:       []string{"platform:fail"},
			wantModule: "v1.26.0",
		},
		{
			name:       "fips140=off from go.mod",
			settings:   with(func(s *policy.Settings) { s.DefaultGODEBUG = "fips140=off" }),
			want:       []string{"fips-mode-off:fail"},
			wantModule: "v1.26.0",
		},
		{
			name:       "no fips140 among other settings",
			settings:   with(func(s *policy.Settings) { s.DefaultGODEBUG = "httpmuxgo121=1,tlsrsakex=1" }),
			want:       []string{"fips-mode-off:fail"},
			wantModule: "v1.26.0",
		},
		{
			name:       "fips140=on among other settings",
			settings:   with(func(s *policy.Settings) { s.DefaultGODEBUG = "httpmuxgo121=1,fips140=on" }),
			want:       nil,
			wantModule: "v1.26.0",
		},
		{
			name:       "fips140=only",
			settings:   with(func(s *policy.Settings) { s.DefaultGODEBUG = "fips140=only" }),
			want:       []string{"fips-mode-only:warn"},
			wantModule: "v1.26.0",
		},
		{
			name:       "cryptocustomrand=1",
			settings:   with(func(s *policy.Settings) { s.DefaultGODEBUG = "cryptocustomrand=1,fips140=on" }),
			want:       []string{"custom-rand:warn"},
			wantModule: "v1.26.0",
		},
		{
			name:       "fips140ems=0",
			settings:   with(func(s *policy.Settings) { s.DefaultGODEBUG = "fips140=on,fips140ems=0" }),
			want:       []string{"tls-ems-off:fail"},
			wantModule: "v1.26.0",
		},
		{
			name:       "fips140ems=1",
			settings:   with(func(s *policy.Settings) { s.DefaultGODEBUG = "fips140=on,fips140ems=1" }),
			want:       nil,
			wantModule: "v1.26.0",
		},
		{
			name:       "cryptocustomrand=0",
			settings:   with(func(s *policy.Settings) { s.DefaultGODEBUG = "cryptocustomrand=0,fips140=on" }),
			want:       nil,
			wantModule: "v1.26.0",
		},
		{
			name:       "boringcrypto",
			settings:   with(func(s *policy.Settings) { s.GOEXPERIMENT = "loopvar,boringcrypto" }),
			want:       []string{"boringcrypto:fail"},
			wantModule: "v1.26.0",
		},
		{
			name:       "other experiment",
			settings:   with(func(s *policy.Settings) { s.GOEXPERIMENT = "greenteagc" }),
			want:       nil,
			wantModule: "v1.26.0",
		},
		{
			name:       "untested platform",
			settings:   with(func(s *policy.Settings) { s.GOARCH = "riscv64" }),
			want:       []string{"platform:fail"},
			wantModule: "v1.26.0",
		},
		{
			name:       "OpenBSD",
			settings:   with(func(s *policy.Settings) { s.GOOS = "openbsd" }),
			want:       []string{"platform:fail"},
			wantModule: "v1.26.0",
		},
		{
			name:       "32-bit Windows",
			settings:   with(func(s *policy.Settings) { s.GOOS, s.GOARCH = "windows", "386" }),
			want:       []string{"platform:fail"},
			wantModule: "v1.26.0",
		},
		{
			name:       "no platform in build info",
			settings:   with(func(s *policy.Settings) { s.GOOS, s.GOARCH = "", "" }),
			want:       []string{"platform:fail"},
			wantModule: "v1.26.0",
		},
		{
			name:     "platform not checked without a module",
			settings: with(func(s *policy.Settings) { s.GOFIPS140, s.GOARCH = "latest", "riscv64" }),
			want:     []string{"gofips140-latest:fail"},
		},
		{
			name: "every problem at once",
			settings: with(func(s *policy.Settings) {
				s.GOFIPS140, s.DefaultGODEBUG, s.GOEXPERIMENT, s.GOARCH = "v1.0.0-0badc0de", "fips140=off", "boringcrypto", "riscv64"
			}),
			// No module-not-newest: v1.26.0 doesn't support riscv64 either.
			want:       []string{"module-snapshot:fail", "fips-mode-off:fail", "boringcrypto:fail", "platform:fail"},
			wantModule: "v1.0.0",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			b := policy.CheckBuild(tt.settings)
			var got []string
			for _, f := range b.Findings {
				got = append(got, f.Rule+":"+f.Level)
				if f.Message == "" || f.Source == "" {
					t.Errorf("finding %s has no message or source", f.Rule)
				}
				if !slices.Equal(f.Evidence, []string{policy.EvidenceDeclared}) {
					t.Errorf("finding %s evidence = %q, want declared", f.Rule, f.Evidence)
				}
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("findings = %q, want %q", got, tt.want)
			}
			var gotModule string
			if b.Module != nil {
				gotModule = b.Module.Version
			}
			if gotModule != tt.wantModule {
				t.Errorf("module = %q, want %q", gotModule, tt.wantModule)
			}
			wantFailed := slices.ContainsFunc(tt.want, func(s string) bool { return s[len(s)-5:] == ":fail" })
			if b.Failed() != wantFailed {
				t.Errorf("Failed() = %t, want %t", b.Failed(), wantFailed)
			}
			// Each finding's level and source are its build rule's.
			rules := policy.BuildRules(b.Module)
			for _, f := range b.Findings {
				i := slices.IndexFunc(rules, func(r policy.BuildRule) bool { return r.ID == f.Rule })
				if i < 0 || rules[i].Level != f.Level || rules[i].Source != f.Source {
					t.Errorf("finding %s (%s, %s) doesn't match its build rule", f.Rule, f.Level, f.Source)
				}
			}
		})
	}
}

func TestBuildRules(t *testing.T) {
	t.Parallel()

	all := policy.AllBuildRules()
	none := policy.BuildRules(nil)
	for _, v := range policy.ModuleVersions() {
		m, ok := policy.ModuleByVersion(v)
		if !ok {
			t.Fatalf("no module %s", v)
		}
		rules := policy.BuildRules(&m)
		if len(rules) != len(all) {
			t.Errorf("%s: %d rules, want all %d", v, len(rules), len(all))
		}
		for _, r := range rules {
			if r.ID == "" || r.Check == "" || !strings.HasPrefix(r.Source, "https://") || r.Level != policy.LevelFail && r.Level != policy.LevelWarn {
				t.Errorf("%s: rule %+v", v, r)
			}
		}
	}
	// With no module, the checks that cite its Security Policy don't apply.
	var ids []string
	for _, r := range none {
		ids = append(ids, r.ID)
	}
	// module-not-newest compares the module with the newest one.
	needModule := []string{"module-snapshot", "module-status", "module-not-newest", "platform", "wasm-startup"}
	for _, id := range needModule {
		if slices.Contains(ids, id) {
			t.Errorf("BuildRules(nil) has %s, which needs a module", id)
		}
	}
	if len(none) != len(all)-len(needModule) {
		t.Errorf("BuildRules(nil) has %d rules, want %d", len(none), len(all)-len(needModule))
	}
}

func TestSettingsFromBuildInfo(t *testing.T) {
	t.Parallel()

	info := &debug.BuildInfo{
		GoVersion: "go1.27.5",
		Settings: []debug.BuildSetting{
			{Key: "-buildmode", Value: "exe"},
			{Key: "-tags", Value: "fips140v1.26"},
			{Key: "CGO_ENABLED", Value: "0"},
			{Key: "DefaultGODEBUG", Value: "fips140=on"},
			{Key: "GOARCH", Value: "arm64"},
			// Only the variable for GOARCH applies.
			{Key: "GOAMD64", Value: "v3"},
			{Key: "GOARM64", Value: "v8.0"},
			{Key: "GOEXPERIMENT", Value: "greenteagc"},
			{Key: "GOFIPS140", Value: "v1.26.0-cd900eea"},
			{Key: "GOOS", Value: "linux"},
			{Key: "vcs", Value: "git"},
		},
	}
	want := policy.Settings{
		GoVersion:      "go1.27.5",
		GOFIPS140:      "v1.26.0-cd900eea",
		DefaultGODEBUG: "fips140=on",
		GOEXPERIMENT:   "greenteagc",
		CGOEnabled:     "0",
		Tags:           "fips140v1.26",
		GOOS:           "linux",
		GOARCH:         "arm64",
		ArchFeatureVar: "GOARM64",
		ArchFeature:    "v8.0",
	}
	if got := policy.SettingsFromBuildInfo(info); got != want {
		t.Errorf("SettingsFromBuildInfo = %+v, want %+v", got, want)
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

			got, err := policy.ResolveGOFIPS140(goroot, tt.in)
			if (err != nil) != tt.wantErr || got != tt.want {
				t.Errorf("ResolveGOFIPS140(%q) = %q, %v; want %q, error %t", tt.in, got, err, tt.want, tt.wantErr)
			}
		})
	}
}
