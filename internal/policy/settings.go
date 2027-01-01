package policy

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
)

// Settings are the build settings that decide whether a program can use the
// Go Cryptographic Module in approved mode. Names follow `go version -m`.
type Settings struct {
	GoVersion      string `json:"go_version"`
	GOFIPS140      string `json:"GOFIPS140"`
	DefaultGODEBUG string `json:"DefaultGODEBUG"`
	GOEXPERIMENT   string `json:"GOEXPERIMENT"`
	CGOEnabled     string `json:"CGO_ENABLED"`
	Tags           string `json:"tags"`
	GOOS           string `json:"GOOS"`
	GOARCH         string `json:"GOARCH"`
	// ArchFeatureVar names the variable that sets GOARCH's architecture
	// features, such as GOAMD64, and ArchFeature is its value, such as v1.
	// Both are empty for a GOARCH without one. The value selects files by
	// build tags such as amd64.v3.
	ArchFeatureVar string `json:"arch_feature_var,omitempty"`
	ArchFeature    string `json:"arch_feature,omitempty"`
}

// archFeatureVars name the variable that sets each GOARCH's architecture
// features (go help environment, "Architecture-specific environment
// variables").
var archFeatureVars = map[string]string{
	"386": "GO386", "amd64": "GOAMD64", "arm": "GOARM", "arm64": "GOARM64",
	"mips": "GOMIPS", "mipsle": "GOMIPS", "mips64": "GOMIPS64", "mips64le": "GOMIPS64",
	"ppc64": "GOPPC64", "ppc64le": "GOPPC64", "riscv64": "GORISCV64", "wasm": "GOWASM",
}

// ArchFeatureVars lists every variable ArchFeatureVar can return, sorted.
func ArchFeatureVars() []string {
	return slices.Compact(slices.Sorted(maps.Values(archFeatureVars)))
}

// ArchFeatureVar returns the variable that sets goarch's architecture
// features, such as GOAMD64 for amd64, or "" when it has none.
func ArchFeatureVar(goarch string) string {
	return archFeatureVars[goarch]
}

// SettingsFromBuildInfo reads Settings from a program's build info.
func SettingsFromBuildInfo(info *debug.BuildInfo) Settings {
	s := Settings{GoVersion: info.GoVersion}
	for _, bs := range info.Settings {
		switch bs.Key {
		case "GOFIPS140":
			s.GOFIPS140 = bs.Value
		case "DefaultGODEBUG":
			s.DefaultGODEBUG = bs.Value
		case "GOEXPERIMENT":
			s.GOEXPERIMENT = bs.Value
		case "CGO_ENABLED":
			s.CGOEnabled = bs.Value
		case "-tags":
			s.Tags = bs.Value
		case "GOOS":
			s.GOOS = bs.Value
		case "GOARCH":
			s.GOARCH = bs.Value
		}
	}
	if v := ArchFeatureVar(s.GOARCH); v != "" {
		for _, bs := range info.Settings {
			if bs.Key == v {
				s.ArchFeatureVar, s.ArchFeature = v, bs.Value
			}
		}
	}
	return s
}

// Levels of a finding. A fail means the program can't use the module in
// approved mode as built. A warn needs a decision but doesn't block.
const (
	LevelFail = "fail"
	LevelWarn = "warn"
)

// EvidenceDeclared is the evidence kind for build settings: what build info,
// go.mod, or //go:debug directives say (docs/design/initial.md, Evidence).
const EvidenceDeclared = "declared"

// Finding is one result of a rule.
type Finding struct {
	Rule    string `json:"rule"`
	Level   string `json:"level"`
	Message string `json:"message"`
	// Source is the primary source for the rule, with a section where it has
	// one.
	Source string `json:"source"`
	// Evidence lists the evidence kinds that support the finding.
	Evidence []string `json:"evidence"`
}

// Build is the result of checking build settings.
type Build struct {
	Settings Settings `json:"settings"`
	// Module is the module version GOFIPS140 names, or nil if it names none.
	Module   *Module   `json:"module"`
	Findings []Finding `json:"findings"`
}

// Failed reports whether any finding is a fail.
func (b Build) Failed() bool {
	return slices.ContainsFunc(b.Findings, func(f Finding) bool { return f.Level == LevelFail })
}

// BuildRule is a check of build settings.
type BuildRule struct {
	ID    string `json:"id"`
	Level string `json:"level"`
	// Check says what the rule checks.
	Check string `json:"check"`
	// Source is the primary source, with a section where it has one. For a
	// rule that cites the module's Security Policy when no module is known,
	// it names the section only.
	Source string `json:"source"`
}

// buildRules are CheckBuild's checks, in the order it reports them.
// section, when set, is a section of the module's Security Policy, which
// is the source. A rule with a section, or with needsModule, applies only
// when the module is known.
var buildRules = []struct {
	BuildRule
	section     string
	needsModule bool
}{
	{ID: "gofips140-unset", Level: LevelFail, Check: "GOFIPS140 selects a frozen module.", Source: sp5581 + " §11.1"},
	{ID: "gofips140-latest", Level: LevelFail, Check: "GOFIPS140 isn't latest, the in-tree module, which isn't validated.", Source: goDoc},
	{ID: "gofips140-unknown", Level: LevelFail, Check: "GOFIPS140 names a module version fipsy knows.", Source: goDoc},
	{ID: "module-snapshot", Level: LevelFail, Check: "GOFIPS140 is the module's validated snapshot.", section: "§11.1"},
	{ID: "module-status", Level: LevelFail, Check: "The module's CMVP certificate is Active."},
	{ID: "module-not-newest", Level: LevelWarn, Check: "The module is the newest certified one for the platform.", Source: goDoc, needsModule: true},
	{ID: "fips-mode-off", Level: LevelFail, Check: "DefaultGODEBUG turns FIPS 140-3 mode on.", Source: goDoc},
	{ID: "fips-mode-only", Level: LevelWarn, Check: "DefaultGODEBUG doesn't set fips140=only, a testing mode.", Source: goDoc},
	{ID: "custom-rand", Level: LevelWarn, Check: "DefaultGODEBUG doesn't set cryptocustomrand=1, which makes crypto APIs use a caller's random source.", Source: goDebugDoc},
	{ID: "tls-ems-off", Level: LevelFail, Check: "DefaultGODEBUG doesn't set fips140ems=0, which lets TLS 1.2 connect without Extended Master Secret in FIPS 140-3 mode.", Source: tlsEMS},
	{ID: "boringcrypto", Level: LevelFail, Check: "GOEXPERIMENT doesn't include boringcrypto, which replaces the module.", Source: goDoc},
	{ID: "platform", Level: LevelFail, Check: "GOOS/GOARCH has a tested module binary in the Security Policy.", section: "Table 2"},
	{ID: "wasm-startup", Level: LevelWarn, Check: "js/wasm passes the module and its source to run() at startup.", section: "§11.1"},
}

// BuildRules returns CheckBuild's checks for module m. With m nil, the
// checks that need a module are left out.
func BuildRules(m *Module) []BuildRule {
	var out []BuildRule
	for _, r := range buildRules {
		b := r.BuildRule
		if m == nil && (b.Source == "" || r.needsModule) {
			continue
		}
		if b.Source == "" {
			b.Source = strings.TrimSpace(m.Source + " " + r.section)
		}
		out = append(out, b)
	}
	return out
}

// AllBuildRules returns every build check, as for a module that isn't
// chosen yet: a check that cites the module's Security Policy names only
// the section.
func AllBuildRules() []BuildRule {
	var out []BuildRule
	for _, r := range buildRules {
		b := r.BuildRule
		if b.Source == "" {
			b.Source = strings.TrimSpace("The module's Security Policy " + r.section)
		}
		out = append(out, b)
	}
	return out
}

// CheckBuild checks build settings against the module data. Findings are in a
// fixed rule order, so the result depends only on s.
func CheckBuild(s Settings) Build {
	b := Build{Settings: s, Findings: []Finding{}}
	m, known := moduleFor(s.GOFIPS140)
	var mod *Module
	if known {
		mod = &m
	}
	rules := BuildRules(mod)
	add := func(rule, format string, a ...any) {
		i := slices.IndexFunc(rules, func(r BuildRule) bool { return r.ID == rule })
		b.Findings = append(b.Findings, Finding{
			Rule:     rule,
			Level:    rules[i].Level,
			Message:  fmt.Sprintf(format, a...),
			Source:   rules[i].Source,
			Evidence: []string{EvidenceDeclared},
		})
	}

	platform := s.GOOS + "/" + s.GOARCH
	newest, _ := newestActive()
	switch {
	case s.GOFIPS140 == "":
		add("gofips140-unset", "Not built against a frozen module: GOFIPS140 is unset or off. Build with GOFIPS140=%s.", newest.Version)
	case s.GOFIPS140 == "latest":
		add("gofips140-latest", "GOFIPS140=latest builds the standard library's in-tree module, which isn't validated. Build with GOFIPS140=%s.", newest.Version)
	case !known:
		add("gofips140-unknown", "GOFIPS140=%s isn't a module version fipsy knows (data last checked %s).", s.GOFIPS140, LastChecked)
	}

	if known {
		b.Module = mod
		if s.GOFIPS140 != m.Snapshot {
			add("module-snapshot", "GOFIPS140=%s isn't the validated snapshot %s, which is in %s.", s.GOFIPS140, m.Snapshot, m.AvailableIn)
		}
		if m.Status != "Active" {
			add("module-status", "CMVP certificate %s for %s is %s, not Active.", m.CMVP, m.Version, m.Status)
		}
		// Only suggest the newest module if it supports this platform: v1.0.1
		// is the only one for js/wasm.
		if m.Version != newest.Version && slices.Contains(newest.Platforms, platform) {
			msg := "%s isn't the newest certified module; %s (CMVP %s) is. Go removes older versions once a newer one is certified."
			if m.Version == "v1.0.0" {
				msg += " On Go 1.27, GOFIPS140=certified still selects v1.0.0."
			}
			add("module-not-newest", msg, m.Version, newest.Version, newest.CMVP)
		}
	}

	switch mode, ok := godebug(s.DefaultGODEBUG, "fips140"); {
	case !ok:
		add("fips-mode-off", "FIPS 140-3 mode is off by default: DefaultGODEBUG has no fips140 setting.")
	case mode == "only":
		add("fips-mode-only", "DefaultGODEBUG has fips140=only, which Go describes as a testing mode not meant for production.")
	case mode != "on":
		add("fips-mode-off", "FIPS 140-3 mode is off by default: DefaultGODEBUG has fips140=%s.", mode)
	}

	if CustomRand(s.DefaultGODEBUG) {
		add("custom-rand", "DefaultGODEBUG has cryptocustomrand=1, so crypto APIs use a caller's random io.Reader instead of ignoring it. Rules about non-approved random sources then apply.")
	}

	if v, ok := godebug(s.DefaultGODEBUG, "fips140ems"); ok && v == "0" {
		add("tls-ems-off", "DefaultGODEBUG has fips140ems=0, so in FIPS 140-3 mode TLS 1.2 can connect without Extended Master Secret, deriving its keys with a TLS 1.2 KDF that the Security Policy's Table 6 doesn't list. Table 6 lists only RFC 7627's, with Extended Master Secret.")
	}

	if slices.Contains(strings.Split(s.GOEXPERIMENT, ","), "boringcrypto") {
		add("boringcrypto", "GOEXPERIMENT=boringcrypto replaces the Go Cryptographic Module with BoringCrypto and is incompatible with FIPS 140-3 mode.")
	}

	if known {
		switch {
		case s.GOOS == "" || s.GOARCH == "":
			add("platform", "No GOOS or GOARCH, so the platform can't be checked.")
		case !slices.Contains(m.Platforms, platform):
			add("platform", "%s has no tested module binary in the Security Policy for %s.", platform, m.Version)
		case platform == "js/wasm":
			add("wasm-startup", "js/wasm needs the module and its source passed to run() at startup.")
		}
	}
	return b
}

// RequireModule adds a fail when the build doesn't select module version v,
// which a policy requires. source is where the policy says so, such as a
// config file. An empty v requires nothing.
func (b *Build) RequireModule(v, source string) {
	if v == "" || b.Module != nil && b.Module.Version == v {
		return
	}
	got := "no module version"
	if b.Module != nil {
		got = b.Module.Version
	}
	gofips140 := b.Settings.GOFIPS140
	if gofips140 == "" {
		gofips140 = "(unset)"
	}
	b.Findings = append(b.Findings, Finding{
		Rule:     "module-required",
		Level:    LevelFail,
		Message:  fmt.Sprintf("The policy requires module %s, but GOFIPS140=%s selects %s.", v, gofips140, got),
		Source:   source,
		Evidence: []string{EvidenceDeclared},
	})
}

// FIPSMode reports whether a DefaultGODEBUG has fips140=on or only, so the
// program runs in FIPS 140-3 mode unless a GODEBUG at run time says
// otherwise.
func FIPSMode(defaultGODEBUG string) bool {
	v, ok := godebug(defaultGODEBUG, "fips140")
	return ok && (v == "on" || v == "only")
}

// CustomRand reports whether a DefaultGODEBUG has cryptocustomrand=1, so
// crypto APIs use a caller's random io.Reader instead of ignoring it.
func CustomRand(defaultGODEBUG string) bool {
	v, ok := godebug(defaultGODEBUG, "cryptocustomrand")
	return ok && v == "1"
}

// godebug returns the value of key in a comma-separated GODEBUG list.
func godebug(list, key string) (string, bool) {
	for kv := range strings.SplitSeq(list, ",") {
		if k, v, ok := strings.Cut(kv, "="); ok && k == key {
			return v, true
		}
	}
	return "", false
}

// ResolveGOFIPS140 turns a GOFIPS140 value into what build info would record,
// as the go command does: "off" and "" are unset, "latest" stays, and other
// values name a .txt redirect or a .zip snapshot in the toolchain at goroot, under lib/fips140.
func ResolveGOFIPS140(goroot, v string) (snapshot string, err error) {
	switch v {
	case "", "off":
		return "", nil
	case "latest":
		return v, nil
	}
	if strings.ContainsAny(v, `/\`) || strings.Contains(v, "..") {
		return "", fmt.Errorf("malformed GOFIPS140 %q", v)
	}
	dir, err := os.OpenRoot(filepath.Join(goroot, "lib", "fips140"))
	if err != nil {
		return "", fmt.Errorf("resolving GOFIPS140: %w", err)
	}
	defer func() { err = errors.Join(err, dir.Close()) }()
	if data, err := dir.ReadFile(v + ".txt"); err == nil {
		v = strings.TrimSpace(string(data))
	}
	if _, err := dir.Stat(v + ".zip"); err != nil {
		return "", fmt.Errorf("GOFIPS140 %q isn't a module snapshot in this Go toolchain", v)
	}
	return v, nil
}
