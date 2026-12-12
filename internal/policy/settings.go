package policy

import (
	"errors"
	"fmt"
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
	Notes    []string  `json:"notes"`
}

// Failed reports whether any finding is a fail.
func (b Build) Failed() bool {
	return slices.ContainsFunc(b.Findings, func(f Finding) bool { return f.Level == LevelFail })
}

// CheckBuild checks build settings against the module data. Findings are in a
// fixed rule order, so the result depends only on s.
func CheckBuild(s Settings) Build {
	b := Build{
		Settings: s,
		Findings: []Finding{},
		Notes: []string{
			"A runtime GODEBUG=fips140=off turns FIPS 140-3 mode off and isn't visible in source or build info.",
			"fipsy checks GOOS and GOARCH only. The Security Policy also lists operating system versions and hardware.",
			"Module data was last checked " + LastChecked + ".",
		},
	}
	add := func(rule, level, source, format string, a ...any) {
		b.Findings = append(b.Findings, Finding{
			Rule:     rule,
			Level:    level,
			Message:  fmt.Sprintf(format, a...),
			Source:   source,
			Evidence: []string{EvidenceDeclared},
		})
	}

	platform := s.GOOS + "/" + s.GOARCH
	newest, _ := newestActive()
	m, known := moduleFor(s.GOFIPS140)
	switch {
	case s.GOFIPS140 == "":
		add("gofips140-unset", LevelFail, sp5581+" §11.1",
			"Not built against a frozen module: GOFIPS140 is unset or off. Build with GOFIPS140=%s.", newest.Version)
	case s.GOFIPS140 == "latest":
		add("gofips140-latest", LevelFail, goDoc,
			"GOFIPS140=latest builds the standard library's in-tree module, which isn't validated. Build with GOFIPS140=%s.", newest.Version)
	case !known:
		add("gofips140-unknown", LevelFail, goDoc,
			"GOFIPS140=%s isn't a module version fipsy knows (data last checked %s).", s.GOFIPS140, LastChecked)
	}

	if known {
		b.Module = &m
		if s.GOFIPS140 != m.Snapshot {
			add("module-snapshot", LevelFail, m.Source+" §11.1",
				"GOFIPS140=%s isn't the validated snapshot %s, which is in %s.", s.GOFIPS140, m.Snapshot, m.AvailableIn)
		}
		if m.Status != "Active" {
			add("module-status", LevelFail, m.Source,
				"CMVP certificate %s for %s is %s, not Active.", m.CMVP, m.Version, m.Status)
		}
		// Only suggest the newest module if it supports this platform: v1.0.1
		// is the only one for js/wasm.
		if m.Version != newest.Version && slices.Contains(newest.Platforms, platform) {
			msg := "%s isn't the newest certified module; %s (CMVP %s) is. Go removes older versions once a newer one is certified."
			if m.Version == "v1.0.0" {
				msg += " On Go 1.27, GOFIPS140=certified still selects v1.0.0."
			}
			add("module-not-newest", LevelWarn, goDoc, msg, m.Version, newest.Version, newest.CMVP)
		}
	}

	switch mode, ok := godebug(s.DefaultGODEBUG, "fips140"); {
	case !ok:
		add("fips-mode-off", LevelFail, goDoc,
			"FIPS 140-3 mode is off by default: DefaultGODEBUG has no fips140 setting.")
	case mode == "only":
		add("fips-mode-only", LevelWarn, goDoc,
			"DefaultGODEBUG has fips140=only, which Go describes as a testing mode not meant for production.")
	case mode != "on":
		add("fips-mode-off", LevelFail, goDoc,
			"FIPS 140-3 mode is off by default: DefaultGODEBUG has fips140=%s.", mode)
	}

	if CustomRand(s.DefaultGODEBUG) {
		add("custom-rand", LevelWarn, goDebugDoc,
			"DefaultGODEBUG has cryptocustomrand=1, so crypto APIs use a caller's random io.Reader instead of ignoring it. Rules about non-approved random sources then apply.")
	}

	if slices.Contains(strings.Split(s.GOEXPERIMENT, ","), "boringcrypto") {
		add("boringcrypto", LevelFail, goDoc,
			"GOEXPERIMENT=boringcrypto replaces the Go Cryptographic Module with BoringCrypto and is incompatible with FIPS 140-3 mode.")
	}

	if known {
		switch {
		case s.GOOS == "" || s.GOARCH == "":
			add("platform", LevelFail, m.Source+" Table 2",
				"No GOOS or GOARCH, so the platform can't be checked.")
		case !slices.Contains(m.Platforms, platform):
			add("platform", LevelFail, m.Source+" Table 2",
				"%s has no tested module binary in the Security Policy for %s.", platform, m.Version)
		case platform == "js/wasm":
			add("wasm-startup", LevelWarn, m.Source+" §11.1",
				"js/wasm needs the module and its source passed to run() at startup.")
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
