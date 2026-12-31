package main

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"text/scanner"
	"time"
	"unicode"

	"github.com/YakDriver/fipsy/internal/analyzer"
	"github.com/YakDriver/fipsy/internal/config"
	"github.com/YakDriver/fipsy/internal/policy"
	"github.com/YakDriver/fipsy/internal/reach"
	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/checker"
	"golang.org/x/tools/go/packages"
)

// scanReport is the output of fipsy scan.
type scanReport struct {
	Schema int `json:"schema"`
	// Fipsy is the fipsy that wrote the report.
	Fipsy  fipsyInfo  `json:"fipsy"`
	Inputs scanInputs `json:"inputs"`
	// Subject is what the scan read: the checkout's revision, the module
	// files, and the dependency modules' hashes.
	Subject scanSubject `json:"subject"`
	// Target is the build the scan assumes. DefaultGODEBUG is per package.
	Target policy.Settings `json:"target"`
	// Module is the module version the target's GOFIPS140 names, or nil.
	Module   *policy.Module `json:"module"`
	Scope    scanScope      `json:"scope"`
	Criteria criteria       `json:"criteria"`
	Packages []scanPackage  `json:"packages"`
	// TargetFindings are the build checks of the target as a whole, which
	// run when no main package is scanned: module-required. With a main
	// package, each one's Findings has them instead.
	TargetFindings []policy.Finding `json:"target_findings"`
	// Summary counts the entries in Uses of each class, in policy.Classes
	// order. A reference that two rules flag, such as a PBKDF2 key with too
	// few iterations and too short a length, is two entries.
	Summary []classCount `json:"summary"`
	// Uses are references in the source of the scanned packages and their
	// dependencies to cryptography, sorted by position, the scanned
	// packages' first. A waived use keeps its class and doesn't fail the
	// scan, and neither does a dependency's use that no entry point
	// reaches.
	Uses []policy.Use `json:"uses"`
	// Waivers are problems with //fipsy:waive comments, which always fail
	// the scan.
	Waivers []policy.WaiverFinding `json:"waiver_findings"`
	Notes   []string               `json:"notes"`
	// Run is what fipsy run saw, and ObservedSummary counts each class's
	// uses by their result in it. A scan has neither.
	Run             *runResult      `json:"run,omitempty"`
	ObservedSummary []observedCount `json:"observed_summary,omitempty"`
}

// scanSubject identifies the source a scan read, so a reader can check
// that a rerun reads the same.
type scanSubject struct {
	// VCS is "git" when the scanned directory is in a git checkout, and
	// otherwise empty, with no revision.
	VCS string `json:"vcs,omitempty"`
	// VCSError says why there's no revision when fipsy can't tell whether
	// the directory is in a checkout, or can't read the one it's in.
	VCSError string `json:"vcs_error,omitempty"`
	Revision string `json:"revision,omitempty"`
	// Time is the revision's commit time, in RFC 3339 and UTC.
	Time string `json:"time,omitempty"`
	// Modified says the checkout differs from the revision, untracked
	// files included, as git status --porcelain shows, which is how the go
	// command sets vcs.modified.
	Modified bool `json:"modified"`
	// Files are the main modules' go.mod and go.sum files and the
	// workspace's go.work and go.work.sum, those that exist, with their
	// SHA-256, named as the config's sources are.
	Files []config.Source `json:"files"`
	// Modules are the dependency modules, as the scope names them, with
	// their go.sum hash, or none for a module a directory replaces or one
	// go.sum doesn't list.
	Modules []moduleSum `json:"modules"`
}

// String describes the source: "git <revision> at <time>", with whether
// the checkout has changes the revision doesn't, "not a git checkout", or
// "revision unknown" and why.
func (s scanSubject) String() string {
	if s.VCSError != "" {
		return "revision unknown: " + s.VCSError
	}
	if s.VCS == "" {
		return "not a git checkout"
	}
	out := fmt.Sprintf("%s %s at %s", s.VCS, s.Revision, s.Time)
	if s.Modified {
		out += ", with changes the revision doesn't have"
	}
	return out
}

// hashed counts the modules with a go.sum hash.
func (s scanSubject) hashed() int {
	n := 0
	for _, m := range s.Modules {
		if m.Sum != "" {
			n++
		}
	}
	return n
}

// moduleSum is a module and its go.sum hash.
type moduleSum struct {
	Module string `json:"module"`
	Sum    string `json:"sum,omitempty"`
}

// gitSubject returns s with the revision of the git checkout that holds
// dir, if any, or with VCSError when git can't tell.
func gitSubject(dir string, s scanSubject) scanSubject {
	if _, err := exec.LookPath("git"); err != nil {
		s.VCSError = "git isn't on PATH, so fipsy can't tell whether the directory is in a checkout"
		return s
	}
	git := func(args ...string) (string, error) {
		cmd := exec.Command("git", slices.Concat([]string{"-C", dir}, args)...) //nolint:gosec // G204: fixed git subcommands and flags.
		// Don't take the index lock: a scan only reads the checkout. Its
		// messages are in English, so one can be told apart.
		cmd.Env = append(os.Environ(), "GIT_OPTIONAL_LOCKS=0", "GIT_TERMINAL_PROMPT=0", "LC_ALL=C")
		out, err := cmd.Output()
		return string(out), err
	}
	if _, err := git("rev-parse", "--git-dir"); err != nil {
		// git can fail in a checkout too, such as one whose owner
		// safe.directory doesn't allow, so only this means there's none.
		var exit *exec.ExitError
		if errors.As(err, &exit) && strings.Contains(string(exit.Stderr), "not a git repository") {
			return s
		}
		s.VCSError = "git can't tell whether the directory is in a checkout"
		return s
	}
	// The go command reads a revision the same way for vcs.revision.
	out, err := git("-c", "log.showsignature=false", "log", "-1", "--format=%H:%ct")
	if err != nil {
		s.VCSError = "the directory is in a git checkout, but git log fails there"
		return s
	}
	rev, ct, _ := strings.Cut(strings.TrimSpace(out), ":")
	sec, err := strconv.ParseInt(ct, 10, 64)
	if err != nil {
		s.VCSError = "the directory is in a git checkout, but git log gives no commit time"
		return s
	}
	status, err := git("status", "--porcelain")
	if err != nil {
		s.VCSError = "the directory is in a git checkout, but git status fails there"
		return s
	}
	s.VCS, s.Revision, s.Time, s.Modified = "git", rev, time.Unix(sec, 0).UTC().Format(time.RFC3339), strings.TrimSpace(status) != ""
	return s
}

// readOverlay returns the replacements of the last -overlay flag in flags,
// as absolute paths, the go command's paths relative to dir, where it
// runs. Like the go command, it matches paths lexically, without resolving
// symlinks. A deleted file's replacement is "".
func readOverlay(dir string, flags []string) (map[string]string, error) {
	file := ""
	for _, f := range flags {
		for _, name := range []string{"-overlay=", "--overlay="} {
			if v, ok := strings.CutPrefix(f, name); ok {
				file = v
			}
		}
	}
	if file == "" {
		return nil, nil
	}
	abs := func(p string) string {
		switch {
		case p == "":
			return ""
		case filepath.IsAbs(p):
			return filepath.Clean(p)
		}
		return filepath.Join(dir, p)
	}
	data, err := os.ReadFile(abs(file)) //nolint:gosec // G304: the overlay the go command reads.
	if err != nil {
		return nil, fmt.Errorf("reading -overlay: %w", err)
	}
	var o struct{ Replace map[string]string }
	if err := json.Unmarshal(data, &o); err != nil {
		return nil, fmt.Errorf("reading -overlay %s: %w", file, err)
	}
	out := map[string]string{}
	for from, to := range o.Replace {
		out[abs(from)] = abs(to)
	}
	return out, nil
}

// subjectFiles returns each of files that exists, with its SHA-256, named
// relative to root as rootPath names it, sorted, and the hash of each
// module in their go.sum files, by module path and version. A file that
// overlay replaces is read from its replacement, as the go command reads
// it, and one it deletes doesn't exist.
func subjectFiles(root string, files []string, overlay map[string]string) ([]config.Source, map[[2]string]string, error) {
	out := []config.Source{}
	sums := map[[2]string]string{}
	for _, f := range files {
		read, replaced := overlay[filepath.Clean(f)]
		if replaced && read == "" {
			continue
		}
		if !replaced {
			read = f
		}
		data, err := os.ReadFile(read) //nolint:gosec // G304: a go.mod, go.sum, go.work, or go.work.sum the go command reads.
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, nil, err
		}
		sum := sha256.Sum256(data)
		out = append(out, config.Source{Path: rootPath(root, f), SHA256: hex.EncodeToString(sum[:])})
		if !strings.HasSuffix(f, ".sum") {
			continue
		}
		for line := range strings.Lines(string(data)) {
			// The go command reads only h1: hashes.
			if fields := strings.Fields(line); len(fields) == 3 && !strings.HasSuffix(fields[1], "/go.mod") && strings.HasPrefix(fields[2], "h1:") {
				sums[[2]string{fields[0], fields[1]}] = fields[2]
			}
		}
	}
	slices.SortFunc(out, func(a, b config.Source) int { return strings.Compare(a.Path, b.Path) })
	return out, sums, nil
}

// moduleSums returns each of mods, dependency modules as moduleID names
// them, with its hash in sums, which is the replacement's for a module
// replaced by another version, and none for one a directory replaces.
func moduleSums(mods []string, listing []listedPackage, sums map[[2]string]string) []moduleSum {
	byID := map[string]string{}
	for _, p := range listing {
		m := p.Module
		if m == nil || m.Main {
			continue
		}
		pm := &packages.Module{Path: m.Path, Version: m.Version}
		key := [2]string{m.Path, m.Version}
		if r := m.Replace; r != nil {
			pm.Replace = &packages.Module{Path: r.Path, Version: r.Version}
			key = [2]string{r.Path, r.Version}
		}
		byID[moduleID(pm)] = sums[key]
	}
	out := []moduleSum{}
	for _, id := range mods {
		out = append(out, moduleSum{Module: id, Sum: byID[id]})
	}
	return out
}

// classCount is how many uses have a class, how many of those are waived,
// and how many are a dependency's uses that no entry point reaches.
type classCount struct {
	Class  string `json:"class"`
	Uses   int    `json:"uses"`
	Waived int    `json:"waived"`
	// Verified counts the waived uses whose waiver is verified: the
	// owner checked they're approved services.
	Verified    int `json:"verified"`
	Unreachable int `json:"unreachable"`
	// Guarded counts the uses that run only outside FIPS 140-3 mode,
	// behind a crypto/fips140.Enabled() guard, in the scanned packages or a
	// dependency.
	Guarded int `json:"guarded"`
	// Through counts a dependency's uses that the entry points reach only
	// through an implementation, which fail with its use.
	Through int `json:"through"`
}

// summarize counts uses by class. Every class is listed, so a zero is
// stated rather than left out.
func summarize(uses []policy.Use) []classCount {
	out := make([]classCount, len(policy.Classes))
	for i, c := range policy.Classes {
		out[i].Class = c
		for _, u := range uses {
			if u.Class == c {
				out[i].Uses++
				if u.Waived != nil {
					out[i].Waived++
					if u.Waived.Category == policy.CategoryVerified {
						out[i].Verified++
					}
				}
				switch u.Reach {
				case policy.ReachNo:
					out[i].Unreachable++
				case policy.ReachGuarded:
					out[i].Guarded++
				}
				if u.Through != nil {
					out[i].Through++
				}
			}
		}
	}
	return out
}

// scanInputs are what the scan was given, after fipsy.hcl and flags: with
// the same inputs and fipsy, a scan gives the same report.
type scanInputs struct {
	// Patterns are the package patterns, from the command line or the
	// config.
	Patterns []string `json:"patterns"`
	// Exclude are target.exclude's patterns, as Patterns are written.
	Exclude []string `json:"exclude,omitempty"`
	// Config is the fipsy.hcl the scan loaded, or empty for the defaults.
	Config string `json:"config"`
	// Sources are the files the config was read from, with their SHA-256.
	Sources []config.Source `json:"sources"`
	// FailOn lists the classes of use that fail the scan.
	FailOn       []string `json:"fail_on"`
	IncludeTests bool     `json:"include_tests"`
	// EntryPoints is the choice of entry points, from --entry-points or
	// the config: auto, main, exported, or both. The scope says which
	// kinds it gave.
	EntryPoints string `json:"entry_points"`
	// Module is the module version the policy requires, or empty.
	Module string `json:"module"`
	// GOFLAGS are the go environment's flags, as go env reports them, which
	// can choose the source: -modfile, -mod, -overlay, or -tags. A path
	// inside the scanned tree is relative to it.
	GOFLAGS []string `json:"GOFLAGS"`
	// GOWORK is the go.work file that chose the modules, relative to the
	// scanned directory, or "off" in module mode.
	GOWORK string `json:"GOWORK"`
	// Date is the day waiver expiry was checked against, YYYY-MM-DD.
	Date string `json:"date"`
}

// scanScope is what the scan's checks covered and what they didn't.
type scanScope struct {
	In  []scopeItem `json:"in"`
	Out []scopeItem `json:"out"`
	// Packages are the packages matching the patterns, whose source was
	// scanned for uses, and Modules the modules that provide them, as path
	// or path@version.
	Packages []string `json:"packages"`
	Modules  []string `json:"modules"`
	// Dependencies are the other non-standard packages in the build, whose
	// source was scanned for uses too, and DependencyModules the modules
	// that provide them.
	Dependencies      []string `json:"dependencies"`
	DependencyModules []string `json:"dependency_modules"`
	// Excluded are the packages matching the patterns that target.exclude
	// leaves out of Packages.
	Excluded []string `json:"excluded,omitempty"`
	// EntryPoints are the kinds of entry point reachability starts from:
	// main, exported, and tests. Exported are the packages whose exported
	// API is one.
	EntryPoints []string `json:"entry_points"`
	Exported    []string `json:"exported,omitempty"`
}

// scanPackage is one main package's declared settings and findings.
type scanPackage struct {
	Package string `json:"package"`
	// DefaultGODEBUG is what the go command computes for the package from
	// the go directive, go.mod godebug lines, and //go:debug directives.
	DefaultGODEBUG string           `json:"DefaultGODEBUG"`
	GoDebug        []goDebugLine    `json:"godebug"`
	Findings       []policy.Finding `json:"findings"`
}

// goDebugLine is a godebug setting in go.mod or a //go:debug directive.
type goDebugLine struct {
	Key   string `json:"key"`
	Value string `json:"value"`
	File  string `json:"file"`
	Line  int    `json:"line"`
}

var scanNotes = []string{
	"GOFIPS140 can't be declared in source. The target's GOFIPS140 comes from --gofips140 or the go environment.",
	"Scans run the go command offline (GOPROXY=off, GONOPROXY=none, GOSUMDB=off, GOTOOLCHAIN=local), so modules and the toolchain must already be local.",
}

// count returns n and noun, plural unless n is 1, as in "2 packages".
func count(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

// entryKinds returns the kinds of entry point that choice, from
// --entry-points or the config, gives for a scan of patterns that match
// mains main packages and libs packages other modules can import. A kind
// the choice names needs a package to start from.
func entryKinds(choice string, mains, libs int, patterns []string) ([]string, error) {
	want := map[string]bool{
		policy.EntryMain:     choice == config.EntryMain || choice == config.EntryBoth || choice == config.EntryAuto && mains > 0,
		policy.EntryExported: choice == config.EntryExported || choice == config.EntryBoth || choice == config.EntryAuto && libs > 0,
	}
	pats := strings.Join(patterns, " ")
	switch {
	case !want[policy.EntryMain] && !want[policy.EntryExported]:
		return nil, fmt.Errorf("no main package, or package other modules can import, matches %s", pats)
	case want[policy.EntryMain] && mains == 0:
		return nil, fmt.Errorf("no main packages match %s, so main can't be an entry point", pats)
	case want[policy.EntryExported] && libs == 0:
		return nil, fmt.Errorf("no package that other modules can import matches %s, so no exported API can be an entry point", pats)
	}
	var kinds []string
	for _, k := range []string{policy.EntryMain, policy.EntryExported} {
		if want[k] {
			kinds = append(kinds, k)
		}
	}
	return kinds, nil
}

// entryText describes the entry points of kinds, the exported API of
// exported packages among them.
func entryText(kinds []string, exported int) string {
	var parts []string
	for _, k := range kinds {
		switch k {
		case policy.EntryMain:
			parts = append(parts, "main and the initialization of every package a main package links")
		case policy.EntryExported:
			parts = append(parts, "the exported functions, variables, and types of "+count(exported, "package")+" that other modules can import, and the initialization of every package they link")
		case policy.EntryTests:
			parts = append(parts, "each test binary's test functions and the packages it links")
		}
	}
	switch len(parts) {
	case 1:
		return parts[0]
	case 2:
		return parts[0] + "; and " + parts[1]
	}
	return strings.Join(parts[:len(parts)-1], "; ") + "; and " + parts[len(parts)-1]
}

// scanScopeFor returns what a scan of pkgs, with mains among them, and of
// their dependencies, deps, covers and doesn't. mods and depMods are the
// modules that provide them. kinds are the kinds of entry point, and
// exported the packages whose exported API is one. foldFIPS says whether
// fips140.Enabled() guards were folded.
func scanScopeFor(pkgs, mods, deps, depMods []string, mains int, kinds, exported []string, includeTests, foldFIPS bool) scanScope {
	// A list in the JSON report is [] when it's empty, not null, as mods
	// is when no package has a Go module, such as with GO111MODULE=off.
	for _, l := range []*[]string{&pkgs, &mods, &deps, &depMods, &kinds} {
		if *l == nil {
			*l = []string{}
		}
	}
	s := scanScope{
		In: []scopeItem{
			{Item: "Source of " + count(len(pkgs), "package"), Reason: "The packages matching the patterns. Uses are references in their source to functions of crypto, the packages below it, and golang.org/x/crypto, and to third-party cryptography that a rule covers. A use no rule flags is unassessed. A use here counts whether or not the program reaches it."},
			{Item: "Source of " + count(len(deps), "dependency package"), Reason: "The other non-standard packages in the build, with the same rules. A dependency's use counts only when the entry points can reach it: " + entryText(kinds, len(exported)) + ". A function is reachable when reachable code calls it or refers to it, or uses a type that has it as a method or contains one that does. A use only code fipsy can't follow reaches, such as a //go:linkname or cgo //export function, is unproven and counts."},
		},
		Out: []scopeItem{
			{Item: "Whether a use runs", Reason: "Reachable means a path exists in the source, not that the program takes it. The path can depend on input or configuration. A fips140.Enabled() guard is folded only as FIPS 140-3 mode guards says."},
		},
		Packages:          pkgs,
		Modules:           mods,
		Dependencies:      deps,
		DependencyModules: depMods,
		EntryPoints:       kinds,
		Exported:          exported,
	}
	if mains > 0 {
		s.In = append(s.In, scopeItem{Item: "Build settings of " + count(mains, "main package"), Reason: "DefaultGODEBUG, as the go command computes it from the go directive, godebug lines, and //go:debug directives, and the target's GOFIPS140, platform, cgo, tags, and GOEXPERIMENT."})
	} else {
		s.Out = append(s.Out, scopeItem{Item: "Build settings", Reason: "No main package matches the patterns. A library's importer builds the program, so its build settings, such as DefaultGODEBUG, are the importer's to check."})
	}
	if includeTests {
		s.In = append(s.In, scopeItem{Item: "Test files", Reason: "include_tests or --include-tests is set, so their uses are reported."})
	} else {
		s.Out = append(s.Out, scopeItem{Item: "Test files", Reason: "Tests don't ship, so their uses aren't reported by default. --include-tests adds them."})
	}
	s.Out = append(s.Out, scopeItem{Item: "//go:debug directives in test files", Reason: "They affect only test binaries."})
	// An importer of the exported API chooses whether it runs in FIPS 140-3
	// mode.
	fromAPI := ""
	if slices.Contains(kinds, policy.EntryExported) {
		fromAPI = " From the exported API, fipsy follows both branches, because the importer chooses the mode."
	}
	switch {
	case foldFIPS:
		s.In = append(s.In, scopeItem{Item: "FIPS 140-3 mode guards", Reason: "Every program, each main package and with tests each test binary, runs in FIPS 140-3 mode by default, so crypto/fips140.Enabled() is true. A use, in the scanned packages or a dependency, that only code its guards skip reaches, an if branch or the statements after a taken branch that returns, is guarded and doesn't fail. A use in the scanned packages that nothing reaches still counts. A guard is a call to fips140.Enabled(), a local variable set once from it, or !, &&, and || of those." + fromAPI})
	case slices.Contains(kinds, policy.EntryMain) || slices.Contains(kinds, policy.EntryTests):
		s.Out = append(s.Out, scopeItem{Item: "FIPS 140-3 mode guards", Reason: "Not every program, main package or test binary, runs in FIPS 140-3 mode by default, so fipsy follows both branches of a crypto/fips140.Enabled() guard."})
	default:
		s.Out = append(s.Out, scopeItem{Item: "FIPS 140-3 mode guards", Reason: "A library's importer chooses whether it runs in FIPS 140-3 mode, so fipsy follows both branches of a crypto/fips140.Enabled() guard."})
	}
	s.In = append(s.In, scopeItem{Item: "Replacements of crypto/rand.Reader", Reason: "crypto/rand.Reader is the module's DRBG unless code replaces it. A program keeps it when no package it links outside the standard library assigns to it, takes its address, or names it in a //go:linkname or //go:linknamestd directive, an assembly file, or a header that one includes, and it doesn't link plugin. A package with a .syso object, or an assembly header fipsy can't find, counts as replacing it. With -overlay, -asmflags, -toolexec, or -linkshared, which build more than the files on disk show, or with -buildmode=plugin or shared, whose host programs fipsy doesn't see, no program counts as keeping it. A use that Go gives crypto/rand.Reader is approved only when every program that links it keeps it."})
	s.In = append(s.In, scopeItem{Item: "Registrations of crypto.Hash implementations", Reason: "(crypto.Hash).New returns the implementation registered last for the hash, which for SHA-2 and SHA-3 is the standard library's, from the module, unless code registers another. A program keeps a hash when no package it links outside the standard library calls crypto.RegisterHash for it, refers to RegisterHash in any other way, such as a call whose hash fipsy can't name or a function value, or names a symbol of package crypto in a //go:linkname or //go:linknamestd directive, an assembly file, or a header that one includes, and it doesn't link plugin. A package with a .syso object, or an assembly header fipsy can't find, counts as registering every hash, and with the build flags that keep a program from counting as keeping crypto/rand.Reader, none counts as keeping one. A use that hashes through (crypto.Hash).New is approved only when every program that links it keeps the hash, and its package imports, directly or not, the standard library package that registers the hash, such as crypto/sha256, so that package initializes first. Until then (crypto.Hash).New panics."})
	s.Out = append(s.Out, scopeItem{Item: "Other ways to replace crypto/rand.Reader or a registered hash", Reason: "C code, and code that a plugin loads, isn't read. A package that fails to load stops the scan."})
	s.Out = append(s.Out, buildLimits...)
	return s
}

func cmdScan(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fl := addScanFlags(fs, formatMarkdown, formatSARIF)
	if help, err := parse(fs, args, stderr); help || err != nil {
		return err
	}
	s, err := scan(fl, flagsSet(fs), fs.Args())
	if err != nil {
		return err
	}
	r := s.report
	out := func(w io.Writer) error {
		// A result needs a location, and go.work or go.mod is where the
		// build checks' settings are chosen.
		mains := map[string]string{}
		for _, p := range s.listing {
			if m := p.Module; m != nil && m.Main {
				mains[m.Path] = m.Dir
			}
		}
		return r.sarif(w, newSarifTree(s.root, mains, rootPath(s.root, s.goDebugFile), r.Inputs.Config))
	}
	if *fl.format != formatSARIF {
		out = func(w io.Writer) error { return emit(w, *fl.format, r, r.text, r.markdown) }
	}
	if err := out(stdout); err != nil {
		return err
	}
	if r.failed() {
		return errFindings
	}
	return nil
}

// scanFlags are the flags that fipsy scan and fipsy run share.
type scanFlags struct {
	format                                                        *format
	dir, gofips140, goos, goarch, tags, entryPoints, failOn, date *string
	includeTests                                                  *bool
}

// addScanFlags registers the scan flags on fs, with the formats in more
// besides JSON and text.
func addScanFlags(fs *flag.FlagSet, more ...format) scanFlags {
	return scanFlags{
		format:       addFormat(fs, more...),
		dir:          fs.String("C", "", "change to `dir` before scanning"),
		gofips140:    fs.String("gofips140", "", "GOFIPS140 of the target build (default: go env GOFIPS140)"),
		goos:         fs.String("goos", "", "GOOS of the target build (default: go env GOOS)"),
		goarch:       fs.String("goarch", "", "GOARCH of the target build (default: go env GOARCH)"),
		tags:         fs.String("tags", "", "comma-separated build `tags` of the target build"),
		includeTests: fs.Bool("include-tests", false, "report uses in test files too"),
		entryPoints:  fs.String("entry-points", "", "where reachability starts: "+strings.Join(config.EntryChoices, ", ")+" (default auto: main for main packages, exported for packages other modules can import)"),
		failOn:       fs.String("fail-on", "", "comma-separated `classes` of use that fail the scan (default "+strings.Join(policy.DefaultFailOn, ",")+")"),
		date:         fs.String("date", "", "the `day`, YYYY-MM-DD, that waiver expiry is checked against (default today)"),
	}
}

// flagsSet returns the names of the flags set on fs's command line.
func flagsSet(fs *flag.FlagSet) map[string]bool {
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	return set
}

// scanResult is a scan's report and what else writing it, or fipsy run,
// needs from the scan.
type scanResult struct {
	report scanReport
	// root is the scanned directory, with symlinks resolved.
	root string
	// listing is go list's view of the build.
	listing []listedPackage
	// owned names the packages in listing that are the program owner's,
	// from ownedPackages.
	owned       map[string]bool
	goDebugFile string
	env         goEnvOverrides
	buildFlags  []string
	cfg         analyzer.Config
}

// scan scans patterns, or the config's patterns, with the flags in fl, of
// which set names those on the command line.
func scan(fl scanFlags, set map[string]bool, patterns []string) (scanResult, error) {
	date := *fl.date
	if !set["date"] {
		date = time.Now().Format(time.DateOnly)
	}
	if _, err := time.Parse(time.DateOnly, date); err != nil {
		return scanResult{}, fmt.Errorf("%w: --date %q isn't a date: use YYYY-MM-DD", errUsage, date)
	}

	// Flags override fipsy.hcl, which overrides the defaults.
	conf, err := loadConfig(*fl.dir)
	if err != nil {
		return scanResult{}, err
	}
	confPatterns, exclude, err := conf.Patterns(cmp.Or(*fl.dir, "."))
	if err != nil {
		return scanResult{}, err
	}
	if len(patterns) == 0 {
		patterns = confPatterns
	}
	if len(patterns) == 0 {
		patterns = []string{"./..."}
	}
	// Tags that are set, even to none, replace any -tags in GOFLAGS.
	tags, tagsSet := conf.Target.Tags, conf.Target.TagsSet
	if set["tags"] {
		tags, tagsSet = slices.DeleteFunc(strings.Split(*fl.tags, ","), func(t string) bool { return t == "" }), true
		if err := config.CheckTags(tags); err != nil {
			return scanResult{}, fmt.Errorf("%w: --tags: %w", errUsage, err)
		}
	}
	var buildFlags []string
	if tagsSet {
		buildFlags = []string{"-tags=" + strings.Join(tags, ",")}
	}
	if !set["include-tests"] {
		*fl.includeTests = conf.Policy.IncludeTests
	}
	entryChoice := conf.Policy.EntryPoints
	if set["entry-points"] {
		if err := config.CheckEntryPoints(*fl.entryPoints); err != nil {
			return scanResult{}, fmt.Errorf("%w: --entry-points: %w", errUsage, err)
		}
		entryChoice = *fl.entryPoints
	}
	failOn := conf.Policy.FailOn
	if set["fail-on"] {
		// Only an empty value means no class. Every listed class has to be
		// valid, so a typo such as "," can't clear the policy.
		failOn = []string{}
		if *fl.failOn != "" {
			failOn = strings.Split(*fl.failOn, ",")
		}
		if err := config.CheckClasses(failOn); err != nil {
			return scanResult{}, fmt.Errorf("%w: --fail-on: %w", errUsage, err)
		}
	}

	// A flag that's set, even to empty, which leaves the choice to go env,
	// overrides the file.
	pick := func(name, flagValue, fileValue string) string {
		if set[name] {
			return flagValue
		}
		return fileValue
	}
	env := goEnvOverrides{
		"GOFIPS140": pick("gofips140", *fl.gofips140, conf.Target.GOFIPS140),
		"GOOS":      pick("goos", *fl.goos, conf.Target.GOOS),
		"GOARCH":    pick("goarch", *fl.goarch, conf.Target.GOARCH),
	}
	target, goDebugFile, workspace, err := scanTarget(*fl.dir, env)
	if err != nil {
		return scanResult{}, err
	}
	if tagsSet {
		target.Tags = strings.Join(tags, ",")
	}
	excluded, err := excludedPackages(*fl.dir, env, patterns, exclude, buildFlags)
	if err != nil {
		return scanResult{}, err
	}
	pkgs, libs, listing, cfg, err := buildPackages(*fl.dir, env, patterns, buildFlags, *fl.includeTests, excluded)
	if err != nil {
		return scanResult{}, err
	}
	kinds, err := entryKinds(entryChoice, len(pkgs), len(libs), patterns)
	if err != nil {
		return scanResult{}, err
	}
	if *fl.includeTests {
		kinds = append(kinds, policy.EntryTests)
	}
	slices.SortFunc(pkgs, func(a, b listedPackage) int { return strings.Compare(a.ImportPath, b.ImportPath) })
	// The go command reports paths with symlinks resolved, such as
	// /private/tmp for /tmp on macOS, so resolve the root the same way.
	root, err := filepath.Abs(*fl.dir)
	if err != nil {
		return scanResult{}, err
	}
	if root, err = filepath.EvalSymlinks(root); err != nil {
		return scanResult{}, err
	}

	// godebug lines come from the workspace's go.work, or else the main
	// module's go.mod. The go command ignores them in any other go.mod.
	var fileLines []goDebugLine
	if goDebugFile != "" {
		if fileLines, err = goModGoDebug(goDebugFile); err != nil {
			return scanResult{}, err
		}
	}

	base := policy.CheckBuild(target)
	inputs := scanInputs{
		Patterns: patterns, Exclude: exclude, Config: rootPath(root, conf.File), Sources: []config.Source{},
		FailOn: failOn, IncludeTests: *fl.includeTests, EntryPoints: entryChoice, Module: conf.Policy.Module, GOWORK: "off", Date: date,
	}
	if workspace != "" {
		inputs.GOWORK = rootPath(root, workspace)
	}
	for _, src := range conf.Sources {
		inputs.Sources = append(inputs.Sources, config.Source{Path: rootPath(root, src.Path), SHA256: src.SHA256})
	}
	r := scanReport{
		Schema: reportSchema, Fipsy: thisFipsy(), Inputs: inputs, Target: target, Module: base.Module,
		Criteria:       criteria{Build: []policy.BuildRule{}, Uses: policy.SourceRules(moduleVersion(base.Module))},
		Packages:       []scanPackage{},
		TargetFindings: []policy.Finding{},
		Notes:          slices.Clone(scanNotes),
	}
	// Without a main package, there are no program build settings to
	// check, but GOFIPS140 still selects the target's module.
	if len(pkgs) > 0 {
		r.Criteria.Build = policy.BuildRules(base.Module)
	}
	if conf.Policy.Module != "" {
		r.Criteria.Build = append(r.Criteria.Build, policy.BuildRule{
			ID: policy.RuleModuleRequired, Level: policy.LevelFail,
			Check: "GOFIPS140 selects module " + conf.Policy.Module + ", which the policy requires.", Source: inputs.Config,
		})
	}
	if len(pkgs) == 0 {
		b := policy.Build{Settings: target, Module: base.Module, Findings: []policy.Finding{}}
		b.RequireModule(conf.Policy.Module, inputs.Config)
		r.TargetFindings = b.Findings
	}
	for _, p := range pkgs {
		s := target
		s.DefaultGODEBUG = p.DefaultGODEBUG
		b := policy.CheckBuild(s)
		b.RequireModule(conf.Policy.Module, inputs.Config)

		lines, err := sourceGoDebug(p)
		if err != nil {
			return scanResult{}, err
		}
		if err := checkGoDebug(p.DefaultGODEBUG, lines); err != nil {
			return scanResult{}, err
		}
		for i := range fileLines {
			fileLines[i].File = rootPath(root, fileLines[i].File)
		}
		for i := range lines {
			lines[i].File = relPath(root, lines[i].File)
		}
		lines = append([]goDebugLine{}, slices.Concat(fileLines, lines)...)
		r.Packages = append(r.Packages, scanPackage{
			Package:        p.ImportPath,
			DefaultGODEBUG: p.DefaultGODEBUG,
			GoDebug:        lines,
			Findings:       b.Findings,
		})
	}

	// After the //go:debug checks: go build rejects the same directives, but
	// with less context.
	cfg.Module = moduleVersion(base.Module)
	cfg.Waivers, cfg.Date = conf.Waivers, date
	// In FIPS 140-3 mode, fips140.Enabled() is true, so the code its
	// guards skip doesn't run. A program not in FIPS 140-3 mode by default
	// can take either branch: a main package then fails a build check,
	// and with tests, a test binary can have its own //go:debug. The
	// exported API's importer chooses, so reachEntries doesn't fold
	// guards from it.
	g := reach.Graph{FoldFIPS: (slices.Contains(kinds, policy.EntryMain) || slices.Contains(kinds, policy.EntryTests)) &&
		!slices.ContainsFunc(listing, func(p listedPackage) bool {
			return p.Name == "main" && !policy.FIPSMode(p.DefaultGODEBUG)
		})}
	// A workspace module that links no package isn't in the listing, but
	// a submodule of it can be.
	// The subject's files are theirs too: each one's go.mod and go.sum.
	// goDir is where the go command runs, spelled as it spells its paths,
	// symlinks and all.
	goDir, err := filepath.Abs(*fl.dir)
	if err != nil {
		return scanResult{}, err
	}
	var mains, modFiles []string
	if workspace != "" || goDebugFile != "" {
		out, err := goCommand(*fl.dir, env, "list", "-m", "-f", "{{.Path}}\t{{.GoMod}}")
		if err != nil {
			return scanResult{}, err
		}
		for line := range strings.Lines(string(out)) {
			path, gomod, _ := strings.Cut(strings.TrimRight(line, "\r\n"), "\t")
			mains = append(mains, path)
			if gomod == "" {
				continue
			}
			// It's relative to the directory with -modfile.
			if !filepath.IsAbs(gomod) {
				gomod = filepath.Join(goDir, gomod)
			}
			modFiles = append(modFiles, gomod, strings.TrimSuffix(gomod, ".mod")+".sum")
		}
	}
	if workspace != "" {
		modFiles = append(modFiles, workspace, workspace+".sum")
	}
	owned := ownedPackages(listing, mains)
	g.FileName = func(p *packages.Package, file string) string { return stepFile(root, p, owned[p.PkgPath], file) }
	var api map[string]bool
	if slices.Contains(kinds, policy.EntryExported) {
		api = map[string]bool{}
		for _, p := range libs {
			api[p.ImportPath] = true
		}
		// An importer of the exported API can set cryptocustomrand=1,
		// replace crypto/rand.Reader, or register a hash, in a program of
		// its own, so what the API links has alternatives, which
		// chooseAlternatives settles by what reaches them.
		byID := map[string]listedPackage{}
		for _, p := range listing {
			byID[p.ImportPath] = p
		}
		cfg.Open = map[string]bool{}
		for _, path := range linked(byID, slices.Collect(maps.Keys(api)), nil) {
			cfg.Open[path] = true
		}
	}
	src, err := sourceUses(*fl.dir, env, patterns, buildFlags, cfg, &g, api, excluded)
	if err != nil {
		return scanResult{}, err
	}
	deps, err := dependencyUses(*fl.dir, root, env, dependencyPaths(listing, src.packages, excluded), buildFlags, owned, cfg, &g)
	if err != nil {
		return scanResult{}, err
	}
	sets := entrySets(listing, pkgs, src.api, kinds, &g)
	res, parts := reachEntries(sets, &g)
	src.add(chooseAlternatives(src.alts, res, sets, parts))
	deps.add(chooseAlternatives(deps.alts, res, sets, parts))
	impls := implementationUses(deps.impls, res, conf.Waivers)
	implWaivers, implMatched := applyBlocks(impls, conf.Waivers, date)
	deps.uses, deps.waivers = append(deps.uses, impls...), append(deps.waivers, implWaivers...)
	reachDependencies(deps.uses, res, sets, parts, failOn)
	throughImplementations(deps.uses, deps.impls, sets, listing, &g, failOn)
	guardScanned(src.uses, res, sets, parts)
	// A path step names a test variant's package by its import path alone,
	// such as app_test for "app_test [app.test]".
	known, mine := map[string]bool{}, map[string]bool{}
	for _, p := range listing {
		path, _, _ := strings.Cut(p.ImportPath, " ")
		known[path] = true
		if owned[p.ImportPath] {
			mine[path] = true
		}
	}
	for _, p := range src.packages {
		path, _, _ := strings.Cut(p, " ")
		mine[path] = true
	}
	attribute(src.uses, true, known, mine, failOn)
	attribute(deps.uses, false, known, mine, failOn)
	for name := range deps.matched {
		src.matched[name] = true
	}
	for name := range implMatched {
		src.matched[name] = true
	}
	overlay, err := readOverlay(goDir, src.goflags)
	if err != nil {
		return scanResult{}, err
	}
	files, sums, err := subjectFiles(root, modFiles, overlay)
	if err != nil {
		return scanResult{}, err
	}
	r.Subject = gitSubject(root, scanSubject{Files: files, Modules: moduleSums(deps.modules, listing, sums)})
	r.Uses, r.Waivers = src.uses, src.waivers
	r.Inputs.GOFLAGS = goFlagsPaths(root, src.goflags)
	r.Scope = scanScopeFor(src.packages, src.modules, deps.packages, deps.modules, len(pkgs), kinds, slices.Sorted(maps.Keys(src.api)), *fl.includeTests, g.FoldFIPS)
	r.Scope.Out = append(r.Scope.Out, omittedScope(src.omitted, deps.omitted)...)
	if len(excluded) > 0 {
		r.Scope.Excluded = slices.Sorted(maps.Keys(excluded))
		r.Scope.Out = append(r.Scope.Out, scopeItem{
			Item:   "Source of " + count(len(excluded), "excluded package") + " as scanned packages",
			Reason: "target.exclude leaves the packages matching " + strings.Join(exclude, " ") + " out of those the patterns match. One that a program links is scanned as a dependency, so a use there counts only when the entry points reach it. An excluded main package isn't scanned and isn't an entry point, and neither an excluded package's tests nor its exported API are entry points.",
		})
	}
	r.Notes = append(r.Notes, policy.ImportNotes(src.imports, moduleVersion(base.Module))...)
	for i := range r.Uses {
		r.Uses[i].File = relPath(root, r.Uses[i].File)
		r.Uses[i].Traces = traceFiles(r.Uses[i].Traces, func(f string) string { return relPath(root, f) })
		switch w := r.Uses[i].Waived; {
		case w == nil:
		case w.Name != "":
			// A block's file is beside fipsy.hcl, which can be above the
			// scanned directory.
			w.File = rootPath(root, w.File)
		default:
			w.File = relPath(root, w.File)
		}
	}
	for i := range r.Waivers {
		r.Waivers[i].File = relPath(root, r.Waivers[i].File)
	}
	// A dependency's file and its comments' are named already, and its
	// blocks are beside fipsy.hcl.
	for _, u := range deps.uses {
		if w := u.Waived; w != nil && w.Name != "" {
			w.File = rootPath(root, w.File)
		}
	}
	// The scanned packages' uses come first. A guarded one has a reach
	// state, as a dependency's does, so the groups are sorted apart.
	slices.SortFunc(r.Uses, compareUses)
	slices.SortFunc(deps.uses, compareUses)
	r.Uses = append(r.Uses, deps.uses...)
	r.Waivers = append(r.Waivers, deps.waivers...)
	r.Summary = summarize(r.Uses)
	// Sorted once every path is relative, so the order doesn't depend on
	// where the tree is.
	r.Waivers = append(r.Waivers, staleBlocks(root, conf.Waivers, src.matched, slices.Concat(src.packages, deps.packages))...)
	for i := range r.Waivers {
		// An expired block is beside fipsy.hcl, which can be above the
		// scanned directory.
		if f := r.Waivers[i].WaiverFile; f != "" {
			r.Waivers[i].WaiverFile = rootPath(root, f)
		}
	}
	slices.SortFunc(r.Waivers, compareWaivers)
	return scanResult{report: r, root: root, listing: listing, owned: owned, goDebugFile: goDebugFile, env: env, buildFlags: buildFlags, cfg: cfg}, nil
}

// traceFiles returns traces with each step's file named by name, as its
// use's file is. The analyzer shares one trace among a call's uses, so it
// copies them.
func traceFiles(traces []policy.Trace, name func(string) string) []policy.Trace {
	out := slices.Clone(traces)
	for i := range out {
		out[i].Steps = slices.Clone(out[i].Steps)
		for j := range out[i].Steps {
			out[i].Steps[j].File = name(out[i].Steps[j].File)
		}
	}
	return out
}

// failingPackages returns the main packages with a failing build check.
func (r scanReport) failingPackages() []scanPackage {
	return slices.DeleteFunc(slices.Clone(r.Packages), func(p scanPackage) bool {
		return !slices.ContainsFunc(p.Findings, func(f policy.Finding) bool { return f.Level == policy.LevelFail })
	})
}

// failingUses returns the unwaived uses whose class is in fail_on, except a
// dependency's uses that don't run in the target, those no entry point
// reaches and those only code a fips140.Enabled() guard skips reaches, and
// those that fail with the use of a module the entry points reach them
// through.
func (r scanReport) failingUses() []policy.Use {
	return slices.DeleteFunc(slices.Clone(r.Uses), func(u policy.Use) bool {
		return u.Waived != nil || !slices.Contains(r.Inputs.FailOn, u.Class) || notRun(u) || u.Through != nil
	})
}

// featureCount is how many of a report's failing uses a feature's
// package brings in, in all and by class.
type featureCount struct {
	pkg string
	// dependency says pkg is a dependency's, where the uses' paths start.
	dependency bool
	total      int
	byClass    map[string]int
}

// featureCounts counts r's failing uses by their feature's package, most
// first. A use with no feature counts under "".
func (r scanReport) featureCounts() []featureCount {
	byPkg := map[string]*featureCount{}
	for _, u := range r.failingUses() {
		var f policy.Feature
		if u.Feature != nil {
			f = *u.Feature
		}
		c := byPkg[f.Package]
		if c == nil {
			c = &featureCount{pkg: f.Package, dependency: f.Dependency, byClass: map[string]int{}}
			byPkg[f.Package] = c
		}
		c.total++
		c.byClass[u.Class]++
	}
	var out []featureCount
	for _, c := range byPkg {
		out = append(out, *c)
	}
	slices.SortFunc(out, func(a, b featureCount) int {
		return cmp.Or(cmp.Compare(b.total, a.total), strings.Compare(a.pkg, b.pkg))
	})
	return out
}

// throughUses groups the uses that fail with a module's use by that use.
func throughUses(uses []policy.Use) map[policy.Through][]policy.Use {
	out := map[policy.Through][]policy.Use{}
	for _, u := range uses {
		if u.Through != nil {
			out[*u.Through] = append(out[*u.Through], u)
		}
	}
	return out
}

// throughOf names u as a use that others fail with names it.
func throughOf(u policy.Use) policy.Through {
	return policy.Through{Rule: u.Rule, Module: u.Module, Function: u.Function, File: u.File, Line: u.Line}
}

func compareThrough(a, b policy.Through) int {
	return cmp.Or(strings.Compare(a.Module, b.Module), strings.Compare(a.Rule, b.Rule), strings.Compare(a.File, b.File), cmp.Compare(a.Line, b.Line))
}

// notRun reports whether u doesn't run in the target: it's a dependency's
// use that no entry point reaches, or it runs only outside FIPS 140-3 mode.
func notRun(u policy.Use) bool {
	return u.Reach == policy.ReachNo || u.Reach == policy.ReachGuarded
}

// guardSite returns the branch node on u's path, named for the
// fips140.Enabled() guard that skips it, or "".
func guardSite(u policy.Use) string {
	for _, st := range slices.Backward(u.Path) {
		if st.Kind == reach.KindBranch {
			return st.Name
		}
	}
	return ""
}

// failed reports whether the scan fails: a build check fails, an unwaived
// use has a class in fail_on, a waiver has a problem, or a run check fails.
func (r scanReport) failed() bool {
	return len(r.failingPackages()) > 0 || r.targetFails() || len(r.failingUses()) > 0 || len(r.Waivers) > 0 || r.runFails()
}

// targetFails reports whether a build check of the target as a whole
// fails.
func (r scanReport) targetFails() bool {
	return slices.ContainsFunc(r.TargetFindings, func(f policy.Finding) bool { return f.Level == policy.LevelFail })
}

func (r scanReport) text(w io.Writer) error {
	t := r.Target
	var b strings.Builder
	fmt.Fprintf(&b, "%s\n", r.Fipsy)
	in := r.Inputs
	fmt.Fprintf(&b, "Inputs: %s, config %s", strings.Join(in.Patterns, " "), cmp.Or(in.Config, "none"))
	for _, src := range in.Sources {
		fmt.Fprintf(&b, ", %s sha256:%s", src.Path, src.SHA256)
	}
	if len(in.GOFLAGS) > 0 {
		fmt.Fprintf(&b, ", GOFLAGS %s", strings.Join(in.GOFLAGS, " "))
	}
	if in.GOWORK != "off" {
		fmt.Fprintf(&b, ", GOWORK %s", in.GOWORK)
	}
	fmt.Fprintf(&b, ", date %s", in.Date)
	b.WriteString("\n")
	fmt.Fprintf(&b, "Subject: %s", r.Subject)
	for _, f := range r.Subject.Files {
		fmt.Fprintf(&b, ", %s sha256:%s", f.Path, f.SHA256)
	}
	fmt.Fprintf(&b, ", go.sum hashes for %d of %s\n", r.Subject.hashed(), count(len(r.Subject.Modules), "dependency module"))
	fmt.Fprintf(&b, "Target: %s %s/%s, CGO_ENABLED=%s, GOFIPS140=%s", t.GoVersion, t.GOOS, t.GOARCH, t.CGOEnabled, orUnset(t.GOFIPS140))
	if t.GOEXPERIMENT != "" {
		fmt.Fprintf(&b, ", GOEXPERIMENT=%s", t.GOEXPERIMENT)
	}
	if t.ArchFeatureVar != "" {
		fmt.Fprintf(&b, ", %s=%s", t.ArchFeatureVar, t.ArchFeature)
	}
	b.WriteString("\n")
	fmt.Fprintf(&b, "Policy: fail on %s", cmp.Or(strings.Join(in.FailOn, ", "), "no class of use"))
	if in.Module != "" {
		fmt.Fprintf(&b, ", module %s required", in.Module)
	}
	fmt.Fprintf(&b, ", entry points %s (%s)", in.EntryPoints, strings.Join(r.Scope.EntryPoints, ", "))
	b.WriteString("\n")
	if m := r.Module; m != nil {
		fmt.Fprintf(&b, "  Module %s: CMVP %s (%s, sunset %s), CAVP %s\n",
			m.Version, m.CMVP, m.Status, m.Sunset, strings.Join(m.CAVP, ", "))
	}
	fmt.Fprintf(&b, "Scope: %s in %s\n", count(len(r.Scope.Packages), "package"), cmp.Or(strings.Join(r.Scope.Modules, ", "), "no module"))
	writeScope(&b, r.Scope.In, r.Scope.Out)
	r.Criteria.text(&b, moduleVersion(r.Module))
	if len(r.Packages) == 0 {
		b.WriteString("No main package, so no build settings: a library's importer chooses them.\n")
		for _, f := range r.TargetFindings {
			fmt.Fprintf(&b, "  %s %s (%s): %s\n    Source: %s\n",
				strings.ToUpper(f.Level), f.Rule, strings.Join(f.Evidence, ", "), f.Message, f.Source)
		}
	}
	for _, p := range r.Packages {
		fmt.Fprintf(&b, "%s: DefaultGODEBUG=%s\n", p.Package, orUnset(p.DefaultGODEBUG))
		for _, l := range p.GoDebug {
			fmt.Fprintf(&b, "  %s=%s at %s:%d\n", l.Key, l.Value, l.File, l.Line)
		}
		for _, f := range p.Findings {
			fmt.Fprintf(&b, "  %s %s (%s): %s\n    Source: %s\n",
				strings.ToUpper(f.Level), f.Rule, strings.Join(f.Evidence, ", "), f.Message, f.Source)
		}
		if len(p.Findings) == 0 {
			b.WriteString("  No findings.\n")
		}
	}
	if len(r.Uses) == 0 {
		b.WriteString("No uses in the scanned packages.\n")
	}
	writeSummary(&b, r.Summary)
	// An approved or unassessed use isn't a finding, so unless it fails
	// the scan, the text counts it by function and leaves its positions to
	// the JSON.
	counted := []string{policy.ClassApproved, policy.ClassUnassessed}
	// A waived use is listed, so every waiver that applies is visible. A
	// dependency's use that doesn't run in the target is counted by module.
	listed := func(u policy.Use) bool {
		return u.Waived != nil || !notRun(u) && (!slices.Contains(counted, u.Class) || slices.Contains(in.FailOn, u.Class))
	}
	if slices.ContainsFunc(r.Uses, listed) {
		fmt.Fprintf(&b, "Uses (evidence: %s, and %s for a dependency's use that an entry point reaches):\n", policy.EvidenceReferenced, policy.EvidenceReachable)
	}
	byFunc, unreachable, guarded := map[string]map[string]int{}, map[string]int{}, map[string]int{}
	through := throughUses(r.Uses)
	for _, u := range r.Uses {
		fn := u.Function
		if u.Argument != "" {
			fn += " with " + u.Argument
		}
		if u.Through != nil {
			continue
		}
		if u.Reach == policy.ReachNo && u.Waived == nil {
			unreachable[u.Module+": "+u.Class+" "+fn]++
			continue
		}
		if u.Reach == policy.ReachGuarded && u.Waived == nil {
			guarded[u.Module+": "+u.Class+" "+fn+", skipped by "+guardSite(u)]++
			continue
		}
		if !listed(u) {
			if byFunc[u.Class] == nil {
				byFunc[u.Class] = map[string]int{}
			}
			byFunc[u.Class][fn]++
			continue
		}
		fmt.Fprintf(&b, "  %s:%d:%d: %s %s: %s: %s\n    Source: %s\n",
			u.File, u.Line, u.Column, strings.ToUpper(u.Class), u.Rule, fn, u.Message, u.Source)
		// A use whose argument decided it shows every trace, so the
		// deciding one is among them. Otherwise a trace that goes past the
		// call or stops has a line: the line above shows the rest.
		for _, t := range u.Traces {
			if u.Argument != "" || len(t.Steps) > 1 || t.Stopped != "" {
				fmt.Fprintf(&b, "    Trace %s\n", traceText(t))
			}
		}
		switch {
		case u.Reach == policy.ReachUnproven && len(u.Path) == 0:
			fmt.Fprintf(&b, "    Reach: unproven: fipsy has no summary of %s, so it can't show nothing calls it.\n", u.Caller)
		case u.Reach == policy.ReachUnproven:
			fmt.Fprintf(&b, "    Reach: unproven, from code fipsy can't follow: %s\n", pathText(u.Path))
		case u.Reach == policy.ReachGuarded:
			fmt.Fprintf(&b, "    Reach: guarded: runs only outside FIPS 140-3 mode, so it doesn't fail: %s\n", pathText(u.Path))
		case len(u.Path) > 0:
			fmt.Fprintf(&b, "    Path: %s\n", pathText(u.Path))
		case u.Reach == policy.ReachNo:
			b.WriteString("    Reach: unreachable: no entry point reaches it, so it doesn't fail.\n")
		}
		if len(r.Scope.EntryPoints) > 1 && len(u.EntryPoints) > 0 {
			fmt.Fprintf(&b, "    From entry points: %s\n", strings.Join(u.EntryPoints, ", "))
		}
		if n := len(through[throughOf(u)]); n > 0 {
			fmt.Fprintf(&b, "    Only through this implementation: %s, listed below, which %s with it.\n", count(n, "more failing use"), plural(n, "fails", "fail"))
		}
		if w := u.Waived; w != nil {
			fmt.Fprintf(&b, "    WAIVED %s at %s:%d: %s\n", w.Category, w.File, w.Line, w.Reason)
			if w.Name != "" {
				fmt.Fprintf(&b, "      by waiver %q, owner %s", w.Name, w.Owner)
				if w.Expires != "" {
					fmt.Fprintf(&b, ", expires %s", w.Expires)
				}
				b.WriteString("\n")
			}
		}
	}
	for _, class := range counted {
		if len(byFunc[class]) == 0 {
			continue
		}
		fmt.Fprintf(&b, "%s uses by function, with positions and argument traces in the JSON report:\n", strings.ToUpper(class[:1])+class[1:])
		for _, fn := range slices.Sorted(maps.Keys(byFunc[class])) {
			fmt.Fprintf(&b, "  %s: %s\n", fn, count(byFunc[class][fn], "use"))
		}
	}
	if len(unreachable) > 0 {
		b.WriteString("Unwaived dependency uses no entry point reaches, which don't fail, by module:\n")
		for _, k := range slices.Sorted(maps.Keys(unreachable)) {
			fmt.Fprintf(&b, "  %s: %s\n", k, count(unreachable[k], "use"))
		}
	}
	if len(guarded) > 0 {
		b.WriteString("Unwaived uses that run only outside FIPS 140-3 mode, which don't fail, by module and guard:\n")
		for _, k := range slices.Sorted(maps.Keys(guarded)) {
			fmt.Fprintf(&b, "  %s: %s\n", k, count(guarded[k], "use"))
		}
	}
	if len(through) > 0 {
		b.WriteString("Dependency uses the entry points reach only through an implementation, a package that a rule classifies as outside the module in full, which fail with its use, not on their own:\n")
		for _, k := range slices.SortedFunc(maps.Keys(through), compareThrough) {
			fmt.Fprintf(&b, "  %s, through %s at %s:%d:\n", k.Module, k.Rule, k.File, k.Line)
			for _, u := range through[k] {
				fmt.Fprintf(&b, "    %s:%d:%d: %s %s: %s\n", u.File, u.Line, u.Column, strings.ToUpper(u.Class), u.Rule, u.Function)
			}
		}
	}
	if counts := r.featureCounts(); len(counts) > 0 {
		b.WriteString("Failing uses by feature, the package of the owner's code that brings them in:\n")
		for _, c := range counts {
			var classes []string
			for _, class := range r.Inputs.FailOn {
				if n := c.byClass[class]; n > 0 {
					classes = append(classes, fmt.Sprintf("%s %d", class, n))
				}
			}
			pkg := cmp.Or(c.pkg, "no path")
			if c.dependency {
				pkg += ", a dependency where the paths start"
			}
			fmt.Fprintf(&b, "  %s: %s (%s)\n", pkg, count(c.total, "use"), strings.Join(classes, ", "))
		}
	}
	if len(r.Waivers) > 0 {
		b.WriteString("Waiver findings:\n")
	}
	for _, w := range r.Waivers {
		fmt.Fprintf(&b, "  %s:%d:%d: FAIL %s: %s\n", w.File, w.Line, w.Column, w.Rule, w.Message)
	}
	if r.Run != nil {
		r.runText(&b)
	}
	for _, n := range r.Notes {
		fmt.Fprintf(&b, "Note: %s\n", n)
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// writeSummary writes the count of uses of each class, as in "Uses by class:
// 1 not-allowed, 0 outside-module, 2 unknown (1 waived), 5 unassessed (2
// unreachable), 3 approved".
func writeSummary(b *strings.Builder, summary []classCount) {
	parts := make([]string, len(summary))
	for i, c := range summary {
		parts[i] = fmt.Sprintf("%d %s", c.Uses, c.Class)
		var notes []string
		if c.Waived > 0 {
			notes = append(notes, fmt.Sprintf("%d waived", c.Waived))
		}
		if c.Verified > 0 {
			notes = append(notes, fmt.Sprintf("%d verified", c.Verified))
		}
		if c.Unreachable > 0 {
			notes = append(notes, fmt.Sprintf("%d unreachable", c.Unreachable))
		}
		if c.Guarded > 0 {
			notes = append(notes, fmt.Sprintf("%d guarded", c.Guarded))
		}
		if c.Through > 0 {
			notes = append(notes, fmt.Sprintf("%d through an implementation", c.Through))
		}
		if len(notes) > 0 {
			parts[i] += " (" + strings.Join(notes, ", ") + ")"
		}
	}
	fmt.Fprintf(b, "Uses by class: %s\n", strings.Join(parts, ", "))
}

// traceText writes a trace as "key: k (main.go:14) ← make([]byte, 10)
// (main.go:12)", from the argument to its origin, and why it stopped.
func traceText(t policy.Trace) string {
	parts := make([]string, len(t.Steps))
	for i, st := range t.Steps {
		parts[i] = fmt.Sprintf("%s (%s:%d)", st.Expr, st.File, st.Line)
	}
	s := t.Argument + ": " + strings.Join(parts, " ← ")
	if t.Stopped != "" {
		s += "; stopped: " + t.Stopped
	}
	return s
}

// pathText writes a path from an entry point as "a → b → (refers to) c":
// each step after the first follows an arrow, with how it's reached unless
// it's a call.
func pathText(steps []policy.Step) string {
	var b strings.Builder
	for i, st := range steps {
		if i > 0 {
			b.WriteString(" → ")
			if st.Edge != reach.EdgeCalls {
				b.WriteString("(" + st.Edge + ") ")
			}
		}
		b.WriteString(st.Name)
	}
	return b.String()
}

// stepFile names file, of package p, as a path step gives it, the way a
// use's file is named: relative to root, the scanned directory, for a file
// inside it of a main module or another package of the program owner's,
// which owned says p is, and otherwise within its module, as
// path@version/file, or path/file for a main module. A file outside any
// module, such as the standard library's, has none: its absolute path says
// nothing that the step's name doesn't, and it names a directory on the
// scanning machine.
func stepFile(root string, p *packages.Package, owned bool, file string) string {
	m := p.Module
	if m == nil {
		return ""
	}
	if m.Main || owned {
		if rel := relPath(root, file); rel != file {
			return rel
		}
	}
	if f := moduleFile(m, file); f != file {
		return f
	}
	return ""
}

// rootPath returns path, a file at the module or workspace root, relative to
// base, which is at or below that root. Like relPath, it keeps reports from
// depending on where the tree is checked out. base has its symlinks
// resolved, so path is resolved too: the go command reports GOMOD and
// GOWORK as it found them, such as /var/... for /private/var/... on macOS.
func rootPath(base, path string) string {
	if path == "" {
		return ""
	}
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		path = resolved
	}
	rel, err := filepath.Rel(base, path)
	if err != nil {
		return path
	}
	return filepath.ToSlash(rel)
}

// relPath returns path relative to base when it's inside base, so reports
// don't depend on where the tree is checked out. base has its symlinks
// resolved, and path is tried as given and then resolved too: go/packages
// reports file names as the go command found them, such as /var/... for
// /private/var/... on macOS.
func relPath(base, path string) string {
	inside := func(p string) (string, bool) {
		rel, err := filepath.Rel(base, p)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return "", false
		}
		return filepath.ToSlash(rel), true
	}
	if rel, ok := inside(path); ok {
		return rel
	}
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		if rel, ok := inside(resolved); ok {
			return rel
		}
	}
	return path
}

// goEnvOverrides are go environment variables that flags set. Empty values
// are left to the environment.
type goEnvOverrides map[string]string

// offline keeps the go command from downloading modules, checksums, or a
// toolchain, so scans stay offline. Missing local inputs become errors.
// GOPROXY=off alone isn't enough: modules matching GONOPROXY, which defaults
// to GOPRIVATE, are still fetched directly, so GONOPROXY=none matches none.
var offline = goEnvOverrides{"GOPROXY": "off", "GONOPROXY": "none", "GOSUMDB": "off", "GOTOOLCHAIN": "local"}

// environ returns the process environment with offline and the overrides
// applied.
func (o goEnvOverrides) environ() []string {
	set := maps.Clone(offline)
	for k, v := range o {
		if v != "" {
			set[k] = v
		}
	}
	env := slices.DeleteFunc(os.Environ(), func(kv string) bool {
		k, _, _ := strings.Cut(kv, "=")
		_, ok := set[k]
		return ok
	})
	for _, k := range slices.Sorted(maps.Keys(set)) {
		env = append(env, k+"="+set[k])
	}
	return env
}

// goCommand runs the go command in dir with env and returns its stdout. The
// arguments are fixed flags plus, after "--", package patterns, so a pattern
// can't act as a flag.
func goCommand(dir string, env goEnvOverrides, args ...string) ([]byte, error) {
	cmd := exec.Command("go", args...) //nolint:gosec // G204: fixed go subcommands and flags; user patterns follow "--".
	cmd.Dir = dir
	cmd.Env = env.environ()
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("go %s: %w\n%s", args[0], err, strings.TrimSpace(stderr.String()))
	}
	return out, nil
}

// scanTarget reads the target build's settings from go env, with overrides.
// It also returns the file whose godebug lines apply: go.work in workspace
// mode, else the main module's go.mod, else "". workspace is the go.work
// file in workspace mode, and "" in module mode.
func scanTarget(dir string, env goEnvOverrides) (s policy.Settings, goDebugFile, workspace string, err error) {
	vars := slices.Concat([]string{"env", "-json", "GOVERSION", "GOROOT", "GOFIPS140", "GOOS", "GOARCH", "CGO_ENABLED", "GOEXPERIMENT", "GOWORK", "GOMOD", "GOFLAGS"}, policy.ArchFeatureVars())
	out, err := goCommand(dir, env, vars...)
	if err != nil {
		return s, "", "", err
	}
	var e map[string]string
	if err := json.Unmarshal(out, &e); err != nil {
		return s, "", "", fmt.Errorf("reading go env: %w", err)
	}
	snapshot, err := policy.ResolveGOFIPS140(e["GOROOT"], e["GOFIPS140"])
	if err != nil {
		return s, "", "", err
	}
	switch {
	case e["GOWORK"] != "" && e["GOWORK"] != "off":
		goDebugFile, workspace = e["GOWORK"], e["GOWORK"]
	case e["GOMOD"] != "" && e["GOMOD"] != os.DevNull:
		// go env GOMOD ignores -modfile in GOFLAGS, but go list -m reports
		// the file the go command reads, relative to dir when -modfile is.
		out, err := goCommand(dir, env, "list", "-m", "-f", "{{.GoMod}}")
		if err != nil {
			return s, "", "", err
		}
		goDebugFile = strings.TrimSpace(string(out))
		if !filepath.IsAbs(goDebugFile) {
			goDebugFile = filepath.Join(dir, goDebugFile)
		}
		// Resolve symlinks, as the go command does for GOMOD, so relPath
		// can shorten the path.
		if goDebugFile, err = filepath.Abs(goDebugFile); err != nil {
			return s, "", "", err
		}
		if goDebugFile, err = filepath.EvalSymlinks(goDebugFile); err != nil {
			return s, "", "", err
		}
	}
	tags, err := goFlagsTags(e["GOFLAGS"])
	if err != nil {
		return s, "", "", err
	}
	s = policy.Settings{
		GoVersion:    e["GOVERSION"],
		GOFIPS140:    snapshot,
		GOEXPERIMENT: e["GOEXPERIMENT"],
		CGOEnabled:   e["CGO_ENABLED"],
		Tags:         tags,
		GOOS:         e["GOOS"],
		GOARCH:       e["GOARCH"],
	}
	if v := policy.ArchFeatureVar(s.GOARCH); v != "" {
		s.ArchFeatureVar, s.ArchFeature = v, e[v]
	}
	return s, goDebugFile, workspace, nil
}

// goFlagsTags returns the build tags that a -tags flag in GOFLAGS sets. The
// last one wins, as on a command line.
func goFlagsTags(goflags string) (string, error) {
	fields, err := splitQuoted(goflags)
	if err != nil {
		return "", fmt.Errorf("parsing GOFLAGS: %w", err)
	}
	var tags string
	for _, f := range fields {
		// The go command accepts -flag and --flag.
		if strings.HasPrefix(f, "--") {
			f = f[1:]
		}
		if v, ok := strings.CutPrefix(f, "-tags="); ok {
			tags = v
		}
	}
	return tags, nil
}

// listedPackage is the part of go list -json that scan uses.
type listedPackage struct {
	ImportPath     string
	Name           string
	Dir            string
	DepOnly        bool
	Standard       bool
	GoFiles        []string
	CgoFiles       []string
	SFiles         []string
	SysoFiles      []string
	Imports        []string
	DefaultGODEBUG string
	Module         *listedModule
	Error          *listError
	DepsErrors     []*listError
}

// ownedPackages returns the import paths of the packages in listing that
// are the program owner's: those of a main module, which in workspace mode
// is each workspace module, and of a module that a directory replaces
// whose path is one of mains, the main modules' paths, or below one, such
// as a submodule in the same repository. Their //fipsy:waive comments
// apply whether or not the patterns match them. A directory that replaces
// a module with another path, such as a patched copy of a third party's,
// stays a dependency: its comments are its authors'.
func ownedPackages(listing []listedPackage, mains []string) map[string]bool {
	below := func(path string) bool {
		return slices.ContainsFunc(mains, func(main string) bool { return path == main || strings.HasPrefix(path, main+"/") })
	}
	owned := map[string]bool{}
	for _, p := range listing {
		m := p.Module
		if m == nil || p.Standard {
			continue
		}
		if m.Main || m.Replace != nil && m.Replace.Version == "" && below(m.Path) {
			owned[p.ImportPath] = true
		}
	}
	return owned
}

// listedModule is a package's module in go list -json.
type listedModule struct {
	Path    string
	Version string
	Main    bool
	Dir     string
	Replace *listedModule
}

// listError is a package loading error from go list.
type listError struct {
	Err string
}

// goList lists the packages matching patterns and their dependencies, with
// test packages too when test is set. A package that fails to load is an
// error. A vendored package's module gets its directory in vendor/, so a
// report names its files as it would in the module cache.
func goList(dir string, env goEnvOverrides, patterns, buildFlags []string, test bool) ([]listedPackage, error) {
	args := []string{"list", "-deps", "-json=ImportPath,Name,Dir,DepOnly,Standard,GoFiles,CgoFiles,SFiles,SysoFiles,Imports,DefaultGODEBUG,Module,Error,DepsErrors"}
	if test {
		args = append(args, "-test")
	}
	out, err := goCommand(dir, env, slices.Concat(args, buildFlags, []string{"--"}, patterns)...)
	if err != nil {
		return nil, err
	}
	var pkgs []listedPackage
	for dec := json.NewDecoder(bytes.NewReader(out)); dec.More(); {
		var p listedPackage
		if err := dec.Decode(&p); err != nil {
			return nil, fmt.Errorf("reading go list: %w", err)
		}
		// go list exits 0 when a package or a dependency fails to load,
		// such as a module that isn't local. Don't report on a partial load.
		if p.Error != nil {
			return nil, fmt.Errorf("go list: %s: %s", p.ImportPath, p.Error.Err)
		}
		if len(p.DepsErrors) > 0 {
			return nil, fmt.Errorf("go list: %s: dependency: %s", p.ImportPath, p.DepsErrors[0].Err)
		}
		if m := p.Module; m != nil && m.Dir == "" {
			path, _, _ := strings.Cut(p.ImportPath, " ")
			m.Dir = vendoredModuleDir(m.Path, path, p.Dir)
		}
		pkgs = append(pkgs, p)
	}
	return pkgs, nil
}

// omittedScope returns a scope item for each reason that references in
// sets, the scanned packages' and the dependencies', aren't uses.
func omittedScope(sets ...map[analyzer.Omission]bool) []scopeItem {
	n := map[string]int{}
	for _, set := range sets {
		for o := range set {
			n[o.Reason]++
		}
	}
	var out []scopeItem
	if c := n[policy.OmittedInternal]; c > 0 {
		out = append(out, scopeItem{
			Item:   count(c, "reference") + " within a golang.org/x/crypto package",
			Reason: "A golang.org/x/crypto package's references to its own functions that no rule covers, such as ssh calling ssh.Marshal, aren't uses. The use is the reference into the package. A reference to another package, such as ssh calling crypto/hmac.New, is a use, and so is one that a rule covers.",
		})
	}
	if c := n[policy.OmittedStatus]; c > 0 {
		out = append(out, scopeItem{
			Item:   count(c, "reference") + " to crypto/fips140's mode",
			Reason: "crypto/fips140.Enabled, Enforced, and Version report the mode and compute nothing, so references to them aren't uses. A guard on Enabled is folded as FIPS 140-3 mode guards says. WithoutEnforcement is a use.",
		})
	}
	return out
}

// excludedPackages returns the packages that both patterns and exclude
// match. Each list is matched on its own, as go list matches it, so a
// pattern needn't be spelled as go list spells it. A pattern that matches
// nothing, or a missing package, excludes nothing: the scan's own listing
// reports what the patterns can't load. It's an error for exclude to leave
// no package.
func excludedPackages(dir string, env goEnvOverrides, patterns, exclude, buildFlags []string) (map[string]bool, error) {
	if len(exclude) == 0 {
		return nil, nil
	}
	list := func(patterns []string) (map[string]bool, error) {
		out, err := goCommand(dir, env, slices.Concat([]string{"list", "-e", "-f", "{{.ImportPath}}"}, buildFlags, []string{"--"}, patterns)...)
		if err != nil {
			return nil, err
		}
		paths := map[string]bool{}
		for line := range strings.Lines(string(out)) {
			paths[strings.TrimRight(line, "\r\n")] = true
		}
		return paths, nil
	}
	matched, err := list(patterns)
	if err != nil {
		return nil, err
	}
	excluded, err := list(exclude)
	if err != nil {
		return nil, err
	}
	maps.DeleteFunc(excluded, func(path string, _ bool) bool { return !matched[path] })
	if len(excluded) == len(matched) {
		return nil, fmt.Errorf("target.exclude %s leaves none of the packages %s matches", strings.Join(exclude, " "), strings.Join(patterns, " "))
	}
	return excluded, nil
}

// inExcludedTest reports whether id, a package's go list ImportPath or
// go/packages ID, is in the test binary of a package in excluded: "p
// [p.test]", "q [p.test]", "p_test [p.test]", or, when testMain says id
// is the test main the go command generates, "p.test".
func inExcludedTest(excluded map[string]bool, id string, testMain bool) bool {
	if _, variant, ok := strings.Cut(id, " ["); ok {
		return excluded[strings.TrimSuffix(variant, ".test]")]
	}
	return testMain && excluded[strings.TrimSuffix(id, ".test")]
}

// buildPackages lists what scan needs from go list: the main packages
// matching patterns, and the analyzer's view of the build. That's the
// version of every module that provides a package, the set of package
// paths, and whether each package is in a program with cryptocustomrand=1.
// Versions are as policy.RuleFor wants: the replacement's version for a
// replacement with the same path, or "=> path version" for any other
// replacement. With includeTests, the view includes test binaries and their
// dependencies. listing is the go list output the view comes from.
func buildPackages(dir string, env goEnvOverrides, patterns, buildFlags []string, includeTests bool, excluded map[string]bool) (mains, libs, listing []listedPackage, cfg analyzer.Config, err error) {
	pkgs, err := goList(dir, env, patterns, buildFlags, false)
	if err != nil {
		return nil, nil, nil, cfg, err
	}
	// Mains come from this listing: with -test, generated test mains are
	// named main too, and only their import paths tell them apart.
	for _, p := range pkgs {
		switch {
		case p.DepOnly, excluded[p.ImportPath]:
		case p.Name == "main":
			mains = append(mains, p)
		case importable(p):
			libs = append(libs, p)
		}
	}
	// A generated test main is in the -test listing only. A package of
	// the build can have the path p.test too.
	built := map[string]bool{}
	if includeTests {
		for _, p := range pkgs {
			built[p.ImportPath] = true
		}
		if pkgs, err = goList(dir, env, patterns, buildFlags, true); err != nil {
			return nil, nil, nil, cfg, err
		}
	}
	// No program is an excluded main package or an excluded package's test
	// binary. An excluded package that isn't main stays, as a dependency.
	pkgs = slices.DeleteFunc(pkgs, func(p listedPackage) bool {
		testMain := includeTests && p.Name == "main" && !built[p.ImportPath] && strings.HasSuffix(p.ImportPath, ".test")
		return p.Name == "main" && excluded[p.ImportPath] || inExcludedTest(excluded, p.ImportPath, testMain)
	})
	deps, paths, std := map[string]string{}, map[string]bool{}, map[string]bool{}
	for _, p := range pkgs {
		// A test variant is "path [path.test]".
		path, _, _ := strings.Cut(p.ImportPath, " ")
		paths[path] = true
		if p.Standard {
			std[path] = true
		}
		m := p.Module
		if m == nil {
			continue
		}
		switch r := m.Replace; {
		case r == nil:
			deps[m.Path] = m.Version
		case r.Path == m.Path && r.Version != "":
			deps[m.Path] = r.Version
		default:
			deps[m.Path] = strings.TrimSpace("=> " + r.Path + " " + r.Version)
		}
	}
	kept, hashes := map[string]bool{}, map[string]map[string]bool{}
	// With these flags, the files on disk aren't all the go command builds,
	// so nothing shows that a program keeps crypto/rand.Reader or the
	// standard library's hashes.
	switch unread, err := unreadSource(dir, env, buildFlags); {
	case err != nil:
		return nil, nil, nil, cfg, err
	case !unread:
		if kept, err = readerKept(pkgs); err != nil {
			return nil, nil, nil, cfg, err
		}
		if hashes, err = hashKept(pkgs); err != nil {
			return nil, nil, nil, cfg, err
		}
	}
	// The patterns can name standard library packages, such as crypto/cipher.
	cfg = analyzer.Config{
		Deps: deps, AllDeps: true, Packages: paths, IncludeTests: includeTests, CustomRand: customRand(pkgs), TestRandom: testRandom(pkgs),
		ReaderKept: kept, HashKept: hashes,
		Standard: func(pkg string) bool { return std[pkg] },
	}
	return mains, libs, pkgs, cfg, nil
}

// importable reports whether other modules can import p, a package that
// isn't main: it's outside the standard library, and no element of its
// path is internal.
func importable(p listedPackage) bool {
	return !p.Standard && !slices.Contains(strings.Split(p.ImportPath, "/"), "internal")
}

// readerKept maps each package that a program in pkgs links to whether
// every such program keeps crypto/rand.Reader, the module's DRBG, as the
// standard library sets it: no package in the program outside the standard
// library replaces it (replacesReader), and the program doesn't link
// plugin, which loads code fipsy doesn't see. A program is a main package,
// including a test binary in a -test listing. A package that no program
// links isn't in the map. Keys are package paths without a test variant's
// suffix.
func readerKept(pkgs []listedPackage) (map[string]bool, error) {
	byID := map[string]listedPackage{}
	replaced := map[string]bool{}
	for _, p := range pkgs {
		byID[p.ImportPath] = p
		path, _, _ := strings.Cut(p.ImportPath, " ")
		if path == "plugin" {
			replaced[p.ImportPath] = true
		}
		if p.Standard {
			continue
		}
		r, err := replacesReader(p)
		if err != nil {
			return nil, err
		}
		replaced[p.ImportPath] = r
	}
	m := map[string]bool{}
	for _, p := range pkgs {
		if p.Name != "main" {
			continue
		}
		ids := linkedIDs(byID, p.ImportPath)
		keeps := !slices.ContainsFunc(ids, func(id string) bool { return replaced[id] })
		for _, id := range ids {
			path, _, _ := strings.Cut(id, " ")
			if k, ok := m[path]; ok && !k {
				continue
			}
			m[path] = keeps
		}
	}
	return m, nil
}

// linkedIDs returns the IDs of the package at id in byID and of every
// package it imports, directly or not.
func linkedIDs(byID map[string]listedPackage, id string) []string {
	var ids []string
	seen := map[string]bool{}
	for queue := []string{id}; len(queue) > 0; {
		id := queue[0]
		queue = queue[1:]
		if seen[id] {
			continue
		}
		seen[id] = true
		ids = append(ids, id)
		queue = append(queue, byID[id].Imports...)
	}
	return ids
}

// unreadFlags are build flags with which the go command builds more than
// the files on disk show: -overlay replaces files with others, -asmflags
// can define assembler macros with -D, and -toolexec runs another program in
// place of each tool. With -linkshared, a boolean flag, the program loads
// packages from shared libraries built apart from it.
var unreadFlags = []string{"overlay", "asmflags", "toolexec"}

// unreadBuildModes are build modes whose main package isn't the whole
// program: a plugin runs in a host program it doesn't import, and a shared
// library in programs built apart from it.
var unreadBuildModes = []string{"plugin", "shared"}

// unreadSource reports whether the go command builds with one of
// unreadFlags or unreadBuildModes, or with -linkshared true, from buildFlags
// or go env GOFLAGS, so the listed packages may not be all the code in a
// program. As for the go command, the last -linkshared wins, and a value
// that isn't a boolean counts as true.
func unreadSource(dir string, env goEnvOverrides, buildFlags []string) (bool, error) {
	out, err := goCommand(dir, env, "env", "GOFLAGS")
	if err != nil {
		return false, err
	}
	goflags, err := splitQuoted(strings.TrimSpace(string(out)))
	if err != nil {
		return false, fmt.Errorf("go env GOFLAGS: %w", err)
	}
	flags := slices.Concat(goflags, buildFlags)
	linkshared := false
	for i, f := range flags {
		if !strings.HasPrefix(f, "-") {
			continue
		}
		name, value, hasValue := strings.Cut(strings.TrimLeft(f, "-"), "=")
		if name == "buildmode" && !hasValue && i+1 < len(flags) {
			value = flags[i+1]
		}
		if name == "linkshared" {
			on, err := strconv.ParseBool(value)
			linkshared = !hasValue || err != nil || on
		}
		if slices.Contains(unreadFlags, name) || name == "buildmode" && slices.Contains(unreadBuildModes, value) {
			return true, nil
		}
	}
	return linkshared, nil
}

// replacesReader reports whether package p's source can replace
// crypto/rand.Reader: an assignment to it, its address, a //go:linkname
// directive that names it, or an assembly reference to it, in an assembly
// file or a header it includes. A .syso object, or an included header
// fipsy can't find, counts, because fipsy can't read it. A Go file without
// the identifier Reader can't, so it isn't parsed: Go has no escapes in
// identifiers or directives. A local variable or field named like the
// import is taken for it.
func replacesReader(p listedPackage) (bool, error) {
	if len(p.SysoFiles) > 0 {
		return true, nil
	}
	file := func(name string) string {
		if filepath.IsAbs(name) {
			return name
		}
		return filepath.Join(p.Dir, name)
	}
	seen := map[string]bool{}
	for _, name := range p.SFiles {
		r, err := asmNames(p.Dir, file(name), "crypto∕rand", seen)
		if err != nil || r {
			return r, err
		}
	}
	fset := token.NewFileSet()
	for _, name := range slices.Concat(p.GoFiles, p.CgoFiles) {
		src, err := os.ReadFile(file(name))
		if err != nil {
			return false, fmt.Errorf("reading %s: %w", file(name), err)
		}
		if !bytes.Contains(src, []byte("Reader")) {
			continue
		}
		f, err := parser.ParseFile(fset, file(name), src, parser.ParseComments|parser.SkipObjectResolution)
		if err != nil {
			return false, fmt.Errorf("parsing %s: %w", file(name), err)
		}
		if fileReplacesReader(f) {
			return true, nil
		}
	}
	return false, nil
}

// stdAsmIncludes are the headers in $GOROOT/pkg/include, and go_asm.h,
// which the go command generates from the package's Go declarations. The
// assembler finds them through -I when the package's directory has no file
// of the name.
var stdAsmIncludes = []string{"asm_amd64.h", "asm_ppc64x.h", "asm_riscv64.h", "funcdata.h", "textflag.h", "go_asm.h"}

// asmNames reports whether the assembly file at path, or a header it
// includes, has sym, the start of a symbol name, such as crypto∕rand for
// crypto∕rand·Reader: the assembler spells an import path's slash as U+2215
// and the dot before the name as U+00B7. The go command runs the assembler
// in the package's directory dir, so an include is found there first, and
// otherwise among stdAsmIncludes. One found nowhere counts.
func asmNames(dir, path, sym string, seen map[string]bool) (bool, error) {
	if seen[path] {
		return false, nil
	}
	seen[path] = true
	src, err := os.ReadFile(path) //nolint:gosec // G304: a file the package's assembly includes, which the assembler reads too.
	if err != nil {
		return false, fmt.Errorf("reading %s: %w", path, err)
	}
	if bytes.Contains(src, []byte(sym)) {
		return true, nil
	}
	includes, ok := asmIncludes(path, src)
	if !ok {
		return true, nil // An include fipsy can't read.
	}
	for _, name := range includes {
		inc := name
		if !filepath.IsAbs(inc) {
			inc = filepath.Join(dir, name)
		}
		if _, err := os.Stat(inc); err != nil {
			if slices.Contains(stdAsmIncludes, name) {
				continue
			}
			return true, nil
		}
		if r, err := asmNames(dir, inc, sym, seen); err != nil || r {
			return r, err
		}
	}
	return false, nil
}

// asmIncludes returns the files that the #include directives in src, the
// assembly at path, name. It tokenizes src as the assembler does, with
// text/scanner, so comments and quoted strings are read as they are there.
// A directive starts a line, and spaces and comments can separate #,
// include, and the name. ok is false for an include whose name isn't a
// string fipsy can unquote.
func asmIncludes(path string, src []byte) (names []string, ok bool) {
	var s scanner.Scanner
	s.Init(bytes.NewReader(src))
	s.Filename = path
	s.Whitespace = 1<<'\t' | 1<<'\r' | 1<<' '
	s.Mode = scanner.ScanChars | scanner.ScanFloats | scanner.ScanIdents | scanner.ScanInts | scanner.ScanStrings | scanner.ScanComments
	s.IsIdentRune = func(ch rune, i int) bool {
		return unicode.IsLetter(ch) || ch == '_' || ch == '·' || ch == '∕' || i > 0 && unicode.IsDigit(ch)
	}
	s.Error = func(*scanner.Scanner, string) {}
	next := func() rune {
		for {
			if tok := s.Scan(); tok != scanner.Comment {
				return tok
			}
		}
	}
	lineStart := true
	for tok := next(); tok != scanner.EOF; tok = next() {
		if tok != '#' || !lineStart {
			lineStart = tok == '\n'
			continue
		}
		lineStart = false
		if next() != scanner.Ident || s.TokenText() != "include" {
			continue
		}
		if next() != scanner.String {
			return nil, false
		}
		name, err := strconv.Unquote(s.TokenText())
		if err != nil {
			return nil, false
		}
		names = append(names, name)
	}
	return names, true
}

// fileReplacesReader reports whether f can replace crypto/rand.Reader, as
// for replacesReader.
func fileReplacesReader(f *ast.File) bool {
	if slices.ContainsFunc(linknames(f), func(args []string) bool { return slices.Contains(args, "crypto/rand.Reader") }) {
		return true
	}
	names, dot := importNames(f, "crypto/rand")
	isReader := func(e ast.Expr) bool {
		switch x := ast.Unparen(e).(type) {
		case *ast.SelectorExpr:
			id, ok := x.X.(*ast.Ident)
			return ok && x.Sel.Name == "Reader" && slices.Contains(names, id.Name)
		case *ast.Ident:
			return dot && x.Name == "Reader"
		}
		return false
	}
	found := false
	ast.Inspect(f, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.AssignStmt:
			found = found || slices.ContainsFunc(x.Lhs, isReader)
		case *ast.UnaryExpr:
			found = found || x.Op == token.AND && isReader(x.X)
		case *ast.RangeStmt:
			found = found || x.Key != nil && isReader(x.Key) || x.Value != nil && isReader(x.Value)
		}
		return !found
	})
	return found
}

// linknames returns the arguments of f's //go:linkname and
// //go:linknamestd directives, which the compiler handles alike.
func linknames(f *ast.File) [][]string {
	var args [][]string
	for _, g := range f.Comments {
		for _, c := range g.List {
			for _, d := range []string{"//go:linkname ", "//go:linknamestd "} {
				if rest, ok := strings.CutPrefix(c.Text, d); ok {
					args = append(args, strings.Fields(rest))
				}
			}
		}
	}
	return args
}

// importNames returns the names by which f imports the package at path,
// whose name is its last element, and whether f dot-imports it.
func importNames(f *ast.File, path string) (names []string, dot bool) {
	for _, imp := range f.Imports {
		// An import path can be a raw string or use escapes.
		if p, err := strconv.Unquote(imp.Path.Value); err != nil || p != path {
			continue
		}
		switch {
		case imp.Name == nil:
			names = append(names, path[strings.LastIndexByte(path, '/')+1:])
		case imp.Name.Name == ".":
			dot = true
		case imp.Name.Name != "_":
			names = append(names, imp.Name.Name)
		}
	}
	return names, dot
}

// hashKept maps each package that a program in pkgs links to the approved
// hashes, by crypto.Hash constant name, for which every such program keeps
// the standard library's registration: no package in the program outside
// the standard library registers an implementation for the hash
// (registersHashes), and the program doesn't link plugin. The package also
// has to import the standard library package that registers the hash, such
// as crypto/sha256, directly or not, so that it initializes first: before
// then, (crypto.Hash).New panics, and Go may initialize a package that
// doesn't import it earlier. Programs and keys are as for readerKept.
func hashKept(pkgs []listedPackage) (map[string]map[string]bool, error) {
	type registrations struct {
		hashes []string
		all    bool
	}
	byID := map[string]listedPackage{}
	registered := map[string]registrations{}
	for _, p := range pkgs {
		byID[p.ImportPath] = p
		path, _, _ := strings.Cut(p.ImportPath, " ")
		if path == "plugin" {
			registered[p.ImportPath] = registrations{all: true}
		}
		if p.Standard {
			continue
		}
		hashes, all, err := registersHashes(p)
		if err != nil {
			return nil, err
		}
		registered[p.ImportPath] = registrations{hashes: hashes, all: all}
	}
	// imports reports whether the package at id imports the one at path,
	// directly or not. Imports have no cycles.
	memo := map[[2]string]bool{}
	var imports func(id, path string) bool
	imports = func(id, path string) bool {
		key := [2]string{id, path}
		if found, ok := memo[key]; ok {
			return found
		}
		found := slices.ContainsFunc(byID[id].Imports, func(imp string) bool {
			p, _, _ := strings.Cut(imp, " ")
			return p == path || imports(imp, path)
		})
		memo[key] = found
		return found
	}
	m := map[string]map[string]bool{}
	for _, p := range pkgs {
		if p.Name != "main" {
			continue
		}
		ids := linkedIDs(byID, p.ImportPath)
		kept := map[string]bool{}
		for _, h := range policy.ApprovedHashes() {
			kept[h] = true
		}
		for _, id := range ids {
			r := registered[id]
			if r.all {
				clear(kept)
			}
			for _, h := range r.hashes {
				delete(kept, h)
			}
		}
		for _, id := range ids {
			own := maps.Clone(kept)
			maps.DeleteFunc(own, func(h string, _ bool) bool { return !imports(id, policy.ApprovedHashRegistrar(h)) })
			path, _, _ := strings.Cut(id, " ")
			if k, ok := m[path]; ok {
				maps.DeleteFunc(k, func(h string, _ bool) bool { return !own[h] })
				continue
			}
			m[path] = own
		}
	}
	return m, nil
}

// registersHashes returns the hashes, by crypto.Hash constant name, that
// package p's source registers an implementation for with
// crypto.RegisterHash, and whether it can register one for a hash fipsy
// can't name. That's a call whose hash isn't a selector of crypto through
// the same name as the call's, so a local variable can't stand in for the
// package; any other reference to RegisterHash, such as a function value,
// which code elsewhere can call; or a //go:linkname directive or assembly
// reference to a symbol of package crypto, which can reach its unexported
// registry. //go:linknamestd counts as //go:linkname. A .syso object counts, as for replacesReader. A Go file without
// RegisterHash or a //go:linkname directive can't register one, so it isn't
// parsed.
func registersHashes(p listedPackage) (hashes []string, all bool, err error) {
	if len(p.SysoFiles) > 0 {
		return nil, true, nil
	}
	file := func(name string) string {
		if filepath.IsAbs(name) {
			return name
		}
		return filepath.Join(p.Dir, name)
	}
	seen := map[string]bool{}
	for _, name := range p.SFiles {
		r, err := asmNames(p.Dir, file(name), "crypto·", seen)
		if err != nil || r {
			return nil, r, err
		}
	}
	fset := token.NewFileSet()
	for _, name := range slices.Concat(p.GoFiles, p.CgoFiles) {
		src, err := os.ReadFile(file(name))
		if err != nil {
			return nil, false, fmt.Errorf("reading %s: %w", file(name), err)
		}
		if !bytes.Contains(src, []byte("RegisterHash")) && !bytes.Contains(src, []byte("go:linkname")) {
			continue
		}
		f, err := parser.ParseFile(fset, file(name), src, parser.ParseComments|parser.SkipObjectResolution)
		if err != nil {
			return nil, false, fmt.Errorf("parsing %s: %w", file(name), err)
		}
		h, all := fileRegistersHashes(f)
		if all {
			return nil, true, nil
		}
		hashes = append(hashes, h...)
	}
	return hashes, false, nil
}

// fileRegistersHashes returns the hashes that f registers, and whether it
// can register one for a hash fipsy can't name, as for registersHashes.
func fileRegistersHashes(f *ast.File) (hashes []string, all bool) {
	for _, args := range linknames(f) {
		if slices.ContainsFunc(args, func(s string) bool { return strings.HasPrefix(s, "crypto.") }) {
			return nil, true
		}
	}
	names, dot := importNames(f, "crypto")
	isRegister := func(e ast.Expr) bool {
		switch x := e.(type) {
		case *ast.SelectorExpr:
			id, ok := x.X.(*ast.Ident)
			return ok && x.Sel.Name == "RegisterHash" && slices.Contains(names, id.Name)
		case *ast.Ident:
			return dot && x.Name == "RegisterHash"
		}
		return false
	}
	var visit func(n ast.Node) bool
	visit = func(n ast.Node) bool {
		if all {
			return false
		}
		switch x := n.(type) {
		case *ast.CallExpr:
			fun, ok := ast.Unparen(x.Fun).(*ast.SelectorExpr)
			if !ok || !isRegister(fun) || len(x.Args) != 2 {
				break
			}
			h, ok := ast.Unparen(x.Args[0]).(*ast.SelectorExpr)
			if !ok {
				break
			}
			if id, ok := h.X.(*ast.Ident); ok && id.Name == fun.X.(*ast.Ident).Name {
				hashes = append(hashes, h.Sel.Name)
				ast.Inspect(x.Args[1], visit)
				return false
			}
		case *ast.SelectorExpr:
			all = isRegister(x)
		case *ast.Ident:
			all = isRegister(x)
		}
		return !all
	}
	ast.Inspect(f, visit)
	if all {
		return nil, true
	}
	return hashes, false
}

// testRandom returns the packages that a test binary in pkgs links when
// that binary also links testing/cryptotest, so a test can replace the
// module's DRBG output with SetGlobalRandom. It panics in any other
// program. A test binary is the main package the go command generates in a
// -test listing, whose import path ends in .test. Keys are package paths
// without a test variant's suffix. The map isn't nil, so the analyzer
// trusts it.
func testRandom(pkgs []listedPackage) map[string]bool {
	byID := map[string]listedPackage{}
	for _, p := range pkgs {
		byID[p.ImportPath] = p
	}
	links := map[string]bool{}
	var visit func(id string) bool
	visit = func(id string) bool {
		if done, ok := links[id]; ok {
			return done
		}
		links[id] = false // A cycle doesn't link it by itself.
		path, _, _ := strings.Cut(id, " ")
		found := path == "testing/cryptotest"
		for _, imp := range byID[id].Imports {
			if visit(imp) {
				found = true
			}
		}
		links[id] = found
		return found
	}
	var roots []string
	for _, p := range pkgs {
		if p.Name == "main" && strings.HasSuffix(p.ImportPath, ".test") && visit(p.ImportPath) {
			roots = append(roots, p.ImportPath)
		}
	}
	m := map[string]bool{}
	for _, path := range linked(byID, roots, nil) {
		m[path] = true
	}
	return m
}

// customRand maps each package that a program in pkgs links to whether one
// of those programs has cryptocustomrand=1. A program is a main package,
// including a test binary in a -test listing, and it links what it imports,
// directly or not. Keys are package paths without a test variant's suffix.
func customRand(pkgs []listedPackage) map[string]bool {
	byID := map[string]listedPackage{}
	var customMains, otherMains []string
	for _, p := range pkgs {
		byID[p.ImportPath] = p
		switch {
		case p.Name != "main":
		case policy.CustomRand(p.DefaultGODEBUG):
			customMains = append(customMains, p.ImportPath)
		default:
			otherMains = append(otherMains, p.ImportPath)
		}
	}
	m := map[string]bool{}
	mark := func(roots []string, custom bool) {
		seen := map[string]bool{}
		for queue := roots; len(queue) > 0; {
			id := queue[0]
			queue = queue[1:]
			if seen[id] {
				continue
			}
			seen[id] = true
			path, _, _ := strings.Cut(id, " ")
			if _, ok := m[path]; !ok {
				m[path] = custom
			}
			queue = append(queue, byID[id].Imports...)
		}
	}
	// Programs with cryptocustomrand=1 first, so a package in both kinds
	// keeps true.
	mark(customMains, true)
	mark(otherMains, false)
	return m
}

// loadConfig loads fipsy.hcl from the root of dir's module or workspace: the
// directory of go.work, or else of go.mod. Outside a module, or with no file
// there, the defaults apply.
func loadConfig(dir string) (config.Config, error) {
	out, err := goCommand(dir, nil, "env", "-json", "GOWORK", "GOMOD")
	if err != nil {
		return config.Config{}, err
	}
	var e map[string]string
	if err := json.Unmarshal(out, &e); err != nil {
		return config.Config{}, fmt.Errorf("reading go env: %w", err)
	}
	switch {
	case e["GOWORK"] != "" && e["GOWORK"] != "off":
		return config.LoadDir(filepath.Dir(e["GOWORK"]))
	case e["GOMOD"] != "" && e["GOMOD"] != os.DevNull:
		return config.LoadDir(filepath.Dir(e["GOMOD"]))
	}
	return config.Default(), nil
}

// staleBlocks returns a finding for each waiver block that matches no use in
// pkgs, the scanned packages and their dependencies, at the block, relative
// to root. matched names the blocks that match a use.
func staleBlocks(root string, blocks []policy.WaiverBlock, matched map[string]bool, pkgs []string) []policy.WaiverFinding {
	var out []policy.WaiverFinding
	for _, b := range blocks {
		if matched[b.Name] {
			continue
		}
		msg := fmt.Sprintf("Waiver %q matches no use in the scanned packages or their dependencies.", b.Name)
		if b.Package != "" && !slices.Contains(pkgs, b.Package) {
			msg += fmt.Sprintf(" Its package, %s, isn't in the build.", b.Package)
		}
		out = append(out, policy.WaiverFinding{Rule: policy.RuleWaiverUnused, Message: msg, File: rootPath(root, b.File), Line: b.Line, Column: 1})
	}
	return out
}

// sourceResult is what sourceUses finds in the scanned packages.
type sourceResult struct {
	// uses are sorted by position.
	uses    []policy.Use
	waivers []policy.WaiverFinding
	// imports holds the paths the packages import.
	imports map[string]bool
	// packages are the scanned packages' paths, and modules the modules
	// that provide them, as path or path@version, both sorted.
	packages, modules []string
	// goflags are go env GOFLAGS, split.
	goflags []string
	// matched names the waiver blocks that match a use.
	matched map[string]bool
	// api maps the import path of each package whose exported API is an
	// entry point to its Graph.Exported roots.
	api map[string][]string
	// alts are the alternatives the analyzer found, until
	// chooseAlternatives settles them.
	alts []analyzer.Alternative
	// omitted are the references that aren't uses, each once.
	omitted map[analyzer.Omission]bool
}

// packagesConfig returns the go/packages configuration that loads the
// target build's packages, with syntax and types, and go env GOFLAGS, split.
// tests loads test variants too.
func packagesConfig(dir string, env goEnvOverrides, buildFlags []string, tests bool) (*packages.Config, []string, error) {
	cfg := &packages.Config{
		Mode: packages.NeedName | packages.NeedFiles | packages.NeedCompiledGoFiles | packages.NeedImports |
			packages.NeedTypes | packages.NeedTypesSizes | packages.NeedSyntax | packages.NeedTypesInfo | packages.NeedModule,
		Dir:        dir,
		Env:        env.environ(),
		Tests:      tests,
		BuildFlags: slices.Clone(buildFlags),
	}
	// go/packages runs one go list in GOPATH mode, which rejects -modfile in
	// GOFLAGS, so pass -modfile as a build flag instead. go env GOFLAGS
	// includes the go env file.
	out, err := goCommand(dir, env, "env", "GOFLAGS")
	if err != nil {
		return nil, nil, err
	}
	flags, err := splitQuoted(strings.TrimSpace(string(out)))
	if err != nil {
		return nil, nil, fmt.Errorf("parsing GOFLAGS: %w", err)
	}
	if slices.ContainsFunc(flags, isModfileFlag) {
		var rest []string
		for _, f := range flags {
			if isModfileFlag(f) {
				cfg.BuildFlags = append(cfg.BuildFlags, f)
			} else {
				rest = append(rest, f)
			}
		}
		goflags, err := joinQuoted(rest)
		if err != nil {
			return nil, nil, fmt.Errorf("GOFLAGS: %w", err)
		}
		// The last value of a variable wins.
		cfg.Env = append(cfg.Env, "GOFLAGS="+goflags)
	}
	return cfg, flags, nil
}

// analyze loads the packages matching patterns with cfg, adds them to g,
// and runs the analyzer on them with acfg, except those skip accepts. It
// returns the analyzer's actions, the packages, and the owners of their
// references, from g. A package that doesn't load or type-check is an
// error, because the analyzer would skip it and the report would look clean.
// A vendored package's module gets its directory in vendor/, as in goList.
func analyze(cfg *packages.Config, patterns []string, acfg analyzer.Config, g *reach.Graph, drop, skip func(*packages.Package) bool) ([]*checker.Action, []*packages.Package, reach.Owners, error) {
	pkgs, err := packages.Load(cfg, patterns...)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("loading packages: %w", err)
	}
	if drop != nil {
		pkgs = slices.DeleteFunc(pkgs, drop)
	}
	var checked []*packages.Package
	for _, p := range pkgs {
		if len(p.Errors) > 0 {
			return nil, nil, nil, fmt.Errorf("loading %s: %w", p.ID, p.Errors[0])
		}
		if m := p.Module; m != nil && m.Dir == "" {
			m.Dir = vendoredModuleDir(m.Path, p.PkgPath, p.Dir)
		}
		if skip == nil || !skip(p) {
			checked = append(checked, p)
		}
	}
	owners, err := g.AddAll(pkgs)
	if err != nil {
		return nil, nil, nil, err
	}
	// The analyzer has no facts, so it runs only on these packages, and
	// their dependencies need no syntax.
	a, err := checker.Analyze([]*analysis.Analyzer{analyzer.New(acfg)}, checked, nil)
	if err != nil {
		return nil, nil, nil, err
	}
	for _, act := range a.Roots {
		if act.Err != nil {
			return nil, nil, nil, fmt.Errorf("analyzing %s: %w", act.Package.ID, act.Err)
		}
	}
	return a.Roots, pkgs, owners, nil
}

// sourceUses runs the analyzer, with acfg, on the packages matching
// patterns, and adds them to g. It finds the exported API of the packages
// at the import paths in api. It leaves out the packages in excluded and
// their tests: dependencyUses adds those that aren't main.
func sourceUses(dir string, env goEnvOverrides, patterns, buildFlags []string, acfg analyzer.Config, g *reach.Graph, api, excluded map[string]bool) (sourceResult, error) {
	cfg, flags, err := packagesConfig(dir, env, buildFlags, acfg.IncludeTests)
	if err != nil {
		return sourceResult{}, err
	}
	drop := func(p *packages.Package) bool {
		return excluded[p.ID] || inExcludedTest(excluded, p.ID, generatedTestMain(p))
	}
	roots, _, owners, err := analyze(cfg, patterns, acfg, g, drop, nil)
	if err != nil {
		return sourceResult{}, err
	}
	uses, waivers, imports, matched, omitted := []policy.Use{}, []policy.WaiverFinding{}, map[string]bool{}, map[string]bool{}, map[analyzer.Omission]bool{}
	var alts []analyzer.Alternative
	pkgPaths, mods, apiRoots := map[string]bool{}, map[string]bool{}, map[string][]string{}
	for _, act := range roots {
		// A test variant's _test.go files aren't importable.
		if p := act.Package; api[p.PkgPath] && p.ID == p.PkgPath {
			apiRoots[p.PkgPath] = g.Exported(p)
		}
		res := act.Result.(analyzer.Result)
		for _, us := range resultUses(res) {
			for i := range us {
				u := &us[i]
				if m := act.Package.Module; m != nil {
					u.Module = moduleID(m)
				}
				// An implementation's use is its own method, which the analyzer names.
				if u.Caller == "" {
					u.Caller = owners[reach.Pos{File: u.File, Line: u.Line, Column: u.Column}]
				}
			}
		}
		uses, waivers, alts = append(uses, res.Uses...), append(waivers, res.Waivers...), append(alts, res.Alternatives...)
		for _, name := range res.Matched {
			matched[name] = true
		}
		for _, o := range res.Omitted {
			omitted[o] = true
		}
		for path := range act.Package.Imports {
			imports[path] = true
		}
		// A test variant has the package's path. The test main the go
		// command generates isn't the program's source.
		if !generatedTestMain(act.Package) {
			pkgPaths[act.Package.PkgPath] = true
		}
		if m := act.Package.Module; m != nil {
			mods[moduleID(m)] = true
		}
	}
	out := sourceResult{
		uses: uses, waivers: waivers, imports: imports, goflags: flags, matched: matched, api: apiRoots, alts: alts, omitted: omitted,
		packages: slices.Sorted(maps.Keys(pkgPaths)), modules: slices.Sorted(maps.Keys(mods)),
	}
	out.add(nil)
	return out, nil
}

// add adds outcomes, as chooseAlternatives chose them, to r. With tests, a
// package's files are also in its test variant, so the same use or waiver
// can come twice, and it's kept once.
func (r *sourceResult) add(outcomes []analyzer.Outcome) {
	for _, o := range outcomes {
		r.uses, r.waivers = append(r.uses, o.Uses...), append(r.waivers, o.Waivers...)
		for _, name := range o.Matched {
			r.matched[name] = true
		}
	}
	slices.SortFunc(r.uses, compareUses)
	slices.SortFunc(r.waivers, compareWaivers)
	r.uses = slices.CompactFunc(r.uses, func(a, b policy.Use) bool { return compareUses(a, b) == 0 })
	r.waivers = slices.Compact(r.waivers)
}

// resultUses returns the uses in res, its alternatives' included, to fix up
// in place.
func resultUses(res analyzer.Result) [][]policy.Use {
	out := [][]policy.Use{res.Uses}
	for _, a := range res.Alternatives {
		out = append(out, a.Open.Uses, a.Programs.Uses)
	}
	return out
}

// goFlagsPaths returns flags with the values of path flags (-modfile and
// -overlay) made relative to root when they're absolute paths inside it.
func goFlagsPaths(root string, flags []string) []string {
	out := []string{}
	for _, f := range flags {
		for _, name := range []string{"-modfile=", "--modfile=", "-overlay=", "--overlay="} {
			if v, ok := strings.CutPrefix(f, name); ok && filepath.IsAbs(v) {
				if rel := relPath(root, v); rel != v {
					f = name + rel
				}
			}
		}
		out = append(out, f)
	}
	return out
}

// generatedTestMain reports whether p is the main package the go command
// generates for a package's tests. Its path is the package's with .test
// appended, which a real package's can be too, but its one Go file is in
// the build cache rather than its directory.
func generatedTestMain(p *packages.Package) bool {
	return p.Name == "main" && strings.HasSuffix(p.PkgPath, ".test") && len(p.GoFiles) > 0 &&
		!slices.ContainsFunc(p.GoFiles, func(f string) bool { return filepath.Dir(f) == p.Dir })
}

// moduleID identifies the module that provides a package's source: path or
// path@version, and for a replacement, " => " and the replacement's path or
// path@version.
func moduleID(m *packages.Module) string {
	id := strings.TrimSuffix(m.Path+"@"+m.Version, "@")
	if r := m.Replace; r != nil {
		id += " => " + strings.TrimSuffix(r.Path+"@"+r.Version, "@")
	}
	return id
}

func compareWaivers(a, b policy.WaiverFinding) int {
	return cmp.Or(
		strings.Compare(a.File, b.File),
		cmp.Compare(a.Line, b.Line),
		cmp.Compare(a.Column, b.Column),
		strings.Compare(a.Rule, b.Rule),
		strings.Compare(a.Package, b.Package),
		// Two expired blocks can match one use, and a test variant repeats
		// both, so the message orders them for slices.Compact.
		strings.Compare(a.Message, b.Message),
	)
}

func moduleVersion(m *policy.Module) string {
	if m == nil {
		return ""
	}
	return m.Version
}

func isModfileFlag(f string) bool {
	return strings.HasPrefix(f, "-modfile=") || strings.HasPrefix(f, "--modfile=")
}

// splitQuoted splits GOFLAGS into flags as the go command does
// (cmd/internal/quoted.Split): fields separated by spaces, where a field may
// be wrapped in single or double quotes, with no escapes inside.
func splitQuoted(s string) ([]string, error) {
	var fields []string
	for {
		s = strings.TrimLeft(s, " \t\n\r")
		if s == "" {
			return fields, nil
		}
		if q := s[0]; q == '"' || q == '\'' {
			f, rest, ok := strings.Cut(s[1:], string(q))
			if !ok {
				return nil, fmt.Errorf("unterminated %c string", q)
			}
			fields, s = append(fields, f), rest
			continue
		}
		i := strings.IndexAny(s, " \t\n\r")
		if i < 0 {
			i = len(s)
		}
		fields, s = append(fields, s[:i]), s[i:]
	}
}

// joinQuoted is the inverse of splitQuoted. A field with no space that
// doesn't start with a quote needs no quotes, even with quotes inside, since
// only a leading quote starts a quoted field. Any other field is quoted with
// the kind of quote it doesn't have. That's every field splitQuoted
// returns, so only other input can be an error. cmd/internal/quoted.Join is
// stricter: it quotes any field with a quote in it.
func joinQuoted(fields []string) (string, error) {
	quoted := make([]string, len(fields))
	for i, f := range fields {
		switch {
		case f != "" && !strings.ContainsAny(f, " \t\n\r") && f[0] != '\'' && f[0] != '"':
			quoted[i] = f
		case !strings.Contains(f, "'"):
			quoted[i] = "'" + f + "'"
		case !strings.Contains(f, `"`):
			quoted[i] = `"` + f + `"`
		default:
			return "", fmt.Errorf("flag %q has both single and double quotes", f)
		}
	}
	return strings.Join(quoted, " "), nil
}

// compareUses orders uses by module and position.
func compareUses(a, b policy.Use) int {
	return cmp.Or(
		strings.Compare(a.Module, b.Module),
		strings.Compare(a.File, b.File),
		cmp.Compare(a.Line, b.Line),
		cmp.Compare(a.Column, b.Column),
		strings.Compare(a.Rule, b.Rule),
		strings.Compare(a.Function, b.Function),
		strings.Compare(a.Argument, b.Argument),
		strings.Compare(a.Package, b.Package),
		compareWaived(a.Waived, b.Waived),
	)
}

// compareWaived orders waivers, nil first. //line directives can give two
// calls the same position, so a waived and an unwaived use stay distinct.
func compareWaived(a, b *policy.Waived) int {
	if a == nil || b == nil {
		return cmp.Compare(boolInt(a != nil), boolInt(b != nil))
	}
	return cmp.Or(
		strings.Compare(a.File, b.File),
		cmp.Compare(a.Line, b.Line),
		strings.Compare(a.Category, b.Category),
		strings.Compare(a.Reason, b.Reason),
	)
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// sourceGoDebug returns the //go:debug directives in a package's non-test
// files, including cgo files.
func sourceGoDebug(p listedPackage) (lines []goDebugLine, err error) {
	root, err := os.OpenRoot(p.Dir)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, root.Close()) }()
	for _, name := range slices.Concat(p.GoFiles, p.CgoFiles) {
		src, err := root.ReadFile(name)
		if err != nil {
			return nil, err
		}
		found, err := fileGoDebug(src, filepath.Join(p.Dir, name))
		if err != nil {
			return nil, err
		}
		lines = append(lines, found...)
	}
	return lines, nil
}

// fileGoDebug returns the //go:debug directives in a Go source file: line
// comments before the package clause, as the go command reads them. It uses
// go/parser, so text inside block comments doesn't count. A directive the go
// command would reject at build time is an error.
func fileGoDebug(src []byte, file string) ([]goDebugLine, error) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, file, src, parser.PackageClauseOnly|parser.ParseComments)
	if err != nil {
		return nil, err
	}
	var lines []goDebugLine
	for _, g := range f.Comments {
		for _, c := range g.List {
			if c.Pos() >= f.Package {
				return lines, nil
			}
			// The physical line, ignoring //line directives, so File and
			// Line name the same place.
			line := fset.PositionFor(c.Pos(), false).Line
			k, v, ok, err := parseGoDebug(c.Text)
			if err != nil {
				return nil, fmt.Errorf("%s:%d: invalid //go:debug: %w", file, line, err)
			}
			if ok {
				lines = append(lines, goDebugLine{Key: k, Value: v, File: file, Line: line})
			}
		}
	}
	return lines, nil
}

// parseGoDebug parses a comment as the go command parses a //go:debug
// directive (cmd/go/internal/load.ParseGoDebug): any comment starting with
// "//go:debug" and containing a space or tab is one, and the key=value follows
// the first space or tab. ok is false for other comments. It checks the
// syntax only; checkGoDebug checks keys against DefaultGODEBUG.
func parseGoDebug(text string) (key, value string, ok bool, err error) {
	if !strings.HasPrefix(text, "//go:debug") {
		return "", "", false, nil
	}
	i := strings.IndexAny(text, " \t")
	if i < 0 {
		if text == "//go:debug" {
			return "", "", false, errors.New("missing key=value")
		}
		return "", "", false, nil
	}
	key, value, ok = strings.Cut(strings.TrimSpace(text[i:]), "=")
	switch {
	case !ok:
		return "", "", false, errors.New("missing key=value")
	case strings.ContainsAny(key, " \t,"):
		return "", "", false, fmt.Errorf("key %q contains a space or comma", key)
	case strings.ContainsAny(value, " \t,"):
		return "", "", false, fmt.Errorf("value %q contains a space or comma", value)
	}
	return key, value, true, nil
}

// checkGoDebug reports //go:debug directives in a package that the go command
// rejects at build time: a repeated key, or a key it doesn't know. go list
// accepts both and leaves unknown keys out of DefaultGODEBUG, which always
// includes every directive it applies, except default=goVERSION.
func checkGoDebug(defaultGODEBUG string, lines []goDebugLine) error {
	applied := map[string]bool{}
	for kv := range strings.SplitSeq(defaultGODEBUG, ",") {
		k, _, _ := strings.Cut(kv, "=")
		applied[k] = true
	}
	seen := map[string]goDebugLine{}
	for _, l := range lines {
		if prev, ok := seen[l.Key]; ok {
			return fmt.Errorf("%s:%d: invalid //go:debug: repeated key %q, previously at %s:%d", l.File, l.Line, l.Key, prev.File, prev.Line)
		}
		seen[l.Key] = l
		if l.Key != "default" && !applied[l.Key] {
			return fmt.Errorf("%s:%d: invalid //go:debug: unknown setting %q", l.File, l.Line, l.Key)
		}
	}
	return nil
}

// goModGoDebug returns the godebug settings in a go.mod file, in both the
// one-line and block forms.
func goModGoDebug(gomod string) (lines []goDebugLine, err error) {
	root, err := os.OpenRoot(filepath.Dir(gomod))
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, root.Close()) }()
	data, err := root.ReadFile(filepath.Base(gomod))
	if err != nil {
		return nil, err
	}
	inBlock := false
	for n, raw := range strings.Split(string(data), "\n") {
		text, _, _ := strings.Cut(raw, "//")
		fields := strings.Fields(text)
		switch {
		case inBlock && len(fields) == 1 && fields[0] == ")":
			inBlock = false
			continue
		case inBlock && len(fields) == 1:
		case len(fields) == 2 && fields[0] == "godebug" && fields[1] == "(":
			inBlock = true
			continue
		case len(fields) == 2 && fields[0] == "godebug":
			fields = fields[1:]
		default:
			continue
		}
		if k, v, ok := strings.Cut(fields[0], "="); ok {
			lines = append(lines, goDebugLine{Key: k, Value: v, File: gomod, Line: n + 1})
		}
	}
	return lines, nil
}
