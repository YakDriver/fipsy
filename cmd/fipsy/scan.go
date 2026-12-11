package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"go/parser"
	"go/token"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"github.com/YakDriver/fipsy/internal/policy"
)

// scanReport is the output of fipsy scan.
type scanReport struct {
	// Target is the build the scan assumes. DefaultGODEBUG is per package.
	Target policy.Settings `json:"target"`
	// Module is the module version the target's GOFIPS140 names, or nil.
	Module   *policy.Module `json:"module"`
	Packages []scanPackage  `json:"packages"`
	Notes    []string       `json:"notes"`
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
	"Test files are out of scope: their //go:debug directives affect only test binaries.",
	"Scans run the go command offline (GOPROXY=off, GONOPROXY=none, GOTOOLCHAIN=local), so modules and the toolchain must already be local.",
}

func cmdScan(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	f := addFormat(fs)
	dir := fs.String("C", "", "change to `dir` before scanning")
	gofips140 := fs.String("gofips140", "", "GOFIPS140 of the target build (default: go env GOFIPS140)")
	goos := fs.String("goos", "", "GOOS of the target build (default: go env GOOS)")
	goarch := fs.String("goarch", "", "GOARCH of the target build (default: go env GOARCH)")
	if help, err := parse(fs, args, stderr); help || err != nil {
		return err
	}
	patterns := fs.Args()
	if len(patterns) == 0 {
		patterns = []string{"./..."}
	}

	env := goEnvOverrides{"GOFIPS140": *gofips140, "GOOS": *goos, "GOARCH": *goarch}
	target, goDebugFile, err := scanTarget(*dir, env)
	if err != nil {
		return err
	}
	pkgs, err := mainPackages(*dir, env, patterns)
	if err != nil {
		return err
	}
	if len(pkgs) == 0 {
		return fmt.Errorf("no main packages match %s: build settings apply to programs", strings.Join(patterns, " "))
	}
	slices.SortFunc(pkgs, func(a, b listedPackage) int { return strings.Compare(a.ImportPath, b.ImportPath) })
	// The go command reports paths with symlinks resolved, such as
	// /private/tmp for /tmp on macOS, so resolve the root the same way.
	root, err := filepath.Abs(*dir)
	if err != nil {
		return err
	}
	if root, err = filepath.EvalSymlinks(root); err != nil {
		return err
	}

	// godebug lines come from the workspace's go.work, or else the main
	// module's go.mod. The go command ignores them in any other go.mod.
	var fileLines []goDebugLine
	if goDebugFile != "" {
		if fileLines, err = goModGoDebug(goDebugFile); err != nil {
			return err
		}
	}

	base := policy.CheckBuild(target)
	r := scanReport{Target: target, Module: base.Module, Notes: slices.Concat(scanNotes, base.Notes)}
	for _, p := range pkgs {
		s := target
		s.DefaultGODEBUG = p.DefaultGODEBUG
		b := policy.CheckBuild(s)

		lines, err := sourceGoDebug(p)
		if err != nil {
			return err
		}
		if err := checkGoDebug(p.DefaultGODEBUG, lines); err != nil {
			return err
		}
		lines = slices.Concat(fileLines, lines)
		for i := range lines {
			lines[i].File = relPath(root, lines[i].File)
		}
		r.Packages = append(r.Packages, scanPackage{
			Package:        p.ImportPath,
			DefaultGODEBUG: p.DefaultGODEBUG,
			GoDebug:        lines,
			Findings:       b.Findings,
		})
	}

	if err := emit(stdout, *f, r, func(w io.Writer) error { return r.text(w) }); err != nil {
		return err
	}
	for _, p := range r.Packages {
		if slices.ContainsFunc(p.Findings, func(f policy.Finding) bool { return f.Level == policy.LevelFail }) {
			return errFindings
		}
	}
	return nil
}

func (r scanReport) text(w io.Writer) error {
	t := r.Target
	var b strings.Builder
	fmt.Fprintf(&b, "Target: %s %s/%s, CGO_ENABLED=%s, GOFIPS140=%s", t.GoVersion, t.GOOS, t.GOARCH, t.CGOEnabled, orUnset(t.GOFIPS140))
	if t.GOEXPERIMENT != "" {
		fmt.Fprintf(&b, ", GOEXPERIMENT=%s", t.GOEXPERIMENT)
	}
	b.WriteString("\n")
	if m := r.Module; m != nil {
		fmt.Fprintf(&b, "  Module %s: CMVP %s (%s, sunset %s), CAVP %s\n",
			m.Version, m.CMVP, m.Status, m.Sunset, strings.Join(m.CAVP, ", "))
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
	for _, n := range r.Notes {
		fmt.Fprintf(&b, "Note: %s\n", n)
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// relPath returns path relative to base when it's inside base, so reports
// don't depend on where the tree is checked out.
func relPath(base, path string) string {
	rel, err := filepath.Rel(base, path)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return path
	}
	return filepath.ToSlash(rel)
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
// mode, else the main module's go.mod, else "".
func scanTarget(dir string, env goEnvOverrides) (s policy.Settings, goDebugFile string, err error) {
	out, err := goCommand(dir, env, "env", "-json", "GOVERSION", "GOROOT", "GOFIPS140", "GOOS", "GOARCH", "CGO_ENABLED", "GOEXPERIMENT", "GOWORK", "GOMOD")
	if err != nil {
		return s, "", err
	}
	var e map[string]string
	if err := json.Unmarshal(out, &e); err != nil {
		return s, "", fmt.Errorf("reading go env: %w", err)
	}
	snapshot, err := resolveGOFIPS140(e["GOROOT"], e["GOFIPS140"])
	if err != nil {
		return s, "", err
	}
	switch {
	case e["GOWORK"] != "" && e["GOWORK"] != "off":
		goDebugFile = e["GOWORK"]
	case e["GOMOD"] != "" && e["GOMOD"] != os.DevNull:
		// go env GOMOD ignores -modfile in GOFLAGS, but go list -m reports
		// the file the go command reads, relative to dir when -modfile is.
		out, err := goCommand(dir, env, "list", "-m", "-f", "{{.GoMod}}")
		if err != nil {
			return s, "", err
		}
		goDebugFile = strings.TrimSpace(string(out))
		if !filepath.IsAbs(goDebugFile) {
			goDebugFile = filepath.Join(dir, goDebugFile)
		}
		// Resolve symlinks, as the go command does for GOMOD, so relPath
		// can shorten the path.
		if goDebugFile, err = filepath.Abs(goDebugFile); err != nil {
			return s, "", err
		}
		if goDebugFile, err = filepath.EvalSymlinks(goDebugFile); err != nil {
			return s, "", err
		}
	}
	return policy.Settings{
		GoVersion:    e["GOVERSION"],
		GOFIPS140:    snapshot,
		GOEXPERIMENT: e["GOEXPERIMENT"],
		CGOEnabled:   e["CGO_ENABLED"],
		GOOS:         e["GOOS"],
		GOARCH:       e["GOARCH"],
	}, goDebugFile, nil
}

// resolveGOFIPS140 turns a GOFIPS140 value into what build info would record,
// as the go command does: "off" and "" are unset, "latest" stays, and other
// values name a .txt redirect or a .zip snapshot in GOROOT/lib/fips140.
func resolveGOFIPS140(goroot, v string) (snapshot string, err error) {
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

// listedPackage is the part of go list -json that scan uses.
type listedPackage struct {
	ImportPath     string
	Name           string
	Dir            string
	GoFiles        []string
	CgoFiles       []string
	DefaultGODEBUG string
	Error          *listError
	DepsErrors     []*listError
}

// listError is a package loading error from go list.
type listError struct {
	Err string
}

// mainPackages lists the main packages matching patterns.
func mainPackages(dir string, env goEnvOverrides, patterns []string) ([]listedPackage, error) {
	args := append([]string{"list", "-json=ImportPath,Name,Dir,GoFiles,CgoFiles,DefaultGODEBUG,Error,DepsErrors", "--"}, patterns...)
	out, err := goCommand(dir, env, args...)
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
		if p.Name == "main" {
			pkgs = append(pkgs, p)
		}
	}
	return pkgs, nil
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
