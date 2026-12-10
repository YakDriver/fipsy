package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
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
	target, err := scanTarget(*dir, env)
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
	root, err := filepath.Abs(*dir)
	if err != nil {
		return err
	}

	base := policy.CheckBuild(target)
	r := scanReport{Target: target, Module: base.Module, Notes: slices.Concat(scanNotes, base.Notes)}
	modLines := map[string][]goDebugLine{}
	for _, p := range pkgs {
		s := target
		s.DefaultGODEBUG = p.DefaultGODEBUG
		b := policy.CheckBuild(s)

		lines, err := sourceGoDebug(p)
		if err != nil {
			return err
		}
		if p.Module != nil && p.Module.GoMod != "" {
			gm := p.Module.GoMod
			if _, ok := modLines[gm]; !ok {
				if modLines[gm], err = goModGoDebug(gm); err != nil {
					return err
				}
			}
			lines = append(slices.Clone(modLines[gm]), lines...)
		}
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

// environ returns the process environment with the overrides applied.
func (o goEnvOverrides) environ() []string {
	env := slices.DeleteFunc(os.Environ(), func(kv string) bool {
		k, _, _ := strings.Cut(kv, "=")
		return o[k] != ""
	})
	for _, k := range slices.Sorted(maps.Keys(o)) {
		if v := o[k]; v != "" {
			env = append(env, k+"="+v)
		}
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
func scanTarget(dir string, env goEnvOverrides) (policy.Settings, error) {
	out, err := goCommand(dir, env, "env", "-json", "GOVERSION", "GOROOT", "GOFIPS140", "GOOS", "GOARCH", "CGO_ENABLED", "GOEXPERIMENT")
	if err != nil {
		return policy.Settings{}, err
	}
	var e map[string]string
	if err := json.Unmarshal(out, &e); err != nil {
		return policy.Settings{}, fmt.Errorf("reading go env: %w", err)
	}
	snapshot, err := resolveGOFIPS140(e["GOROOT"], e["GOFIPS140"])
	if err != nil {
		return policy.Settings{}, err
	}
	return policy.Settings{
		GoVersion:    e["GOVERSION"],
		GOFIPS140:    snapshot,
		GOEXPERIMENT: e["GOEXPERIMENT"],
		CGOEnabled:   e["CGO_ENABLED"],
		GOOS:         e["GOOS"],
		GOARCH:       e["GOARCH"],
	}, nil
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
	DefaultGODEBUG string
	Module         *struct{ GoMod string }
}

// mainPackages lists the main packages matching patterns.
func mainPackages(dir string, env goEnvOverrides, patterns []string) ([]listedPackage, error) {
	args := append([]string{"list", "-json=ImportPath,Name,Dir,GoFiles,DefaultGODEBUG,Module", "--"}, patterns...)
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
		if p.Name == "main" {
			pkgs = append(pkgs, p)
		}
	}
	return pkgs, nil
}

// sourceGoDebug returns the //go:debug directives in a package's non-test
// files. The go command reads them only before the package clause.
func sourceGoDebug(p listedPackage) (lines []goDebugLine, err error) {
	root, err := os.OpenRoot(p.Dir)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, root.Close()) }()
	for _, name := range p.GoFiles {
		f, err := root.Open(name)
		if err != nil {
			return nil, err
		}
		found, err := fileGoDebug(f, filepath.Join(p.Dir, name))
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return nil, err
		}
		lines = append(lines, found...)
	}
	return lines, nil
}

func fileGoDebug(r io.Reader, file string) ([]goDebugLine, error) {
	var lines []goDebugLine
	sc := bufio.NewScanner(r)
	for n := 1; sc.Scan(); n++ {
		text := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(text, "package ") {
			break
		}
		rest, ok := strings.CutPrefix(text, "//go:debug")
		if !ok || rest == "" || (rest[0] != ' ' && rest[0] != '\t') {
			continue
		}
		if k, v, ok := strings.Cut(strings.TrimSpace(rest), "="); ok {
			lines = append(lines, goDebugLine{Key: k, Value: v, File: file, Line: n})
		}
	}
	return lines, sc.Err()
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
