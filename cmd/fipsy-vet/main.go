// Command fipsy-vet is fipsy's first-party analyzer: it reports uses of
// cryptography outside the Go Cryptographic Module, and module algorithms
// used in ways the Security Policy doesn't allow, in a package's own source.
// It runs standalone, as fipsy-vet ./..., or under go vet, as
// go vet -vettool=$(command -v fipsy-vet) ./....
//
// It reads fipsy.hcl from the module or workspace root, or the file that
// -fipsy.config names, for the policy's fail_on, include_tests, and module.
// Only uses whose class is in fail_on get a diagnostic. A use that a
// //fipsy:waive comment waives gets none. fipsy scan reports it as waived.
//
// fipsy-vet sees one package at a time, so it doesn't know the program it's
// in. Module versions come from the nearest go.mod. A random source other
// than crypto/rand.Reader is unknown, because cryptocustomrand is per
// program. fipsy scan has the full view.
package main

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/YakDriver/fipsy/internal/analyzer"
	"github.com/YakDriver/fipsy/internal/config"
	"github.com/YakDriver/fipsy/internal/policy"
	"golang.org/x/mod/modfile"
	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/multichecker"
)

func main() {
	multichecker.Main(newAnalyzer())
}

func newAnalyzer() *analysis.Analyzer {
	a := &analysis.Analyzer{
		Name: "fipsy",
		Doc:  analyzer.Doc,
		URL:  "https://github.com/YakDriver/fipsy",
	}
	configFile := a.Flags.String("config", "", "fipsy.hcl `file` to read (default: fipsy.hcl at the module or workspace root)")
	var cache configs
	a.Run = func(pass *analysis.Pass) (any, error) {
		if len(pass.Files) == 0 {
			return nil, nil
		}
		dir := filepath.Dir(pass.Fset.File(pass.Files[0].FileStart).Name())
		cfg, err := cache.load(dir, *configFile)
		if err != nil {
			return nil, err
		}
		analyzer.Run(pass, cfg)
		return nil, nil
	}
	return a
}

// configs caches the analyzer settings for each module directory, because
// a standalone run analyzes many packages, concurrently.
type configs struct {
	mu sync.Mutex
	m  map[string]result
}

type result struct {
	cfg analyzer.Config
	err error
}

func (c *configs) load(dir, file string) (analyzer.Config, error) {
	mod, root := findRoots(dir)
	c.mu.Lock()
	defer c.mu.Unlock()
	if r, ok := c.m[mod]; ok {
		return r.cfg, r.err
	}
	cfg, err := settings(mod, root, file)
	if c.m == nil {
		c.m = map[string]result{}
	}
	c.m[mod] = result{cfg, err}
	return cfg, err
}

// findRoots returns the directories of the nearest go.mod at or above dir,
// and of the module's root as the go command finds it: the directory of
// go.work, or else of go.mod. GOWORK=off or a GOWORK path is honored. Both
// are empty outside a module.
func findRoots(dir string) (mod, root string) {
	if mod = up(dir, "go.mod"); mod == "" {
		return "", ""
	}
	switch gowork := os.Getenv("GOWORK"); gowork {
	case "off":
		return mod, mod
	case "":
		if w := up(mod, "go.work"); w != "" {
			return mod, w
		}
		return mod, mod
	default:
		return mod, filepath.Dir(gowork)
	}
}

// up returns the nearest directory at or above dir that has a file called
// name, or empty.
func up(dir, name string) string {
	for {
		if exists(filepath.Join(dir, name)) {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return ""
		}
		dir = parent
	}
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return !errors.Is(err, fs.ErrNotExist)
}

// settings returns the analyzer's settings for the module in mod: the
// policy from file, or else fipsy.hcl in root, and module versions from
// mod's go.mod.
func settings(mod, root, file string) (analyzer.Config, error) {
	conf := config.Default()
	var err error
	switch {
	case file != "":
		conf, err = config.Load(file)
	case root != "":
		conf, err = config.LoadDir(root)
	}
	if err != nil {
		return analyzer.Config{}, err
	}
	cfg := analyzer.Config{
		FailOn:       conf.Policy.FailOn,
		IncludeTests: conf.Policy.IncludeTests,
		Module:       conf.Policy.Module,
	}
	// The target's GOFIPS140, such as v1.26.0 or v1.26.0-cd900eea, names
	// the module when the policy doesn't.
	if v, _, _ := strings.Cut(conf.Target.GOFIPS140, "-"); cfg.Module == "" && policy.KnownModule(v) {
		cfg.Module = v
	}
	if mod != "" {
		if cfg.Deps, err = goModDeps(mod); err != nil {
			return analyzer.Config{}, err
		}
	}
	return cfg, nil
}

// goModDeps returns the module versions that the go.mod in dir requires, as
// policy.RuleFor wants them: a replacement with the same path gives its
// version, and any other replacement is "=> path version". Since Go 1.17,
// go.mod lists every module that provides a package to the build.
func goModDeps(dir string) (deps map[string]string, err error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, root.Close()) }()
	data, err := root.ReadFile("go.mod")
	if err != nil {
		return nil, err
	}
	// Parse, not ParseLax: ParseLax ignores replace directives.
	f, err := modfile.Parse(filepath.Join(dir, "go.mod"), data, nil)
	if err != nil {
		return nil, err
	}
	deps = map[string]string{}
	for _, r := range f.Require {
		deps[r.Mod.Path] = r.Mod.Version
	}
	for _, r := range f.Replace {
		if r.Old.Version != "" && deps[r.Old.Path] != r.Old.Version {
			continue
		}
		if _, ok := deps[r.Old.Path]; !ok {
			continue
		}
		if r.New.Path == r.Old.Path && r.New.Version != "" {
			deps[r.Old.Path] = r.New.Version
		} else {
			deps[r.Old.Path] = strings.TrimSpace("=> " + r.New.Path + " " + r.New.Version)
		}
	}
	return deps, nil
}
