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
// in. Module versions come from the nearest go.mod, or from the workspace's
// go.work and its modules' go.mod files. A random source other
// than crypto/rand.Reader is unknown, because cryptocustomrand is per
// program. fipsy scan has the full view.
package main

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"go/version"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/YakDriver/fipsy/internal/analyzer"
	"github.com/YakDriver/fipsy/internal/config"
	"github.com/YakDriver/fipsy/internal/policy"
	"golang.org/x/mod/modfile"
	"golang.org/x/mod/semver"
	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/multichecker"
)

func main() {
	if len(os.Args) == 2 && os.Args[1] == "-V=full" {
		if err := printVersion(); err != nil {
			fmt.Fprintln(os.Stderr, "fipsy-vet:", err)
			os.Exit(1)
		}
		return
	}
	multichecker.Main(newAnalyzer())
}

// printVersion prints the -V=full line with toolID's build ID. x/tools
// names the tool by its path, but go vet splits the line on white space, so
// a path with a space would fail. go vet doesn't check the name of a
// -vettool.
func printVersion() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	dir, err := os.Getwd()
	if err != nil {
		return err
	}
	id, err := toolID(exe, dir)
	if err != nil {
		return err
	}
	_, err = fmt.Printf("fipsy-vet version devel comments-go-here buildID=%s\n", id)
	return err
}

// toolID returns the build ID that fipsy-vet -V=full prints. go vet runs
// that once, in its working directory, dir, and keys every result it caches
// by the line, or for a devel version, by its build ID. x/tools hashes the
// executable. fipsy-vet hashes the config that applies in dir too, and
// that of each main module and each local replacement's module: each file
// read, fipsy.hcl and its waiver files, or the error loading them. So
// a change to either is a new tool to go vet, not a cached result from the
// old policy. A -fipsy.config file's contents can't be in it, because go
// vet passes no other flag with -V=full.
func toolID(exe, dir string) (string, error) {
	data, err := os.ReadFile(exe) //nolint:gosec // G304: the running executable.
	if err != nil {
		return "", err
	}
	h := sha256.New()
	h.Write(data)
	add := func(mod, work string) {
		conf, err := loadConfig(mod, work, "")
		for _, s := range conf.Sources {
			h.Write([]byte("\x00" + s.SHA256))
		}
		if err != nil {
			h.Write([]byte("\x00error: " + err.Error()))
		}
	}
	// go vet can run in a workspace's root, which has no go.mod, and
	// each package there reads the workspace's config.
	mod, work := findRoots(dir)
	if mod == "" {
		work = workFile(dir)
	}
	add(mod, work)
	// go vet can analyze a package of a workspace's module, or of a module
	// that a local directory replaces, which can read its own module's
	// config: the go command doesn't pass a go.work it found on to the
	// tool, so a module outside the workspace's directory has none. A
	// replacement from the module cache can't change without a new
	// version, which the package's cache key has already.
	dirs, err := moduleDirs(mod, work)
	if err != nil {
		h.Write([]byte("\x00error: " + err.Error()))
	}
	for _, d := range dirs {
		h.Write([]byte("\x00" + d))
		add(findRoots(d))
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// moduleDirs returns the directories of the main modules, the module in mod
// or the workspace work's, and of the local replacements in their go.mod
// files and go.work, sorted.
func moduleDirs(mod, work string) ([]string, error) {
	if mod == "" && work == "" {
		return nil, nil
	}
	mods, wf, err := mainModules(mod, work)
	if err != nil {
		return nil, err
	}
	var dirs []string
	add := func(base string, rs []*modfile.Replace) {
		for _, r := range rs {
			// A replacement with a version is a module, not a directory.
			if r.New.Version != "" {
				continue
			}
			d := filepath.FromSlash(r.New.Path)
			if !filepath.IsAbs(d) {
				d = filepath.Join(base, d)
			}
			dirs = append(dirs, d)
		}
	}
	if wf != nil {
		add(filepath.Dir(work), wf.Replace)
	}
	for _, m := range mods {
		f, err := m.parse()
		if err != nil {
			return nil, err
		}
		dirs = append(dirs, m.dir)
		add(m.dir, f.Replace)
	}
	slices.Sort(dirs)
	return slices.Compact(dirs), nil
}

// underVet reports whether go vet runs the tool: once for each package, in
// its directory, with a .cfg file as its only argument after the flags, as
// multichecker detects it.
func underVet() bool {
	return flag.NArg() == 1 && strings.HasSuffix(flag.Arg(0), ".cfg")
}

func newAnalyzer() *analysis.Analyzer {
	a := &analysis.Analyzer{
		Name: "fipsy",
		Doc:  analyzer.Doc,
		URL:  "https://github.com/YakDriver/fipsy",
	}
	configFile := a.Flags.String("config", "", "fipsy.hcl `file` to read (default: fipsy.hcl at the module or workspace root)")
	// go vet caches a result by the source, the tool, and its flags. The day
	// isn't one of them, so a cached pass can outlive a waiver's expiry
	// unless the day comes in as a flag.
	date := a.Flags.String("date", "", "the `day`, YYYY-MM-DD, that waiver expiry is checked against (default today). Under go vet, pass it so a cached result doesn't outlive an expiry.")
	var cache configs
	a.Run = func(pass *analysis.Pass) (any, error) {
		day := cmp.Or(*date, time.Now().Format(time.DateOnly))
		if _, err := time.Parse(time.DateOnly, day); err != nil {
			return nil, fmt.Errorf("-fipsy.date %q isn't a date: use YYYY-MM-DD", day)
		}
		// A relative path would be relative to each package's directory,
		// and could name a different file in each.
		if *configFile != "" && !filepath.IsAbs(*configFile) && underVet() {
			return nil, fmt.Errorf("-fipsy.config %q is relative, but go vet runs fipsy-vet in each package's directory: give an absolute path", *configFile)
		}
		// Outside a module, the defaults apply, or -fipsy.config.
		cfg, err := cache.load(packageDir(pass), *configFile)
		if err != nil {
			return nil, err
		}
		cfg.Date = day
		// A dependency's go.mod lists the modules of its own build, which
		// the main module's build can change. Only go vet's main modules
		// have no version.
		if m := pass.Module; m == nil || !m.Main && m.Version != "" {
			cfg.AllDeps = false
		}
		analyzer.Run(pass, cfg)
		return nil, nil
	}
	return a
}

// packageDir returns the directory of the package's source, or empty: the
// first file's own name that's in a module, or else the first position, as
// //line directives adjust it, that's in one. A //line directive in an
// ordinary file can't redirect it. For a cgo package, the files that are
// analyzed are generated in a build directory. Some, such as
// _cgo_gotypes.go, are only there, and the others have //line directives
// that point back to the source.
func packageDir(pass *analysis.Pass) string {
	for _, adjusted := range []bool{false, true} {
		for _, f := range pass.Files {
			name := pass.Fset.File(f.FileStart).Name()
			if adjusted {
				name = pass.Fset.Position(f.Package).Filename
			}
			if !filepath.IsAbs(name) {
				continue
			}
			if dir := filepath.Dir(name); up(dir, "go.mod") != "" {
				return dir
			}
		}
	}
	return ""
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
	mod, work := findRoots(dir)
	c.mu.Lock()
	defer c.mu.Unlock()
	if r, ok := c.m[mod]; ok {
		return r.cfg, r.err
	}
	cfg, err := settings(mod, work, file)
	if c.m == nil {
		c.m = map[string]result{}
	}
	c.m[mod] = result{cfg, err}
	return cfg, err
}

// findRoots returns the directory of the nearest go.mod at or above dir,
// and the go.work file the go command would use for it: GOWORK, unless
// it's off, or else the nearest go.work at or above the module. Both are
// empty outside a module, and work is empty outside a workspace.
func findRoots(dir string) (mod, work string) {
	if dir == "" {
		return "", ""
	}
	if mod = up(dir, "go.mod"); mod == "" {
		return "", ""
	}
	return mod, workFile(mod)
}

// workFile returns the go.work file the go command would use in dir:
// GOWORK, unless it's off, or else the nearest go.work at or above dir, or
// empty.
func workFile(dir string) string {
	switch gowork := os.Getenv("GOWORK"); gowork {
	case "off":
		return ""
	case "":
		if w := up(dir, "go.work"); w != "" {
			return filepath.Join(w, "go.work")
		}
		return ""
	default:
		return gowork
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

// settings returns the analyzer's settings for the module in mod, in the
// workspace work if it's set: the policy from file, or else fipsy.hcl at
// the workspace or module root, and the build's module versions.
func settings(mod, work, file string) (analyzer.Config, error) {
	conf, err := loadConfig(mod, work, file)
	if err != nil {
		return analyzer.Config{}, err
	}
	cfg := analyzer.Config{
		FailOn:       conf.Policy.FailOn,
		IncludeTests: conf.Policy.IncludeTests,
		Module:       conf.Policy.Module,
		// A package at a time can't show that a block matches nothing, so
		// only fipsy scan reports stale blocks. Expired ones are reported
		// at each use they match, against the day newAnalyzer sets.
		Waivers: conf.Waivers,
	}
	// The target's GOFIPS140, when it's set, names the module the build
	// uses: none for off or latest. policy.module is a requirement on it, as
	// in fipsy scan, so it names the module only when the target is unset,
	// and the two can't disagree: rules would be checked against a module
	// the build doesn't use.
	if v := conf.Target.GOFIPS140; v != "" {
		m, err := targetModule(v)
		if err != nil {
			return analyzer.Config{}, fmt.Errorf("%s: target.gofips140: %w", conf.File, err)
		}
		if cfg.Module != "" && cfg.Module != m {
			return analyzer.Config{}, fmt.Errorf("%s: target.gofips140 %q selects %s, but policy.module requires %s", conf.File, v, cmp.Or(m, "no module fipsy knows"), cfg.Module)
		}
		cfg.Module = m
	}
	if mod != "" {
		// In GOPATH mode, the go command ignores go.mod, so the build's
		// versions aren't known.
		if goEnv("GO111MODULE") != "off" {
			if cfg.Deps, cfg.AllDeps, err = buildDeps(mod, work); err != nil {
				return analyzer.Config{}, err
			}
		}
		// The standard library's packages are in GOROOT's modules std and
		// cmd, which go vet ./... reaches only when the patterns name them.
		// Another module can have either name.
		std, err := standardModule(mod)
		if err != nil {
			return analyzer.Config{}, err
		}
		if std {
			cfg.Standard = func(string) bool { return true }
		}
	}
	return cfg, nil
}

// loadConfig loads the config for the module in mod, in the workspace work
// if it's set: file, or else fipsy.hcl at the workspace or module root, or
// the defaults.
func loadConfig(mod, work, file string) (config.Config, error) {
	switch {
	case file != "":
		return config.Load(file)
	case work != "":
		return config.LoadDir(filepath.Dir(work))
	case mod != "":
		return config.LoadDir(mod)
	}
	return config.Default(), nil
}

// standardModule reports whether mod is the directory of GOROOT's std or
// cmd module, src or src/cmd. GOROOT is asked for only when mod's go.mod
// has one of those names.
func standardModule(mod string) (bool, error) {
	data, err := os.ReadFile(filepath.Join(mod, "go.mod")) //nolint:gosec // G304: the go.mod above the analyzed package.
	if err != nil {
		return false, err
	}
	p := modfile.ModulePath(data)
	if p != "std" && p != "cmd" {
		return false, nil
	}
	root, err := goroot()
	if err != nil {
		return false, err
	}
	want := filepath.Join(root, "src")
	if p == "cmd" {
		want = filepath.Join(want, "cmd")
	}
	return samePath(mod, want), nil
}

// samePath reports whether a and b name the same directory, after symbolic
// links, such as a Homebrew GOROOT's.
func samePath(a, b string) bool {
	if ra, err := filepath.EvalSymlinks(a); err == nil {
		a = ra
	}
	if rb, err := filepath.EvalSymlinks(b); err == nil {
		b = rb
	}
	return filepath.Clean(a) == filepath.Clean(b)
}

// targetModule returns the module version that GOFIPS140 value v selects,
// or "" when it selects none that fipsy knows. It resolves v as the go
// command does, in the toolchain's lib/fips140, so a snapshot the toolchain
// doesn't have is an error, and an alias such as certified selects what it
// does in that Go version.
func targetModule(v string) (string, error) {
	var root string
	if v != "off" && v != "latest" {
		var err error
		if root, err = goroot(); err != nil {
			return "", err
		}
	}
	snapshot, err := policy.ResolveGOFIPS140(root, v)
	if err != nil {
		return "", err
	}
	if m, _, _ := strings.Cut(snapshot, "-"); policy.KnownModule(m) {
		return m, nil
	}
	return "", nil
}

// goroot returns the GOROOT of the toolchain that builds the packages. go
// vet sets GOROOT for the tools it runs. Standalone, packages load with the
// go command in the current directory, so ask it the same way.
func goroot() (string, error) {
	if root := os.Getenv("GOROOT"); root != "" {
		return root, nil
	}
	out, err := exec.Command("go", "env", "GOROOT").Output()
	if err != nil {
		return "", fmt.Errorf("finding GOROOT: %w", err)
	}
	return strings.TrimSpace(string(out)), nil
}

// buildDeps returns the module versions of the build of the module in mod,
// as policy.RuleFor wants them: a replacement with the same path gives its
// version, and any other replacement is "=> path version". all reports
// whether the versions are of every module that provides a package to the
// build, which go.mod lists from go 1.17 on. Before, it needn't list
// indirect dependencies, whose versions are then missing. A workspace's
// modules list their own builds, but the workspace can select a higher
// version of a dependency, which can need a module none of them lists, so
// all is false in a workspace.
//
// In the workspace work, a version is the highest that any workspace
// module requires, which is what minimal version selection picks from
// those lists, and go.work's replacements come before the modules'.
func buildDeps(mod, work string) (deps map[string]string, all bool, err error) {
	mods, wf, err := mainModules(mod, work)
	if err != nil {
		return nil, false, err
	}
	var workReplaces []*modfile.Replace
	if wf != nil {
		workReplaces = wf.Replace
	}
	reqs := map[string]string{}
	var modReplaces []*modfile.Replace
	// The main modules: the module, or the workspace's. Their source is
	// local and has no version, whatever another module requires.
	var mains []string
	all = work == ""
	for _, m := range mods {
		f, err := m.parse()
		if err != nil {
			return nil, false, err
		}
		if f.Module != nil {
			mains = append(mains, f.Module.Mod.Path)
		}
		// A go.mod without a go directive is go 1.16. From go 1.17, the go
		// command also rejects a vendor directory with a module that go.mod
		// doesn't require.
		if f.Go == nil || version.Compare("go"+f.Go.Version, "go1.17") < 0 {
			all = false
		}
		for _, r := range f.Require {
			if v, ok := reqs[r.Mod.Path]; !ok || semver.Compare(r.Mod.Version, v) > 0 {
				reqs[r.Mod.Path] = r.Mod.Version
			}
		}
		modReplaces = append(modReplaces, f.Replace...)
	}
	deps = map[string]string{}
	for path, v := range reqs {
		r := replacement(workReplaces, path, v)
		if r == nil {
			r = replacement(modReplaces, path, v)
		}
		switch {
		case r == nil:
			deps[path] = v
		case r.New.Path == path && r.New.Version != "":
			deps[path] = r.New.Version
		default:
			deps[path] = strings.TrimSpace("=> " + r.New.Path + " " + r.New.Version)
		}
	}
	for _, path := range mains {
		deps[path] = ""
	}
	return deps, all, nil
}

// mainModule is a main module's directory and its module file, relative to
// it.
type mainModule struct{ dir, file string }

// parse parses m's module file. Parse, not ParseLax: ParseLax ignores
// replace directives.
func (m mainModule) parse() (*modfile.File, error) {
	data, err := readFile(m.dir, m.file)
	if err != nil {
		return nil, err
	}
	return modfile.Parse(filepath.Join(m.dir, m.file), data, nil)
}

// mainModules returns the main modules: the module in mod, or the modules
// of the workspace work, with its parsed go.work.
func mainModules(mod, work string) ([]mainModule, *modfile.WorkFile, error) {
	if work == "" {
		gomod, err := moduleFile(mod)
		if err != nil {
			return nil, nil, err
		}
		return []mainModule{{mod, gomod}}, nil, nil
	}
	data, err := readFile(filepath.Dir(work), filepath.Base(work))
	if err != nil {
		return nil, nil, err
	}
	wf, err := modfile.ParseWork(work, data, nil)
	if err != nil {
		return nil, nil, err
	}
	var mods []mainModule
	for _, u := range wf.Use {
		d := filepath.FromSlash(u.Path)
		if !filepath.IsAbs(d) {
			d = filepath.Join(filepath.Dir(work), d)
		}
		mods = append(mods, mainModule{d, "go.mod"})
	}
	return mods, wf, nil
}

// moduleFile returns the module file that the go command reads for the
// module in mod, outside a workspace, relative to mod: go.mod, or the file
// that -modfile in GOFLAGS names. Only then does it run the go command,
// which knows how GOFLAGS is quoted. A relative -modfile is relative to
// mod, where the go command runs.
func moduleFile(mod string) (string, error) {
	if !strings.Contains(goEnv("GOFLAGS"), "modfile") {
		return "go.mod", nil
	}
	cmd := exec.Command("go", "list", "-m", "-f", "{{.GoMod}}")
	cmd.Dir = mod
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("finding the module file for %s: %w", mod, err)
	}
	file := strings.TrimSpace(string(out))
	if !filepath.IsAbs(file) {
		return file, nil
	}
	rel, err := filepath.Rel(mod, file)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("module file %s is outside the module at %s", file, mod)
	}
	return rel, nil
}

// goEnv returns the go environment variable key, such as GOFLAGS, from the
// environment, or else from the go env file, without parsing it. As for the
// go command, an empty value in the environment doesn't override the file.
func goEnv(key string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	file := os.Getenv("GOENV")
	switch file {
	case "off":
		return ""
	case "":
		dir, err := os.UserConfigDir()
		if err != nil {
			return ""
		}
		file = filepath.Join(dir, "go", "env")
	}
	data, err := readFile(filepath.Dir(file), filepath.Base(file))
	if err != nil {
		return ""
	}
	for line := range strings.Lines(string(data)) {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), key+"="); ok {
			return v
		}
	}
	return ""
}

// replacement returns the replacement in rs for module path at version v,
// as the go command picks it: one for exactly v, or else one for every
// version, or nil.
func replacement(rs []*modfile.Replace, path, v string) *modfile.Replace {
	var wildcard *modfile.Replace
	for _, r := range rs {
		switch {
		case r.Old.Path != path:
		case r.Old.Version == v:
			return r
		case r.Old.Version == "":
			wildcard = r
		}
	}
	return wildcard
}

// readFile reads the file name in dir.
func readFile(dir, name string) (data []byte, err error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, root.Close()) }()
	return root.ReadFile(name)
}
