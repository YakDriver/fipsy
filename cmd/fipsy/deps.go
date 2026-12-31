package main

import (
	"cmp"
	"fmt"
	"go/ast"
	"go/token"
	"go/types"
	"maps"
	"path/filepath"
	"slices"
	"strings"

	"github.com/YakDriver/fipsy/internal/analyzer"
	"github.com/YakDriver/fipsy/internal/policy"
	"github.com/YakDriver/fipsy/internal/reach"
	"golang.org/x/tools/go/packages"
)

// depBatch is how many dependency packages scan loads with syntax at once.
// Each load also reads its packages' imports from export data, so a smaller
// batch saves memory and costs time.
const depBatch = 250

// dependencyPaths returns the import paths of the packages in listing that
// the patterns didn't match, or that excluded has, and that aren't in the
// standard library, sorted. go list's Standard says which those are: in
// GOPATH mode, no package has a module. A test variant, "path
// [path.test]", is skipped: its package's source is the same.
func dependencyPaths(listing []listedPackage, scanned []string, excluded map[string]bool) []string {
	paths := map[string]bool{}
	for _, p := range listing {
		if (p.DepOnly || excluded[p.ImportPath]) && !p.Standard && !strings.Contains(p.ImportPath, " ") && !slices.Contains(scanned, p.ImportPath) {
			paths[p.ImportPath] = true
		}
	}
	return slices.Sorted(maps.Keys(paths))
}

// dependencyResult is what dependencyUses finds.
type dependencyResult struct {
	sourceResult
	// impls are a use for each piece of code in each package that
	// implements cryptography outside the module, of which
	// implementationUses keeps one per module, rule, and set of waiver
	// blocks.
	impls []policy.Use
}

// dependencyUses runs the analyzer, with acfg, on the packages at paths, a
// batch at a time, and adds them to g. Each use's file is relative to its
// module, as path@version/file, so the report doesn't depend on where the
// module cache is. A dependency's //fipsy:waive comments don't apply,
// except in the packages that owned names, the program owner's, whose files
// are named as stepFile names them.
//
// The analyzer doesn't run on a package that implements cryptography
// outside the module, such as github.com/cloudflare/circl/sign/ed448: its
// references to its own functions would repeat one use many times. Instead,
// each of its functions is a candidate use.
func dependencyUses(dir, root string, env goEnvOverrides, paths, buildFlags []string, owned map[string]bool, acfg analyzer.Config, g *reach.Graph) (dependencyResult, error) {
	acfg.IncludeTests = false
	cfg, _, err := packagesConfig(dir, env, buildFlags, false)
	if err != nil {
		return dependencyResult{}, err
	}
	out := dependencyResult{uses: []policy.Use{}, waivers: []policy.WaiverFinding{}, matched: map[string]bool{}, omitted: map[analyzer.Omission]bool{}}
	mods := map[string]bool{}
	implements := func(p *packages.Package) bool { return policy.Implements(p.PkgPath) }
	// The analyzer ignores comments for a whole batch, so the owner's
	// packages are batched apart.
	var theirs, mine []string
	for _, p := range paths {
		if owned[p] {
			mine = append(mine, p)
		} else {
			theirs = append(theirs, p)
		}
	}
	batches := slices.Concat(slices.Collect(slices.Chunk(theirs, depBatch)), slices.Collect(slices.Chunk(mine, depBatch)))
	for _, batch := range batches {
		acfg.IgnoreComments = !owned[batch[0]]
		roots, pkgs, owners, err := analyze(cfg, batch, acfg, g, nil, implements)
		if err != nil {
			return dependencyResult{}, err
		}
		for _, act := range roots {
			m := act.Package.Module
			name := depFile(root, act.Package, owned[act.Package.PkgPath])
			res := act.Result.(analyzer.Result)
			for _, us := range resultUses(res) {
				for i := range us {
					u := &us[i]
					// An implementation's use is its own method, which the analyzer names.
					if u.Caller == "" {
						u.Caller = owners[reach.Pos{File: u.File, Line: u.Line, Column: u.Column}]
					}
					u.Module, u.File = moduleIDOrEmpty(m), name(u.File)
					u.Traces = traceFiles(u.Traces, name)
					if w := u.Waived; w != nil && w.Name == "" {
						w.File = name(w.File)
					}
				}
			}
			for _, ws := range resultWaivers(res) {
				for i := range ws {
					ws[i].File = name(ws[i].File)
				}
			}
			out.add([]analyzer.Outcome{{Uses: res.Uses, Waivers: res.Waivers, Matched: res.Matched}})
			for _, o := range res.Omitted {
				out.omitted[o] = true
			}
			out.alts = append(out.alts, res.Alternatives...)
		}
		for _, p := range pkgs {
			if p.Module != nil {
				mods[moduleID(p.Module)] = true
			}
			if implements(p) {
				out.impls = append(out.impls, implementationCandidates(p, acfg.Module, depFile(root, p, owned[p.PkgPath]))...)
			}
		}
	}
	out.packages, out.modules = paths, slices.Sorted(maps.Keys(mods))
	return out, nil
}

// depFile returns how a file of p, a dependency, is named: within its
// module, or as stepFile names it when p is the owner's, which owned says.
func depFile(root string, p *packages.Package, owned bool) func(string) string {
	if owned {
		return func(f string) string { return cmp.Or(stepFile(root, p, true, f), f) }
	}
	return func(f string) string { return moduleFile(p.Module, f) }
}

// add adds outcomes to r. A dependency's uses are sorted with the scanned
// packages' uses, once their files are named.
func (r *dependencyResult) add(outcomes []analyzer.Outcome) {
	for _, o := range outcomes {
		r.uses, r.waivers = append(r.uses, o.Uses...), append(r.waivers, o.Waivers...)
		for _, name := range o.Matched {
			r.matched[name] = true
		}
	}
}

// resultWaivers returns the waiver findings in res, its alternatives'
// included, to fix up in place.
func resultWaivers(res analyzer.Result) [][]policy.WaiverFinding {
	out := [][]policy.WaiverFinding{res.Waivers}
	for _, a := range res.Alternatives {
		out = append(out, a.Open.Waivers, a.Programs.Waivers)
	}
	return out
}

// chooseAlternatives returns the outcome of each of alts that holds, as res
// and parts, what sets reach, show. A reference that only main or tests
// reach, reachably or guarded, runs only in the scanned programs, so their
// settings hold. The exported API's importer runs a program of its own,
// and nothing shows which programs run unreachable or unproven code, so
// for any other reference, the open outcome holds.
func chooseAlternatives(alts []analyzer.Alternative, res reach.Result, sets []entrySet, parts []reach.Result) []analyzer.Outcome {
	out := make([]analyzer.Outcome, len(alts))
	for i, a := range alts {
		out[i] = a.Open
		// A reference's uses are in one function. Open has none when only
		// the programs' settings pass an interface method's checks.
		caller := slices.Concat(a.Open.Uses, a.Programs.Uses)[0].Caller
		if state := res.State(caller); state != policy.ReachYes && state != policy.ReachGuarded {
			continue
		}
		if j := slices.IndexFunc(sets, func(s entrySet) bool { return s.kind == policy.EntryExported }); j >= 0 && parts[j].State(caller) != policy.ReachNo {
			continue
		}
		out[i] = a.Programs
	}
	return out
}

// implementationCandidates returns a use for each piece of code in p, a
// package that implements cryptography outside the module, with the rule
// that classifies it for module version v: each declared function, each
// function literal, and the package's initialization, which runs whenever a
// program links it. name names p's files.
func implementationCandidates(p *packages.Package, v string, name func(string) string) []policy.Use {
	r, ok := policy.ImplementationRule(p.PkgPath)
	if !ok {
		return nil
	}
	if r, ok = r.ForModule(v); !ok {
		return nil
	}
	var out []policy.Use
	add := func(owner string, pos token.Pos) {
		at := p.Fset.Position(pos)
		out = append(out, policy.Use{
			Rule: r.ID, Class: r.Class, Function: owner, Caller: owner,
			Package: p.PkgPath, Module: moduleIDOrEmpty(p.Module), File: name(at.Filename), Line: at.Line, Column: at.Column,
			Message: r.Reason + ". fipsy reports the rule once for the module, at its code nearest an entry point: a program can call this code through an interface, such as crypto.Signer, without naming it.",
			Source:  r.Source, Evidence: []string{},
		})
	}
	initAt := token.NoPos
	for _, f := range p.Syntax {
		if initAt == token.NoPos {
			initAt = f.Package
		}
		for _, d := range f.Decls {
			ast.Inspect(d, func(n ast.Node) bool {
				if lit, ok := n.(*ast.FuncLit); ok {
					add(reach.LitID(p.Fset, p.PkgPath, lit.Pos()), lit.Pos())
				}
				return true
			})
			fd, ok := d.(*ast.FuncDecl)
			if !ok {
				continue
			}
			if fd.Recv == nil && fd.Name.Name == "init" {
				initAt = fd.Name.Pos()
				continue
			}
			if fn, ok := p.TypesInfo.Defs[fd.Name].(*types.Func); ok {
				add(reach.FuncID(fn), fd.Name.Pos())
			}
		}
	}
	add(reach.InitID(p.PkgPath), initAt)
	return out
}

// implementationUses returns, for each module and rule in candidates and
// each set of waiver blocks that match, the use at the code nearest an
// entry point: a reachable one if any, else an unproven one, else the first
// by name, which is unreachable. A package's initialization is a candidate
// only if it calls something, and other code wins over it. Grouping by blocks keeps a block that
// covers one package's code from waiving another's. A path from outside the
// module explains more than one from the module's own package
// initialization, so it wins over a shorter one. Ties go to the name. One
// rule covers a module such as github.com/cloudflare/circl, so it's one use
// per set of blocks, and each package of golang.org/x/crypto with its own
// algorithm is one.
func implementationUses(candidates []policy.Use, res reach.Result, blocks []policy.WaiverBlock) []policy.Use {
	// An initialization that calls nothing runs no cryptography.
	candidates = slices.DeleteFunc(slices.Clone(candidates), func(u policy.Use) bool {
		return u.Caller == reach.InitID(u.Package) && !res.Runs(u.Caller)
	})
	rank := func(u policy.Use) (int, int) {
		switch res.State(u.Caller) {
		case policy.ReachYes:
			mod, _, _ := strings.Cut(u.Module, "@")
			if path := res.Path(u.Caller); strings.HasPrefix(path[0].Name, mod+"/") || strings.HasPrefix(path[0].Name, mod+".") {
				return 1, res.Depth(u.Caller)
			}
			return 0, res.Depth(u.Caller)
		case policy.ReachUnproven:
			return 2, max(res.Depth(u.Caller), 0)
		case policy.ReachGuarded:
			return 3, res.Depth(u.Caller)
		}
		return 4, 0
	}
	best := map[[3]string]policy.Use{}
	for _, u := range candidates {
		var names []string
		for _, b := range blocks {
			if b.Matches(u) {
				names = append(names, b.Name)
			}
		}
		k := [3]string{u.Module, u.Rule, strings.Join(names, "\x00")}
		b, ok := best[k]
		if !ok {
			best[k] = u
			continue
		}
		us, ud := rank(u)
		bs, bd := rank(b)
		// Any other code explains more than an initialization.
		ui, bi := boolInt(u.Caller == reach.InitID(u.Package)), boolInt(b.Caller == reach.InitID(b.Package))
		if cmp.Or(cmp.Compare(us, bs), cmp.Compare(ui, bi), cmp.Compare(ud, bd), strings.Compare(u.Function, b.Function)) < 0 {
			best[k] = u
		}
	}
	keys := slices.SortedFunc(maps.Keys(best), func(a, b [3]string) int {
		return cmp.Or(strings.Compare(a[0], b[0]), strings.Compare(a[1], b[1]), strings.Compare(a[2], b[2]))
	})
	out := make([]policy.Use, len(keys))
	for i, k := range keys {
		out[i] = best[k]
	}
	return out
}

// applyBlocks waives uses with blocks, as the analyzer does: the first
// block that matches a use waives it, and an expired block waives nothing
// and is a finding at each use it matches. It returns the findings and the
// names of the blocks that match a use.
func applyBlocks(uses []policy.Use, blocks []policy.WaiverBlock, date string) ([]policy.WaiverFinding, map[string]bool) {
	var out []policy.WaiverFinding
	matched := map[string]bool{}
	for _, b := range blocks {
		for i := range uses {
			u := &uses[i]
			if !b.Matches(*u) {
				continue
			}
			matched[b.Name] = true
			if b.Expired(date) {
				out = append(out, policy.WaiverFinding{
					Rule:    policy.RuleWaiverExpired,
					Message: fmt.Sprintf("Waiver %q expired on %s, so it doesn't waive %s.", b.Name, b.Expires, u.Function),
					Package: u.Package, File: u.File, Line: u.Line, Column: u.Column,
					WaiverFile: b.File, WaiverLine: b.Line,
				})
				continue
			}
			// Whatever else waives the use, a verified block that matches
			// one it can't waive is a finding.
			if b.Category == policy.CategoryVerified && !policy.Verifiable(u.Class) {
				out = append(out, policy.WaiverFinding{
					Rule:    policy.RuleWaiverInvalid,
					Message: fmt.Sprintf("Waiver %q is verified, so it doesn't waive %s. %s", b.Name, u.Function, policy.Unverifiable([]string{u.Class + " " + u.Function})),
					Package: u.Package, File: u.File, Line: u.Line, Column: u.Column,
					WaiverFile: b.File, WaiverLine: b.Line,
				})
				continue
			}
			if u.Waived != nil {
				continue
			}
			u.Waived = &policy.Waived{
				Name: b.Name, Category: b.Category, Reason: b.Reason, Owner: b.Owner, Expires: b.Expires,
				File: b.File, Line: b.Line,
			}
		}
	}
	return out, matched
}

// moduleIDOrEmpty is moduleID, or empty for a package with no module, as in
// GOPATH mode.
func moduleIDOrEmpty(m *packages.Module) string {
	if m == nil {
		return ""
	}
	return moduleID(m)
}

// moduleFile returns file, in module m, as m's path@version and the file's
// path in the module. A file outside m's directory is unchanged.
func moduleFile(m *packages.Module, file string) string {
	if m == nil || m.Dir == "" {
		return file
	}
	rel, err := filepath.Rel(m.Dir, file)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return file
	}
	return strings.TrimSuffix(m.Path+"@"+m.Version, "@") + "/" + filepath.ToSlash(rel)
}

// vendoredModuleDir returns the directory of the module at modPath, which
// provides the package at pkgPath in pkgDir, when pkgDir is in a vendor
// directory, and otherwise "". In vendor mode the go command gives a
// dependency's module no directory, but each of its packages is in vendor/
// under its import path, so the module's files are in vendor/ under the
// module's path. A replaced module is there under its own path too.
func vendoredModuleDir(modPath, pkgPath, pkgDir string) string {
	sub, ok := strings.CutPrefix(pkgPath, modPath)
	if !ok || sub != "" && sub[0] != '/' {
		return ""
	}
	if !strings.HasSuffix(pkgDir, string(filepath.Separator)+filepath.Join("vendor", filepath.FromSlash(pkgPath))) {
		return ""
	}
	return strings.TrimSuffix(pkgDir, filepath.FromSlash(sub))
}

// entrySet is a kind of entry point, policy.EntryMain, EntryExported, or
// EntryTests, and its roots.
type entrySet struct {
	kind  string
	roots []string
	// from are the packages whose links give the set its
	// initializations.
	from []string
}

// entrySets returns the entry points of each of kinds: main in each of
// mains; the exported API of each package in api, which maps import paths
// to Graph.Exported roots; and each test binary's test functions. Each set
// has the initialization of every package its packages link, from listing.
func entrySets(listing, mains []listedPackage, api map[string][]string, kinds []string, g *reach.Graph) []entrySet {
	byID := map[string]listedPackage{}
	for _, p := range listing {
		byID[p.ImportPath] = p
	}
	var out []entrySet
	for _, kind := range kinds {
		var roots, from []string
		switch kind {
		case policy.EntryMain:
			for _, m := range mains {
				roots = append(roots, m.ImportPath+".main")
				from = append(from, m.ImportPath)
			}
		case policy.EntryExported:
			for _, path := range slices.Sorted(maps.Keys(api)) {
				roots = append(roots, api[path]...)
				from = append(from, path)
			}
		case policy.EntryTests:
			for _, p := range listing {
				if p.Name == "main" && strings.HasSuffix(p.ImportPath, ".test") {
					from = append(from, p.ImportPath)
				}
			}
			roots = g.TestRoots()
		}
		out = append(out, entrySet{kind: kind, roots: slices.Concat(roots, linkedInits(byID, from)), from: from})
	}
	return out
}

// linkedInits returns the initialization of each package linked returns.
func linkedInits(byID map[string]listedPackage, from []string) []string {
	var out []string
	for _, path := range linked(byID, from, nil) {
		out = append(out, reach.InitID(path))
	}
	return out
}

// withoutLinks returns sets without the initialization of each package
// that only packages that skip accepts link, as a program without those
// packages wouldn't link it.
func withoutLinks(sets []entrySet, byID map[string]listedPackage, skip func(path string) bool) []entrySet {
	out := slices.Clone(sets)
	for i, s := range sets {
		kept := map[string]bool{}
		for _, path := range linked(byID, s.from, skip) {
			kept[path] = true
		}
		dropped := map[string]bool{}
		for _, path := range linked(byID, s.from, nil) {
			dropped[reach.InitID(path)] = !kept[path]
		}
		out[i].roots = slices.DeleteFunc(slices.Clone(s.roots), func(root string) bool { return dropped[root] })
	}
	return out
}

// linked returns the import paths of the packages at from, by ID in byID,
// and of every package they import, directly or not, sorted. If skip is
// set, it leaves out each package skip accepts, and what only those
// import.
func linked(byID map[string]listedPackage, from []string, skip func(path string) bool) []string {
	paths := map[string]bool{}
	queue := slices.Clone(from)
	for seen := map[string]bool{}; len(queue) > 0; {
		id := queue[0]
		queue = queue[1:]
		if seen[id] {
			continue
		}
		seen[id] = true
		path, _, _ := strings.Cut(id, " ")
		if skip != nil && skip(path) {
			continue
		}
		paths[path] = true
		queue = append(queue, byID[id].Imports...)
	}
	return slices.Sorted(maps.Keys(paths))
}

// reachEntries returns what each of sets reaches, in order, and those
// results merged. The exported API's importer chooses whether it runs in
// FIPS 140-3 mode, so from it a fips140.Enabled() guard's skipped code is
// reachable.
func reachEntries(sets []entrySet, g *reach.Graph) (reach.Result, []reach.Result) {
	parts := make([]reach.Result, len(sets))
	for i, s := range sets {
		if s.kind == policy.EntryExported {
			parts[i] = g.ReachOpen(s.roots)
		} else {
			parts[i] = g.Reach(s.roots)
		}
	}
	if len(parts) == 0 {
		return g.Reach(nil), nil
	}
	return reach.Merge(parts...), parts
}

// reachDependencies records whether the entry points reach each of a
// dependency's uses, and a path to each that reports list by position: a
// finding, or a use whose class is in fail_on. res is parts merged, and
// parts are what each of sets reaches. A reachable or guarded use records
// the kinds of entry point that reach it so.
func reachDependencies(uses []policy.Use, res reach.Result, sets []entrySet, parts []reach.Result, failOn []string) {
	for i := range uses {
		u := &uses[i]
		u.Reach = res.State(u.Caller)
		if u.Reach == policy.ReachYes {
			u.Evidence = append(u.Evidence, policy.EvidenceReachable)
		}
		if u.Reach == policy.ReachYes || u.Reach == policy.ReachGuarded {
			for j, s := range sets {
				if parts[j].State(u.Caller) == u.Reach {
					u.EntryPoints = append(u.EntryPoints, s.kind)
				}
			}
		}
		// A guarded use's path names its guard.
		if u.Reach == policy.ReachGuarded || u.Reach != policy.ReachNo && (isFinding(u.Class) || slices.Contains(failOn, u.Class)) {
			u.Path = res.Path(u.Caller)
		}
	}
}

// throughImplementations sets Through on each of uses, a dependency's, that
// the entry points reach only through a package that an implementation
// rule covers, such as github.com/ProtonMail/go-crypto: replacing or
// guarding that package removes the use. Through names the
// implementation's use for the rule that implementationUses kept first
// among the unwaived ones that are reachable or unproven and in fail_on,
// so it fails for every use marked through it. A use is marked when it's
// unwaived, reachable or unproven, and in fail_on. A search from sets
// without the implementation's code, and without the initialization of
// the packages only it links, shows what only that code reaches.
//
// A use reachable only through two implementations is marked with an
// outer one, whose own use isn't through another. An implementation whose
// use is through another marks nothing, so no two uses fail only through
// each other.
func throughImplementations(uses, candidates []policy.Use, sets []entrySet, listing []listedPackage, g *reach.Graph, failOn []string) {
	runs := func(u policy.Use) bool {
		return (u.Reach == policy.ReachYes || u.Reach == policy.ReachUnproven) && slices.Contains(failOn, u.Class)
	}
	// An implementation's use stands for all of its code that
	// implementationUses could pick, so it's through another only when
	// all of that is.
	code := map[[2]string][]policy.Use{}
	for _, c := range candidates {
		k := [2]string{c.Module, c.Rule}
		code[k] = append(code[k], c)
	}
	type module struct {
		prefixes []string
		use      int
	}
	var mods []module
	seen := map[string]bool{}
	for i, u := range uses {
		r, ok := policy.ImplementationRule(u.Package)
		// A waiver of the implementation's use covers what its blocks
		// match, which needn't be the code a marked use is reached
		// through, so a waived use marks nothing.
		if !ok || r.ID != u.Rule || !runs(u) || u.Waived != nil || seen[r.ID] {
			continue
		}
		seen[r.ID] = true
		// A rule for a path prefix covers the package at its root too.
		prefixes := []string{r.Package + "."}
		if root, ok := strings.CutSuffix(r.Package, "/"); ok {
			prefixes = []string{root + ".", r.Package}
		}
		mods = append(mods, module{prefixes: prefixes, use: i})
	}
	byID := map[string]listedPackage{}
	for _, p := range listing {
		byID[p.ImportPath] = p
	}
	// only[i] are the modules, by index in mods, that every path to
	// uses[i] goes through. A use whose shortest path, which a use that
	// runs and is in fail_on has, neither goes through an implementation
	// nor starts at an initialization only it links is reachable without
	// it, so only the others need a search.
	only := make([][]int, len(uses))
	for m, mod := range mods {
		without := withoutLinks(sets, byID, func(path string) bool { return reach.Under(path+".", mod.prefixes) })
		// A path from an initialization that only the implementation
		// links has no step in its code.
		dropped := map[string]bool{}
		for i, s := range sets {
			kept := map[string]bool{}
			for _, root := range without[i].roots {
				kept[root] = true
			}
			for _, root := range s.roots {
				if !kept[root] {
					dropped[root] = true
				}
			}
		}
		var through []int
		for i, u := range uses {
			if !runs(u) || reach.Under(u.Caller, mod.prefixes) || len(u.Path) == 0 {
				continue
			}
			if dropped[u.Path[0].Name] || slices.ContainsFunc(u.Path, func(st policy.Step) bool { return reach.Under(st.Name, mod.prefixes) }) {
				through = append(through, i)
			}
		}
		if len(through) == 0 {
			continue
		}
		res, _ := reachEntries(without, g.Without(mod.prefixes...))
		gone := func(caller string) bool {
			s := res.State(caller)
			return s != policy.ReachYes && s != policy.ReachUnproven
		}
		for _, i := range through {
			u := uses[i]
			if r, ok := policy.ImplementationRule(u.Package); ok && r.ID == u.Rule {
				// An initialization that calls nothing isn't code
				// implementationUses picks.
				if !slices.ContainsFunc(code[[2]string{u.Module, u.Rule}], func(c policy.Use) bool {
					return (c.Caller != reach.InitID(c.Package) || res.Runs(c.Caller)) && !gone(c.Caller)
				}) {
					only[i] = append(only[i], m)
				}
				continue
			}
			if gone(u.Caller) {
				only[i] = append(only[i], m)
			}
		}
	}
	for i := range uses {
		u := &uses[i]
		if u.Waived != nil {
			continue
		}
		m := slices.IndexFunc(only[i], func(m int) bool { return len(only[mods[m].use]) == 0 })
		if m < 0 {
			continue
		}
		p := uses[mods[only[i][m]].use]
		u.Through = &policy.Through{Rule: p.Rule, Module: p.Module, Function: p.Function, File: p.File, Line: p.Line}
	}
}

// isFinding reports whether class is one of a finding: not approved or
// unassessed, which reports count rather than list unless the policy fails
// on them.
// guardScanned marks each of uses, the scanned packages', that only code a
// fips140.Enabled() guard skips reaches as guarded, with its path, which
// names the guard, and the kinds of entry point that reach it, as
// reachDependencies does for a dependency's. Any other use there counts
// whether or not an entry point reaches it, so it gets no reach state.
func guardScanned(uses []policy.Use, res reach.Result, sets []entrySet, parts []reach.Result) {
	for i := range uses {
		u := &uses[i]
		if res.State(u.Caller) != policy.ReachGuarded {
			continue
		}
		u.Reach, u.Path = policy.ReachGuarded, res.Path(u.Caller)
		for j, s := range sets {
			if parts[j].State(u.Caller) == policy.ReachGuarded {
				u.EntryPoints = append(u.EntryPoints, s.kind)
			}
		}
	}
}

// attribute sets the Feature of each of uses whose class is a finding or
// is in failOn. scanned says the uses are the scanned packages', each of
// which is its own feature. A dependency's comes from its path: its last
// step in a package that owned names, the owner's, or with none there, its
// first step. known holds every package's import path, to tell which
// package a step's name is in.
func attribute(uses []policy.Use, scanned bool, known, owned map[string]bool, failOn []string) {
	for i := range uses {
		u := &uses[i]
		if !isFinding(u.Class) && !slices.Contains(failOn, u.Class) {
			continue
		}
		if scanned {
			u.Feature = &policy.Feature{Package: u.Package, Name: u.Caller}
			continue
		}
		if len(u.Path) == 0 {
			continue
		}
		u.Feature = &policy.Feature{Package: stepPackage(u.Path[0].Name, known), Name: u.Path[0].Name, Dependency: true}
		for _, st := range slices.Backward(u.Path) {
			if pkg := stepPackage(st.Name, known); owned[pkg] {
				u.Feature = &policy.Feature{Package: pkg, Name: st.Name}
				break
			}
		}
	}
}

// stepPackage returns the import path in known of the package that holds
// name, a path step's: the longest that name starts with, followed by a
// dot, once any method receiver's parentheses and type arguments are
// trimmed. It's "" when there's none, as for the standard library's.
func stepPackage(name string, known map[string]bool) string {
	name = strings.TrimLeft(name, "(*")
	name, _, _ = strings.Cut(name, "[")
	for i := len(name) - 1; i > 0; i-- {
		if name[i] == '.' && known[name[:i]] {
			return name[:i]
		}
	}
	return ""
}

func isFinding(class string) bool {
	return class != policy.ClassApproved && class != policy.ClassUnassessed
}
