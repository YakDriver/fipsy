package main

import (
	"cmp"
	"fmt"
	"go/ast"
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
// the patterns didn't match and that aren't in the standard library,
// sorted. A test variant, "path [path.test]", is skipped: its package's
// source is the same.
func dependencyPaths(listing []listedPackage, scanned []string) []string {
	paths := map[string]bool{}
	for _, p := range listing {
		if p.DepOnly && p.Module != nil && !strings.Contains(p.ImportPath, " ") && !slices.Contains(scanned, p.ImportPath) {
			paths[p.ImportPath] = true
		}
	}
	return slices.Sorted(maps.Keys(paths))
}

// dependencyResult is what dependencyUses finds.
type dependencyResult struct {
	sourceResult
	// impls are a use for each function of each package that implements
	// cryptography outside the module, of which implementationUses keeps
	// one per module and rule.
	impls []policy.Use
}

// dependencyUses runs the analyzer, with acfg, on the packages at paths, a
// batch at a time, and adds them to g. Each use's file is relative to its
// module, as path@version/file, so the report doesn't depend on where the
// module cache is. A dependency's //fipsy:waive comments don't apply.
//
// The analyzer doesn't run on a package that implements cryptography
// outside the module, such as github.com/cloudflare/circl/sign/ed448: its
// references to its own functions would repeat one use many times. Instead,
// each of its functions is a candidate use.
func dependencyUses(dir string, env goEnvOverrides, paths, buildFlags []string, acfg analyzer.Config, g *reach.Graph) (dependencyResult, error) {
	acfg.IncludeTests, acfg.IgnoreComments = false, true
	cfg, _, err := packagesConfig(dir, env, buildFlags, false)
	if err != nil {
		return dependencyResult{}, err
	}
	out := dependencyResult{uses: []policy.Use{}, waivers: []policy.WaiverFinding{}, matched: map[string]bool{}}
	mods := map[string]bool{}
	implements := func(p *packages.Package) bool { return policy.Implements(p.PkgPath) }
	for batch := range slices.Chunk(paths, depBatch) {
		roots, pkgs, owners, err := analyze(cfg, batch, acfg, g, implements)
		if err != nil {
			return dependencyResult{}, err
		}
		for _, act := range roots {
			m := act.Package.Module
			res := act.Result.(analyzer.Result)
			for _, u := range res.Uses {
				u.Caller = owners[reach.Pos{File: u.File, Line: u.Line, Column: u.Column}]
				u.Module, u.File = moduleID(m), moduleFile(m, u.File)
				out.uses = append(out.uses, u)
			}
			for _, w := range res.Waivers {
				w.File = moduleFile(m, w.File)
				out.waivers = append(out.waivers, w)
			}
			for _, name := range res.Matched {
				out.matched[name] = true
			}
		}
		for _, p := range pkgs {
			mods[moduleID(p.Module)] = true
			if implements(p) {
				out.impls = append(out.impls, implementationCandidates(p, acfg.Module)...)
			}
		}
	}
	out.packages, out.modules = paths, slices.Sorted(maps.Keys(mods))
	return out, nil
}

// implementationCandidates returns a use for each function declared in p, a
// package that implements cryptography outside the module, with the rule
// that classifies it for module version v.
func implementationCandidates(p *packages.Package, v string) []policy.Use {
	r, ok := policy.ImplementationRule(p.PkgPath)
	if !ok {
		return nil
	}
	if r, ok = r.ForModule(v); !ok {
		return nil
	}
	var out []policy.Use
	for _, f := range p.Syntax {
		for _, d := range f.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Recv == nil && fd.Name.Name == "init" {
				continue
			}
			fn, ok := p.TypesInfo.Defs[fd.Name].(*types.Func)
			if !ok {
				continue
			}
			pos := p.Fset.Position(fd.Name.Pos())
			out = append(out, policy.Use{
				Rule: r.ID, Class: r.Class, Function: reach.FuncID(fn), Caller: reach.FuncID(fn),
				Package: p.PkgPath, Module: moduleID(p.Module), File: moduleFile(p.Module, pos.Filename), Line: pos.Line, Column: pos.Column,
				Message: r.Reason + ". fipsy reports the rule once for the module, at its function nearest an entry point: a program can call this code through an interface, such as crypto.Signer, without naming it.",
				Source:  r.Source, Evidence: []string{},
			})
		}
	}
	return out
}

// implementationUses returns, for each module and rule in candidates, the use
// at the function nearest an entry point: a reachable one if any, else an
// unproven one, else the first by name, which is unreachable. A path from
// outside the module explains more than one from the module's own package
// initialization, so it wins over a shorter one. Ties go to the function's
// name. One rule covers a module such as github.com/cloudflare/circl, so
// it's one use, and each package of golang.org/x/crypto with its own
// algorithm is one.
func implementationUses(candidates []policy.Use, res reach.Result) []policy.Use {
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
		}
		return 3, 0
	}
	best := map[[2]string]policy.Use{}
	for _, u := range candidates {
		k := [2]string{u.Module, u.Rule}
		b, ok := best[k]
		if !ok {
			best[k] = u
			continue
		}
		us, ud := rank(u)
		bs, bd := rank(b)
		if cmp.Or(cmp.Compare(us, bs), cmp.Compare(ud, bd), strings.Compare(u.Function, b.Function)) < 0 {
			best[k] = u
		}
	}
	out := slices.Collect(maps.Values(best))
	slices.SortFunc(out, func(a, b policy.Use) int {
		return cmp.Or(strings.Compare(a.Module, b.Module), strings.Compare(a.Rule, b.Rule))
	})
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
				})
				continue
			}
			if u.Waived == nil {
				u.Waived = &policy.Waived{
					Name: b.Name, Category: b.Category, Reason: b.Reason, Owner: b.Owner, Expires: b.Expires,
					File: b.File, Line: b.Line,
				}
			}
		}
	}
	return out, matched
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

// entryPoints returns the functions a program starts from: main in each of
// mains, and the initialization of every package a main links. With tests,
// it's also each test binary's test functions and the packages it links.
func entryPoints(listing, mains []listedPackage, includeTests bool, g *reach.Graph) []string {
	byID := map[string]listedPackage{}
	var queue []string
	for _, p := range listing {
		byID[p.ImportPath] = p
		if includeTests && p.Name == "main" && strings.HasSuffix(p.ImportPath, ".test") {
			queue = append(queue, p.ImportPath)
		}
	}
	var roots []string
	for _, m := range mains {
		roots = append(roots, m.ImportPath+".main")
		queue = append(queue, m.ImportPath)
	}
	inits := map[string]bool{}
	for seen := map[string]bool{}; len(queue) > 0; {
		id := queue[0]
		queue = queue[1:]
		if seen[id] {
			continue
		}
		seen[id] = true
		path, _, _ := strings.Cut(id, " ")
		inits[reach.InitID(path)] = true
		queue = append(queue, byID[id].Imports...)
	}
	roots = append(roots, slices.Sorted(maps.Keys(inits))...)
	if includeTests {
		roots = append(roots, g.TestRoots()...)
	}
	return roots
}

// reachDependencies records whether the entry points reach each of a
// dependency's uses, and a path to each that may fail the scan.
func reachDependencies(uses []policy.Use, res reach.Result, failOn []string) {
	for i := range uses {
		u := &uses[i]
		u.Reach = res.State(u.Caller)
		if u.Reach == policy.ReachYes {
			u.Evidence = append(u.Evidence, policy.EvidenceReachable)
		}
		if u.Reach != policy.ReachNo && slices.Contains(failOn, u.Class) {
			u.Path = res.Path(u.Caller)
		}
	}
}
