package main

import (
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

// dependencyUses runs the analyzer, with acfg, on the packages at paths, a
// batch at a time, and adds them to g. Each use's file is relative to its
// module, as path@version/file, so the report doesn't depend on where the
// module cache is.
func dependencyUses(dir string, env goEnvOverrides, paths, buildFlags []string, acfg analyzer.Config, g *reach.Graph) (sourceResult, error) {
	acfg.IncludeTests = false
	cfg, _, err := packagesConfig(dir, env, buildFlags, false)
	if err != nil {
		return sourceResult{}, err
	}
	out := sourceResult{uses: []policy.Use{}, waivers: []policy.WaiverFinding{}, matched: map[string]bool{}}
	mods := map[string]bool{}
	for batch := range slices.Chunk(paths, depBatch) {
		roots, err := analyze(cfg, batch, acfg, g)
		if err != nil {
			return sourceResult{}, err
		}
		for _, act := range roots {
			m := act.Package.Module
			res := act.Result.(analyzer.Result)
			// The call into an implementation is the use, so its own
			// references would repeat it.
			if policy.Implements(act.Package.PkgPath) {
				res.Uses = nil
			}
			for _, u := range res.Uses {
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
			mods[moduleID(m)] = true
		}
	}
	out.packages, out.modules = paths, slices.Sorted(maps.Keys(mods))
	return out, nil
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
