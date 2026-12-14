// Package reach decides which functions a program's entry points can reach.
// It summarizes each package's source as it's loaded: the functions each
// function refers to, and the named types its expressions have. A type makes
// its methods reachable, and those of every type it contains, because once a
// value is in an interface, reflection or a type switch outside the scanned
// source can call any of them (docs/design/initial.md, Reachability).
//
// The summaries need no function bodies from the standard library, which
// can call into other code only through values that code gave it. So a
// package's syntax can be freed once it's summarized, and the graph for a
// large program stays small.
package reach

import (
	"fmt"
	"go/ast"
	"go/token"
	"go/types"
	"path/filepath"
	"slices"
	"strings"

	"github.com/YakDriver/fipsy/internal/policy"
	"golang.org/x/tools/go/packages"
)

// Node kinds.
const (
	KindFunction = "function"
	KindType     = "type"
	KindVariable = "variable"
)

// Edge kinds: how a path reaches a node from the one before it.
const (
	EdgeCalls    = "calls"
	EdgeRefers   = "refers to"
	EdgeUsesType = "uses type"
	EdgeMethod   = "has method"
	EdgeContains = "contains"
	EdgeRoot     = "entry point"
)

type edge struct {
	to   int
	kind edgeKind
}

// edgeKind indexes edgeKinds.
type edgeKind uint8

const (
	calls edgeKind = iota
	refers
	usesType
	method
	contains
	root
)

var edgeKinds = [...]string{calls: EdgeCalls, refers: EdgeRefers, usesType: EdgeUsesType, method: EdgeMethod, contains: EdgeContains, root: EdgeRoot}

// Graph holds summaries of packages. The zero value is empty and ready.
type Graph struct {
	ids   map[string]int
	names []string
	kinds []string
	out   [][]edge
	// body marks the functions whose source was summarized.
	body []bool
	// typed marks the type nodes whose methods and contents are recorded.
	typed map[int]bool
	// unproven are functions code fipsy can't follow can call.
	unproven []int
	// tests are the test functions the go command's generated test main
	// calls, in the _test.go files added.
	tests []string
}

// node returns the node for name, a function, type, or variable by kind.
// Functions are keyed by name alone, so callers can look them up.
func (g *Graph) node(name, kind string) int {
	if g.ids == nil {
		g.ids, g.typed = map[string]int{}, map[int]bool{}
	}
	key := name
	if kind != KindFunction {
		key = kind + " " + name
	}
	if id, ok := g.ids[key]; ok {
		return id
	}
	id := int(len(g.names))
	g.ids[key] = id
	g.names = append(g.names, name)
	g.kinds = append(g.kinds, kind)
	g.out = append(g.out, nil)
	g.body = append(g.body, false)
	return id
}

func (g *Graph) link(from, to int, kind edgeKind) {
	e := edge{to, kind}
	if !slices.Contains(g.out[from], e) {
		g.out[from] = append(g.out[from], e)
	}
}

// FuncID names a function as reach and fipsy's reports do: its origin's full
// name, such as "crypto/md5.Sum" or "(*example.com/p.T).M".
func FuncID(fn *types.Func) string {
	return fn.Origin().FullName()
}

// InitID names the package initialization of the package at path: its init
// functions and package-level variable initializers, which run together.
func InitID(path string) string {
	return path + ".init"
}

// Add summarizes p, which needs syntax and type information. Adding a
// package twice, such as a package and its test variant, merges the two.
func (g *Graph) Add(p *packages.Package) {
	init := g.node(InitID(p.PkgPath), KindFunction)
	g.body[init] = true
	w := summarizer{g: g, info: p.TypesInfo, fset: p.Fset, pkg: p.PkgPath}
	for _, f := range p.Syntax {
		g.directives(p, f)
		test := strings.HasSuffix(p.Fset.File(f.FileStart).Name(), "_test.go")
		for _, d := range f.Decls {
			switch d := d.(type) {
			case *ast.FuncDecl:
				from := init
				if d.Name.Name != "init" || d.Recv != nil {
					fn, ok := w.info.Defs[d.Name].(*types.Func)
					if !ok {
						continue
					}
					from = g.node(FuncID(fn), KindFunction)
					if test && d.Recv == nil && isTestFunc(d.Name.Name) {
						g.tests = append(g.tests, FuncID(fn))
					}
				}
				g.body[from] = true
				if d.Body != nil {
					w.walk(from, d.Body)
				}
			case *ast.GenDecl:
				for _, s := range d.Specs {
					if v, ok := s.(*ast.ValueSpec); ok {
						w.valueSpec(init, v)
					}
				}
			}
		}
	}
}

// LitID names the function literal at pos in the package at path, by its
// position: "example.com/p.func@f.go:12:9". fset gives pos's file, line, and
// column, without //line adjustments.
func LitID(fset *token.FileSet, path string, pos token.Pos) string {
	p := fset.PositionFor(pos, false)
	return fmt.Sprintf("%s.func@%s:%d:%d", path, filepath.Base(p.Filename), p.Line, p.Column)
}

// summarizer records one package's summaries in a graph.
type summarizer struct {
	g    *Graph
	info *types.Info
	fset *token.FileSet
	pkg  string
}

// valueSpec records what a package-level variable's initializer refers to.
// A call in it runs during initialization, so with one, everything the
// initializer refers to is reachable from init: the call could use any of
// it. Without one, only the variable holds what it refers to, so that's
// reachable from code that refers to the variable. That keeps a table of
// functions, such as a map of cipher constructors, from making them all
// reachable when nothing reads the table.
func (w summarizer) valueSpec(init int, v *ast.ValueSpec) {
	for i, e := range v.Values {
		from := init
		if !w.hasCall(e) {
			var vars []int
			for j, name := range v.Names {
				if name.Name == "_" || len(v.Values) == len(v.Names) && j != i {
					continue
				}
				if obj, ok := w.info.Defs[name].(*types.Var); ok {
					vars = append(vars, w.g.node(varID(obj), KindVariable))
				}
			}
			if len(vars) == 0 {
				continue
			}
			from = vars[0]
			for _, other := range vars[1:] {
				w.g.link(other, from, refers)
			}
		}
		w.walk(from, e)
	}
}

// hasCall reports whether e calls a function, other than a conversion or a
// builtin. A function literal's body runs only when something calls it.
func (w summarizer) hasCall(e ast.Expr) bool {
	found := false
	ast.Inspect(e, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.FuncLit:
			return false
		case *ast.CallExpr:
			if tv, ok := w.info.Types[n.Fun]; ok && (tv.IsType() || tv.IsBuiltin()) {
				return true
			}
			found = true
		}
		return !found
	})
	return found
}

// storedVar returns the package-level variable that an assignment to lhs
// stores into, as in v = x, v[k] = x, or v.f = x, or nil.
func (w summarizer) storedVar(lhs ast.Expr) (*ast.Ident, *types.Var) {
	for {
		switch e := ast.Unparen(lhs).(type) {
		case *ast.Ident:
			if v, ok := w.info.Uses[e].(*types.Var); ok && isPackageVar(v) {
				return e, v
			}
			return nil, nil
		case *ast.IndexExpr:
			lhs = e.X
		case *ast.SelectorExpr:
			if sel, ok := w.info.Selections[e]; !ok || sel.Kind() != types.FieldVal {
				return w.storedVar(e.Sel)
			}
			lhs = e.X
		default:
			return nil, nil
		}
	}
}

func varID(v *types.Var) string {
	return v.Pkg().Path() + "." + v.Name()
}

// isPackageVar reports whether v is a package-level variable.
func isPackageVar(v *types.Var) bool {
	return v.Pkg() != nil && v.Parent() == v.Pkg().Scope()
}

// isTestFunc reports whether a function in a _test.go file is one the
// generated test main can call (go help testfunc).
func isTestFunc(name string) bool {
	return name == "TestMain" || slices.ContainsFunc([]string{"Test", "Benchmark", "Fuzz", "Example"}, func(prefix string) bool {
		return strings.HasPrefix(name, prefix)
	})
}

// TestRoots returns the test functions in the _test.go files added, which a
// test binary's generated main calls.
func (g *Graph) TestRoots() []string {
	return slices.Clone(g.tests)
}

// walk records what the code in n refers to, from the node from. A function
// literal is a node of its own, which from refers to, or calls when the
// literal is called where it's written. An assignment of a value with no
// call in it to a package-level variable, or into one, as in v[k] = x,
// records the value's references from the variable instead: only code that
// reads the variable can use them.
func (w summarizer) walk(from int, n ast.Node) {
	g, info := w.g, w.info
	called := map[ast.Node]bool{}
	seen := map[types.Type]bool{}
	ast.Inspect(n, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.CallExpr:
			switch fun := ast.Unparen(n.Fun).(type) {
			case *ast.Ident:
				called[fun] = true
			case *ast.SelectorExpr:
				called[fun.Sel] = true
			case *ast.FuncLit:
				called[fun] = true
			case *ast.IndexExpr:
				if id := calledIdent(fun.X); id != nil {
					called[id] = true
				}
			case *ast.IndexListExpr:
				if id := calledIdent(fun.X); id != nil {
					called[id] = true
				}
			}
		case *ast.FuncLit:
			lit := g.node(LitID(w.fset, w.pkg, n.Pos()), KindFunction)
			g.body[lit] = true
			kind := refers
			if called[n] {
				kind = calls
			}
			g.link(from, lit, kind)
			w.mention(from, info.Types[n].Type, seen)
			w.walk(lit, n.Body)
			return false
		case *ast.AssignStmt:
			if n.Tok != token.ASSIGN || len(n.Lhs) != len(n.Rhs) {
				break
			}
			for i, lhs := range n.Lhs {
				id, v := w.storedVar(lhs)
				if v == nil || w.hasCall(n.Rhs[i]) {
					w.walk(from, lhs)
					w.walk(from, n.Rhs[i])
					continue
				}
				// The variable is written, not read, but an index in lhs
				// is evaluated here.
				w.walkExcept(from, lhs, id)
				w.walk(g.node(varID(v), KindVariable), n.Rhs[i])
			}
			return false
		case *ast.Ident:
			if fn, ok := info.Uses[n].(*types.Func); ok && fn.Pkg() != nil && !isAbstract(fn) {
				kind := refers
				if called[n] {
					kind = calls
				}
				g.link(from, g.node(FuncID(fn), KindFunction), kind)
			}
			if v, ok := info.Uses[n].(*types.Var); ok && isPackageVar(v) {
				g.link(from, g.node(varID(v), KindVariable), refers)
			}
			if inst, ok := info.Instances[n]; ok {
				for t := range inst.TypeArgs.Types() {
					w.mention(from, t, seen)
				}
			}
		}
		if e, ok := n.(ast.Expr); ok {
			if tv, ok := info.Types[e]; ok {
				w.mention(from, tv.Type, seen)
			}
		}
		return true
	})
}

// walkExcept walks lhs, an assignment's left side, from from, except the
// identifier skip, which the assignment writes.
func (w summarizer) walkExcept(from int, lhs ast.Expr, skip *ast.Ident) {
	switch e := ast.Unparen(lhs).(type) {
	case *ast.IndexExpr:
		w.walkExcept(from, e.X, skip)
		w.walk(from, e.Index)
	case *ast.SelectorExpr:
		w.walkExcept(from, e.X, skip)
	case *ast.Ident:
		if e != skip {
			w.walk(from, e)
		}
	default:
		w.walk(from, e)
	}
}

func calledIdent(e ast.Expr) *ast.Ident {
	switch e := ast.Unparen(e).(type) {
	case *ast.Ident:
		return e
	case *ast.SelectorExpr:
		return e.Sel
	}
	return nil
}

// isAbstract reports whether fn is an interface method, which has no body:
// the value's type decides what runs, and the type's methods are reachable
// once code uses the type.
func isAbstract(fn *types.Func) bool {
	recv := fn.Signature().Recv()
	return recv != nil && types.IsInterface(recv.Type())
}

// mention records that from uses values of type t, and so every named type
// t is made of. seen holds the types from already mentions.
func (w summarizer) mention(from int, t types.Type, seen map[types.Type]bool) {
	w.g.named(t, seen, func(n *types.Named) {
		w.g.link(from, w.g.typeNode(n), usesType)
	})
}

// named calls f for each named type that t is or is made of, without
// looking inside a named type: its own node records what it contains.
func (g *Graph) named(t types.Type, seen map[types.Type]bool, f func(*types.Named)) {
	if t == nil || seen[t] {
		return
	}
	seen[t] = true
	switch t := t.(type) {
	case *types.Alias:
		g.named(types.Unalias(t), seen, f)
	case *types.Named:
		f(t)
		for a := range t.TypeArgs().Types() {
			g.named(a, seen, f)
		}
	case *types.Pointer:
		g.named(t.Elem(), seen, f)
	case *types.Slice:
		g.named(t.Elem(), seen, f)
	case *types.Array:
		g.named(t.Elem(), seen, f)
	case *types.Chan:
		g.named(t.Elem(), seen, f)
	case *types.Map:
		g.named(t.Key(), seen, f)
		g.named(t.Elem(), seen, f)
	case *types.Struct:
		for v := range t.Fields() {
			g.named(v.Type(), seen, f)
		}
	case *types.Signature:
		g.named(t.Params(), seen, f)
		g.named(t.Results(), seen, f)
	case *types.Tuple:
		for v := range t.Variables() {
			g.named(v.Type(), seen, f)
		}
	}
}

// typeNode returns the node of n's origin, recording the first time its
// methods, for n and *n, and the named types it contains, including those in
// its methods' signatures.
func (g *Graph) typeNode(n *types.Named) int {
	n = n.Origin()
	obj := n.Obj()
	name := obj.Name()
	if obj.Pkg() != nil {
		name = obj.Pkg().Path() + "." + name
	}
	id := g.node(name, KindType)
	if g.typed[id] {
		return id
	}
	g.typed[id] = true
	if types.IsInterface(n) {
		return id
	}
	seen := map[types.Type]bool{}
	contains := func(c *types.Named) {
		if c.Origin() != n {
			g.link(id, g.typeNode(c), contains)
		}
	}
	for _, t := range []types.Type{n, types.NewPointer(n)} {
		ms := types.NewMethodSet(t)
		for sel := range ms.Methods() {
			fn, ok := sel.Obj().(*types.Func)
			if !ok || fn.Pkg() == nil || isAbstract(fn) {
				continue
			}
			g.link(id, g.node(FuncID(fn), KindFunction), method)
			g.named(fn.Signature(), seen, contains)
		}
	}
	g.named(n.Underlying(), seen, contains)
	return id
}

// directives records the functions in f that code fipsy can't follow can
// call: a //go:linkname target, in either direction, and a cgo //export.
// A linkname that pulls another package's function into a body-less
// declaration also refers to that function.
func (g *Graph) directives(p *packages.Package, f *ast.File) {
	for _, cg := range f.Comments {
		for _, c := range cg.List {
			if name, ok := strings.CutPrefix(c.Text, "//export "); ok {
				g.unproven = append(g.unproven, g.node(p.PkgPath+"."+strings.TrimSpace(name), KindFunction))
				continue
			}
			rest, ok := strings.CutPrefix(c.Text, "//go:linkname ")
			if !ok {
				continue
			}
			fields := strings.Fields(rest)
			if len(fields) == 0 {
				continue
			}
			local := g.node(p.PkgPath+"."+fields[0], KindFunction)
			g.unproven = append(g.unproven, local)
			if len(fields) > 1 {
				remote := g.node(linknameID(fields[1]), KindFunction)
				g.unproven = append(g.unproven, remote)
				g.link(local, remote, refers)
			}
		}
	}
}

// linknameID converts a linker symbol name, such as "example.com/p.F" or
// "example.com/p.(*T).M", to a FuncID.
func linknameID(sym string) string {
	slash := strings.LastIndex(sym, "/") + 1
	dot := strings.Index(sym[slash:], ".")
	if dot < 0 {
		return sym
	}
	pkg, rest := sym[:slash+dot], sym[slash+dot+1:]
	if r, ok := strings.CutPrefix(rest, "(*"); ok {
		return "(*" + pkg + "." + r
	}
	if t, m, ok := strings.Cut(rest, "."); ok {
		return "(" + pkg + "." + t + ")." + m
	}
	return pkg + "." + rest
}

// Result is what the entry points reach.
type Result struct {
	g      *Graph
	state  []uint8
	parent []int
	via    []edgeKind
}

const (
	stateNone uint8 = iota
	stateReachable
	stateUnproven
)

// Reach finds what roots reach, by FuncID or InitID. A root with no summary,
// such as the init of a package with no initialization, is skipped. Then
// it marks what the functions that only code fipsy can't follow can call
// reach, unless the roots reach them already.
func (g *Graph) Reach(roots []string) Result {
	n := len(g.names)
	r := Result{g: g, state: make([]uint8, n), parent: make([]int, n), via: make([]edgeKind, n)}
	var queue []int
	start := func(ids []int, state uint8) {
		for _, id := range ids {
			if r.state[id] == stateNone {
				r.state[id], r.via[id] = state, root
				queue = append(queue, id)
			}
		}
		for len(queue) > 0 {
			id := queue[0]
			queue = queue[1:]
			for _, e := range g.out[id] {
				if r.state[e.to] == stateNone {
					r.state[e.to], r.parent[e.to], r.via[e.to] = state, id, e.kind
					queue = append(queue, e.to)
				}
			}
		}
	}
	var ids []int
	for _, name := range roots {
		if id, ok := g.ids[name]; ok {
			ids = append(ids, id)
		}
	}
	start(ids, stateReachable)
	start(g.unproven, stateUnproven)
	return r
}

// State returns whether the entry points reach fn, a FuncID or InitID:
// policy.ReachYes, ReachNo, or ReachUnproven. A function reached only from
// one that code fipsy can't follow calls is unproven, and so is one whose
// source wasn't summarized, since fipsy can't tell what calls it.
func (r Result) State(fn string) string {
	id, ok := r.g.ids[fn]
	switch {
	case !ok || !r.g.body[id]:
		return policy.ReachUnproven
	case r.state[id] == stateNone:
		return policy.ReachNo
	case r.state[id] == stateUnproven:
		return policy.ReachUnproven
	}
	return policy.ReachYes
}

// Path returns a shortest path to fn from an entry point, or from a
// function only code fipsy can't follow calls, or nil if neither reaches it.
func (r Result) Path(fn string) []policy.Step {
	id, ok := r.g.ids[fn]
	if !ok || r.state[id] == stateNone {
		return nil
	}
	var steps []policy.Step
	for {
		steps = append(steps, policy.Step{Name: r.g.names[id], Kind: r.g.kinds[id], Edge: edgeKinds[r.via[id]]})
		if r.via[id] == root {
			break
		}
		id = r.parent[id]
	}
	slices.Reverse(steps)
	return steps
}
