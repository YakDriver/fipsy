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
	"cmp"
	"fmt"
	"go/ast"
	"go/doc"
	"go/token"
	"go/types"
	"iter"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/YakDriver/fipsy/internal/policy"
	"golang.org/x/tools/go/packages"
)

// Node kinds.
const (
	KindFunction = "function"
	KindType     = "type"
	KindVariable = "variable"
	// KindBranch is code that a fips140.Enabled() guard skips in FIPS
	// 140-3 mode, named for the guard's position.
	KindBranch = "branch"
)

// Edge kinds: how a path reaches a node from the one before it.
const (
	EdgeCalls    = "calls"
	EdgeRefers   = "refers to"
	EdgeUsesType = "uses type"
	EdgeMethod   = "has method"
	EdgeContains = "contains"
	EdgeAssembly = "may call from assembly"
	EdgeGuarded  = "runs only outside FIPS 140-3 mode"
	// EdgeHolds is from a variable to what a call stored in it returns,
	// when that's a function literal (Graph.Add).
	EdgeHolds = "holds what it returns"
	// EdgeReturns is from a function to its result node, which refers to
	// the function literals it returns.
	EdgeReturns = "returns"
	// EdgeRoot starts a path: at an entry point, or at code that only code
	// fipsy can't follow calls. An unproven path starts at the second, and
	// a guarded one at either. Report schema 1 gives both this edge.
	EdgeRoot = "entry point"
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
	assembly
	guarded
	root
	// storedCall is a call whose result a store puts in a variable, which
	// a holds edge from the variable gets instead of the caller.
	storedCall
	holds
)

var edgeKinds = [...]string{
	calls: EdgeCalls, refers: EdgeRefers, usesType: EdgeUsesType, method: EdgeMethod, contains: EdgeContains, assembly: EdgeAssembly,
	guarded: EdgeGuarded, root: EdgeRoot, storedCall: EdgeCalls, holds: EdgeHolds,
}

// Graph holds summaries of packages. The zero value is empty and ready.
type Graph struct {
	// FoldFIPS treats crypto/fips140.Enabled() as true: the program runs
	// in FIPS 140-3 mode. Code that a guard on it skips then has a node of
	// its own, which only a guarded edge reaches. Set it before Add.
	FoldFIPS bool
	// FileName names a file of package p as a path step gives it, such as
	// relative to a module. "" leaves the step without a position, and nil
	// keeps the file's path. Set it before Add.
	FileName func(p *packages.Package, file string) string

	ids   map[string]int
	names []string
	kinds []string
	// decl is where each function, function literal, package-level
	// variable, and guarded branch is declared, or zero. It's one entry
	// per node, so it's packed: files holds the file names it indexes.
	decl    []declPos
	files   []string
	fileIDs map[string]int32
	out     [][]edge
	// body marks the functions and variables whose source was summarized.
	body []bool
	// typed marks the type nodes whose methods and contents are recorded.
	typed map[int]bool
	// unproven are functions and variables code fipsy can't follow can
	// use.
	unproven []int
	// tests are the test functions the go command's generated test main
	// calls, in the _test.go files added.
	tests []string
	// runs marks the nodes whose own code makes a call, other than to a
	// builtin that changes nothing or a conversion.
	runs map[int]bool
	// shared marks the package-level variables whose storage code can
	// get without reading them (sharedVars).
	shared map[int]bool
	// without marks the nodes a search leaves out (Without).
	without []bool
	// results maps a function that returns a function literal to its
	// result node, which refers to the literals (Graph.Add), and resultOf
	// maps the result node back.
	results, resultOf map[int]int
}

// node returns the node for name. Functions and package-level variables
// share a package's namespace, so they're keyed by name alone, and callers
// can look up either. Types are keyed apart: a type declared in a function
// can have the name of a package-level function.
func (g *Graph) node(name, kind string) int {
	if g.ids == nil {
		g.ids, g.typed, g.runs, g.shared = map[string]int{}, map[int]bool{}, map[int]bool{}, map[int]bool{}
		g.results, g.resultOf = map[int]int{}, map[int]int{}
	}
	key := name
	if kind == KindType {
		key = "type " + name
	}
	if id, ok := g.ids[key]; ok {
		// A linkname names a symbol before fipsy knows its kind.
		if kind == KindVariable {
			g.kinds[id] = kind
		}
		return id
	}
	id := len(g.names)
	g.ids[key] = id
	g.names = append(g.names, name)
	g.kinds = append(g.kinds, kind)
	g.decl = append(g.decl, declPos{})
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

// Pos is a position in source, with //line adjustments, as a use reports it.
type Pos struct {
	File         string
	Line, Column int
}

// Owners maps the position of each reference to a function in a package's
// source to the node that holds the reference: a function, a function
// literal, a package's initialization, or a package-level variable. That
// node's state, from Result.State, is the reference's. When //line
// directives give references in two nodes one position, the owner is empty,
// and State reports it unproven.
type Owners map[Pos]string

// Add summarizes p, which needs syntax, type information, and its files.
// Adding a package twice, such as a package and its test variant, merges the
// two. It returns the owners of the package's references to functions.
func (g *Graph) Add(p *packages.Package) (Owners, error) {
	init := g.node(InitID(p.PkgPath), KindFunction)
	g.body[init] = true
	w := summarizer{g: g, info: p.TypesInfo, fset: p.Fset, pkg: p.PkgPath, owners: Owners{}, file: func(f string) string { return f }, callsFrom: -1}
	if g.FileName != nil {
		w.file = func(f string) string { return g.FileName(p, f) }
	}
	asm, err := asmSymbols(p)
	if err != nil {
		return nil, err
	}
	for _, f := range p.Syntax {
		g.directives(p, f)
	}
	g.Share(p)
	for _, f := range p.Syntax {
		test := strings.HasSuffix(p.Fset.File(f.FileStart).Name(), "_test.go")
		if test {
			g.tests = append(g.tests, testRoots(p, f)...)
		}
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
					w.declare(from, d.Name.Pos())
				}
				g.body[from] = true
				if d.Body != nil && w.hasCall(d.Body) {
					g.runs[from] = true
				}
				if d.Body == nil {
					// Implemented in assembly, which can call any
					// function it names.
					for _, sym := range asm {
						g.link(from, g.node(sym, KindFunction), assembly)
					}
					continue
				}
				w.guards, w.gotos = w.findGuards(d.Body), findGotos(d.Body)
				w.decl, w.returned = from, returnedLits(d)
				w.walk(from, d.Body)
				w.guards, w.gotos, w.returned = nil, nil, nil
			case *ast.GenDecl:
				for _, s := range d.Specs {
					if v, ok := s.(*ast.ValueSpec); ok {
						w.valueSpec(init, v)
					}
				}
			}
		}
	}
	return w.owners, nil
}

// asmSym matches a Go symbol an assembly file refers to, such as
// ·checksum(SB) or example.com∕p·F(SB): a package path with ∕ for /,
// then ·, then a name.
var asmSym = regexp.MustCompile(`([\p{L}\p{N}_.\-∕]*)·([\p{L}\p{N}_]+)(?:<[^>]*>)?\(SB\)`)

// asmSymbols returns the functions and variables that p's assembly files
// name, as FuncIDs. A symbol with no package path is p's.
func asmSymbols(p *packages.Package) ([]string, error) {
	seen := map[string]bool{}
	for _, name := range p.OtherFiles {
		if !strings.HasSuffix(name, ".s") {
			continue
		}
		src, err := os.ReadFile(name) //nolint:gosec // G304: a file of a loaded package, from go list.
		if err != nil {
			return nil, err
		}
		for _, m := range asmSym.FindAllStringSubmatch(string(src), -1) {
			pkg := strings.ReplaceAll(m[1], "∕", "/")
			if pkg == "" {
				pkg = p.PkgPath
			}
			seen[pkg+"."+m[2]] = true
		}
	}
	return slices.Sorted(maps.Keys(seen)), nil
}

// testRoots returns the functions in f, a _test.go file, that the go
// command's generated test main registers (cmd/go/internal/load/test.go):
// TestMain, and Test, Benchmark, and Fuzz functions whose name continues
// with anything but a lowercase letter, and examples with output.
func testRoots(p *packages.Package, f *ast.File) []string {
	runnable := map[string]bool{}
	for _, ex := range doc.Examples(f) {
		if ex.Output != "" || ex.EmptyOutput {
			runnable["Example"+ex.Name] = true
		}
	}
	var out []string
	for _, d := range f.Decls {
		fd, ok := d.(*ast.FuncDecl)
		if !ok || fd.Recv != nil {
			continue
		}
		name := fd.Name.Name
		if name != "TestMain" && !runnable[name] && !slices.ContainsFunc([]string{"Test", "Benchmark", "Fuzz"}, func(prefix string) bool {
			return isTestName(name, prefix)
		}) {
			continue
		}
		if fn, ok := p.TypesInfo.Defs[fd.Name].(*types.Func); ok {
			out = append(out, FuncID(fn))
		}
	}
	return out
}

// isTestName reports whether name is prefix followed by nothing or by a
// rune that isn't a lowercase letter, as go test requires.
func isTestName(name, prefix string) bool {
	rest, ok := strings.CutPrefix(name, prefix)
	if !ok {
		return false
	}
	if rest == "" {
		return true
	}
	r, _ := utf8.DecodeRuneInString(rest)
	return !unicode.IsLower(r)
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
	g      *Graph
	info   *types.Info
	fset   *token.FileSet
	pkg    string
	owners Owners
	// file names a file of the package for a path step (Graph.FileName).
	file func(string) string
	// guards are the function's local variables that hold
	// fips140.Enabled() and that nothing else sets.
	guards map[*types.Var]bool
	// gotos are the labels the function's goto statements name.
	gotos map[string]bool
	// skipped is set inside code that a guard skips in FIPS 140-3 mode,
	// where a store doesn't move to a variable's node: in FIPS 140-3 mode
	// it never happens.
	skipped bool
	// callsFrom, unless it's -1, is the node that the calls in a value a
	// store puts in a variable run from, where the store is made. The
	// rest of the value is the variable's.
	callsFrom int
	// stored, when it isn't nil, names the function a call in a stored
	// value calls, whose result the variable at storeNode holds.
	stored    *ast.Ident
	storeNode int
	// decl is the node of the function declaration being walked, and
	// returned are the function literals its own return statements give
	// as results, outside any other literal.
	decl     int
	returned map[*ast.FuncLit]bool
}

const fipsEnabled = "crypto/fips140.Enabled"

// isEnabledCall reports whether e is a call to crypto/fips140.Enabled.
func (w summarizer) isEnabledCall(e ast.Expr) bool {
	call, ok := ast.Unparen(e).(*ast.CallExpr)
	if !ok || len(call.Args) > 0 {
		return false
	}
	id := calledIdent(call.Fun)
	if id == nil {
		return false
	}
	fn, ok := w.info.Uses[id].(*types.Func)
	return ok && fn.FullName() == fipsEnabled
}

// findGuards returns the local variables in body that are set once, from
// fips140.Enabled(), where they're declared, and never assigned again or
// have their address taken.
func (w summarizer) findGuards(body *ast.BlockStmt) map[*types.Var]bool {
	if !w.g.FoldFIPS {
		return nil
	}
	guards := map[*types.Var]bool{}
	declare := func(name *ast.Ident, value ast.Expr) {
		if v, ok := w.info.Defs[name].(*types.Var); ok && w.isEnabledCall(value) {
			guards[v] = true
		}
	}
	ast.Inspect(body, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.AssignStmt:
			if n.Tok == token.DEFINE && len(n.Lhs) == 1 && len(n.Rhs) == 1 {
				if id, ok := n.Lhs[0].(*ast.Ident); ok {
					declare(id, n.Rhs[0])
				}
			}
		case *ast.ValueSpec:
			if len(n.Names) == 1 && len(n.Values) == 1 {
				declare(n.Names[0], n.Values[0])
			}
		}
		return true
	})
	if len(guards) == 0 {
		return nil
	}
	written := func(e ast.Expr) {
		if id, ok := ast.Unparen(e).(*ast.Ident); ok {
			if v, ok := w.info.Uses[id].(*types.Var); ok {
				delete(guards, v)
			}
		}
	}
	ast.Inspect(body, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.AssignStmt:
			for _, lhs := range n.Lhs {
				written(lhs)
			}
		case *ast.UnaryExpr:
			if n.Op == token.AND {
				written(n.X)
			}
		case *ast.RangeStmt:
			if n.Key != nil {
				written(n.Key)
			}
			if n.Value != nil {
				written(n.Value)
			}
		}
		return true
	})
	return guards
}

// guard evaluates e, an if statement's condition, in FIPS 140-3 mode: known
// is true when its value follows from fips140.Enabled() being true, through
// !, &&, ||, and the function's guard variables.
func (w summarizer) guard(e ast.Expr) (known, value bool) {
	switch e := ast.Unparen(e).(type) {
	case *ast.CallExpr:
		if w.isEnabledCall(e) {
			return true, true
		}
	case *ast.Ident:
		if v, ok := w.info.Uses[e].(*types.Var); ok && w.guards[v] {
			return true, true
		}
	case *ast.UnaryExpr:
		if e.Op == token.NOT {
			k, v := w.guard(e.X)
			return k, !v
		}
	case *ast.BinaryExpr:
		kx, vx := w.guard(e.X)
		ky, vy := w.guard(e.Y)
		switch e.Op {
		case token.LAND:
			if kx && !vx || ky && !vy {
				return true, false
			}
			return kx && ky, true
		case token.LOR:
			if kx && vx || ky && vy {
				return true, true
			}
			return kx && ky, false
		}
	}
	return false, false
}

// findGotos returns the labels that goto statements in body name.
func findGotos(body *ast.BlockStmt) map[string]bool {
	gotos := map[string]bool{}
	ast.Inspect(body, func(n ast.Node) bool {
		if b, ok := n.(*ast.BranchStmt); ok && b.Tok == token.GOTO && b.Label != nil {
			gotos[b.Label.Name] = true
		}
		return true
	})
	return gotos
}

// terminates reports whether s, a branch's body, ends by returning or
// calling the predeclared panic, so the statements after its if statement
// don't run when it's taken.
func (w summarizer) terminates(s ast.Stmt) bool {
	b, ok := s.(*ast.BlockStmt)
	if !ok || len(b.List) == 0 {
		return false
	}
	switch last := b.List[len(b.List)-1].(type) {
	case *ast.ReturnStmt:
		return true
	case *ast.ExprStmt:
		call, ok := last.X.(*ast.CallExpr)
		if !ok {
			return false
		}
		id, ok := ast.Unparen(call.Fun).(*ast.Ident)
		if !ok {
			return false
		}
		_, builtin := w.info.Uses[id].(*types.Builtin)
		return builtin && id.Name == "panic"
	}
	return false
}

// stmts walks a statement list from the node from. With FoldFIPS, an if
// statement walks as ifStmt says. When it has a guard and its taken branch
// returns or panics, the statements after it go to the guard's branch node
// too, up to a label a goto names, which code before it can jump to.
func (w summarizer) stmts(from int, list []ast.Stmt) {
	for i, st := range list {
		ifs, ok := st.(*ast.IfStmt)
		if !ok || !w.g.FoldFIPS {
			w.walk(from, st)
			continue
		}
		branch, ends := w.ifStmt(from, ifs)
		if !ends {
			continue
		}
		rest := list[i+1:]
		for j, st := range rest {
			if l, ok := st.(*ast.LabeledStmt); ok && w.gotos[l.Label.Name] {
				w.stmts(from, rest[j:])
				return
			}
			w.skippedWalk(branch, st)
		}
		return
	}
}

// ifStmt walks an if statement from from, with FoldFIPS. Operands of its
// condition that && or || skips in FIPS 140-3 mode, and the branch its
// condition rules out, go to a branch node, named for the condition's
// position, that a guarded edge from from reaches. branch is that node, or
// -1 when there's none, and ends reports whether the taken branch is known
// and returns or panics.
func (w summarizer) ifStmt(from int, ifs *ast.IfStmt) (branch int, ends bool) {
	branch = -1
	node := func() int {
		if branch < 0 {
			branch = w.g.node(w.pkg+"."+fipsEnabledName+"@"+posName(w.fset, ifs.Cond.Pos()), KindBranch)
			w.declare(branch, ifs.Cond.Pos())
			w.g.body[branch] = true
			w.g.link(from, branch, guarded)
		}
		return branch
	}
	if ifs.Init != nil {
		w.walk(from, ifs.Init)
	}
	w.cond(from, ifs.Cond, node)
	known, value := w.guard(ifs.Cond)
	if !known {
		w.walk(from, ifs.Body)
		if ifs.Else != nil {
			w.walk(from, ifs.Else)
		}
		return branch, false
	}
	var taken, skipped ast.Stmt = ifs.Body, ifs.Else
	if !value {
		taken, skipped = ifs.Else, ifs.Body
	}
	if skipped != nil {
		w.skippedWalk(node(), skipped)
	}
	if taken == nil {
		return branch, false
	}
	w.walk(from, taken)
	if w.terminates(taken) {
		return node(), true
	}
	return branch, false
}

// cond walks a condition from from, in evaluation order: the right operand
// of an && whose left is false in FIPS 140-3 mode, or of an || whose left
// is true, doesn't run, so it goes to node().
func (w summarizer) cond(from int, e ast.Expr, node func() int) {
	switch x := ast.Unparen(e).(type) {
	case *ast.UnaryExpr:
		if x.Op == token.NOT {
			w.cond(from, x.X, node)
			return
		}
	case *ast.BinaryExpr:
		if x.Op == token.LAND || x.Op == token.LOR {
			w.cond(from, x.X, node)
			known, value := w.guard(x.X)
			if known && value == (x.Op == token.LOR) {
				w.skippedWalk(node(), x.Y)
				return
			}
			w.cond(from, x.Y, node)
			// The operator's own type is the condition's.
			w.mention(from, w.info.Types[x].Type, map[types.Type]bool{})
			return
		}
	}
	w.walk(from, e)
}

// skippedWalk walks n, code a guard skips in FIPS 140-3 mode, from its
// branch node.
func (w summarizer) skippedWalk(branch int, n ast.Node) {
	w.skipped = true
	w.walk(branch, n)
}

// fipsEnabledName names a branch node: the guard's call, at its position.
const fipsEnabledName = "fips140.Enabled"

// posName gives pos as file:line:column, with the file's base name and
// without //line adjustments.
func posName(fset *token.FileSet, pos token.Pos) string {
	p := fset.PositionFor(pos, false)
	return fmt.Sprintf("%s:%d:%d", filepath.Base(p.Filename), p.Line, p.Column)
}

// varNode returns the node of v, a package-level variable of the package
// being summarized, whose initializer and stores this summary records.
func (w summarizer) varNode(v *types.Var) int {
	id := w.g.node(varID(v), KindVariable)
	w.g.body[id] = true
	return id
}

// declPos is a node's declaration: file indexes Graph.files from 1, and 0
// means none.
type declPos struct {
	file, line, column int32
}

// declare records pos, in the package being summarized, as where node id
// is declared, unless a position is recorded already, as when a test
// variant adds the package again. It's the position in the file as it is,
// without //line adjustments, so it names a file in the module, as LitID
// does: a //line directive can name a file that doesn't exist.
func (w summarizer) declare(id int, pos token.Pos) {
	if w.g.decl[id].file != 0 || !pos.IsValid() {
		return
	}
	p := w.fset.PositionFor(pos, false)
	f := w.file(p.Filename)
	if f == "" {
		return
	}
	g := w.g
	fid, ok := g.fileIDs[f]
	if !ok {
		if g.fileIDs == nil {
			g.fileIDs = map[string]int32{}
		}
		g.files = append(g.files, f)
		fid = int32(len(g.files)) //nolint:gosec // G115: a graph has far fewer than 2³¹ files.
		g.fileIDs[f] = fid
	}
	g.decl[id] = declPos{file: fid, line: int32(p.Line), column: int32(p.Column)} //nolint:gosec // G115: a line or column past 2³¹ isn't Go source fipsy can load.
}

// valueSpec records what a package-level variable's initializer refers to,
// and whether initialization calls something. A call in it runs during
// initialization, so what the call refers to is reachable from init. Only
// the variable holds the rest, so that's reachable from code that refers
// to the variable (storeWalk). That keeps a table of functions, such as a
// map of cipher constructors, from making them all reachable when nothing
// reads the table.
func (w summarizer) valueSpec(init int, v *ast.ValueSpec) {
	// Every variable has a declaration, whether its initializer has a
	// call, or it has none, as a //go:linkname variable may not.
	for _, name := range v.Names {
		if obj, ok := w.info.Defs[name].(*types.Var); ok && name.Name != "_" {
			w.declare(w.g.node(varID(obj), KindVariable), name.Pos())
		}
	}
	for i, e := range v.Values {
		call := w.hasCall(e)
		if call {
			w.g.runs[init] = true
		}
		var vars []int
		for j, name := range v.Names {
			if name.Name == "_" || len(v.Values) == len(v.Names) && j != i {
				continue
			}
			if obj, ok := w.info.Defs[name].(*types.Var); ok {
				vars = append(vars, w.varNode(obj))
			}
		}
		if len(vars) == 0 {
			if call {
				w.walk(init, e)
			}
			continue
		}
		for _, other := range vars[1:] {
			w.g.link(other, vars[0], refers)
		}
		w.storeWalk(init, vars[0], e)
	}
}

// result returns the result node of fn, a function's node, which refers to
// the function literals it returns. Only what gets the result can call
// them: the caller, or the variable a store puts it in. A reference that
// isn't a call, such as a function or method value, and code fipsy can't
// see call it, get the result too (Graph.reached).
func (w summarizer) result(fn int) int {
	if id, ok := w.g.results[fn]; ok {
		return id
	}
	id := w.g.node(w.g.names[fn]+"@result", KindFunction)
	w.g.decl[id] = w.g.decl[fn]
	w.g.body[id] = true
	w.g.results[fn], w.g.resultOf[id] = id, fn
	return id
}

// returnedLits returns the function literals that d's return statements
// give as results, outside any other literal, whose own return statements
// are its. A function with named results has none: a deferred call can
// read a result, and call a literal in it, before the caller gets it.
func returnedLits(d *ast.FuncDecl) map[*ast.FuncLit]bool {
	out := map[*ast.FuncLit]bool{}
	if r := d.Type.Results; r != nil && slices.ContainsFunc(r.List, func(f *ast.Field) bool { return len(f.Names) > 0 }) {
		return out
	}
	ast.Inspect(d.Body, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.FuncLit:
			return false
		case *ast.ReturnStmt:
			for _, e := range n.Results {
				if lit, ok := ast.Unparen(e).(*ast.FuncLit); ok {
					out[lit] = true
				}
			}
		}
		return true
	})
	return out
}

// storeWalk walks x, a value that code at the node from stores in the
// variable whose node is store. Its calls run where the store is made, so
// what they refer to, their arguments included, is from's. They can't use
// the rest of x, which is built after they return, so that's the
// variable's: only code that reads the variable can use it.
func (w summarizer) storeWalk(from, store int, x ast.Expr) {
	w.callsFrom = from
	w.walk(store, x)
}

// pureBuiltins are the builtins that change no state, so a call to one
// doesn't make an initializer run code. copy, append, clear, and delete can
// write into storage that other code reads.
var pureBuiltins = []string{"len", "cap", "make", "new", "complex", "real", "imag", "min", "max"}

// hasCall reports whether n calls a function, other than a conversion or a
// builtin in pureBuiltins. A function literal's body runs only when
// something calls it.
func (w summarizer) hasCall(n ast.Node) bool {
	found := false
	ast.Inspect(n, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.FuncLit:
			return false
		case *ast.CallExpr:
			// Inspect goes on to siblings, which mustn't clear it.
			found = found || w.isCall(n)
		}
		return !found
	})
	return found
}

// isCall reports whether c calls a function, rather than being a
// conversion or a call to a builtin in pureBuiltins.
func (w summarizer) isCall(c *ast.CallExpr) bool {
	tv, ok := w.info.Types[c.Fun]
	if ok && tv.IsType() {
		return false
	}
	if id, isIdent := ast.Unparen(c.Fun).(*ast.Ident); ok && tv.IsBuiltin() && isIdent && slices.Contains(pureBuiltins, id.Name) {
		return false
	}
	return true
}

// storedVar returns the package-level variable of the package being
// summarized that an assignment to lhs, v = x, replaces, or nil. Another
// package's variable, such as http.DefaultTransport, may be read by code
// fipsy has no summary of, so a store into it doesn't count.
func (w summarizer) storedVar(lhs ast.Expr) *types.Var {
	id, ok := ast.Unparen(lhs).(*ast.Ident)
	if !ok {
		return nil
	}
	if v, ok := w.info.Uses[id].(*types.Var); ok && isPackageVar(v) && v.Pkg().Path() == w.pkg {
		return v
	}
	return nil
}

// storedElem returns the variable and index of lhs when it's an element of
// an unexported package-level map, slice, or array of the package being
// summarized, v[k], that isn't shared. Only code that reads v can then get
// what a store into the element puts there: the store is the variable's,
// as v = x is. An exported variable can be replaced from another package,
// as alias = v can share it, and code that reads the alias reads the
// store, so a store into an element of either counts where it's made.
func (w summarizer) storedElem(lhs ast.Expr) (*types.Var, ast.Expr) {
	ix, ok := ast.Unparen(lhs).(*ast.IndexExpr)
	if !ok {
		return nil, nil
	}
	v := w.storedVar(ix.X)
	if v == nil || v.Exported() || w.g.shared[w.g.node(varID(v), KindVariable)] {
		return nil, nil
	}
	switch v.Type().Underlying().(type) {
	case *types.Map, *types.Slice, *types.Array:
		return v, ix.Index
	}
	return nil, nil
}

// AddAll adds pkgs, as packages.Load returns them, with Add, after Share
// for each of them, and returns the owners of their references. When
// //line directives give references in two packages one position, as in
// one package, neither owner is the use's, so the position has none.
func (g *Graph) AddAll(pkgs []*packages.Package) (Owners, error) {
	for _, p := range pkgs {
		g.Share(p)
	}
	owners := Owners{}
	for _, p := range pkgs {
		o, err := g.Add(p)
		if err != nil {
			return nil, fmt.Errorf("summarizing %s: %w", p.ID, err)
		}
		for k, v := range o {
			if prev, ok := owners[k]; ok && prev != v {
				v = ""
			}
			owners[k] = v
		}
	}
	return owners, nil
}

// Share records which of p's package-level variables another variable can
// share storage with, so that a store into one of their elements counts
// where it's made. Add calls it before it records any store. A test file
// can share a variable, and a package and its test variant have to agree
// on where a store counts, or a use's owner differs between them, so
// AddAll calls it for every package before adding any.
func (g *Graph) Share(p *packages.Package) {
	w := summarizer{g: g, info: p.TypesInfo, pkg: p.PkgPath}
	for _, f := range p.Syntax {
		w.sharedVars(p, f)
	}
}

// sharedVars marks the package's variables whose storage f can let code get
// without reading them. A variable whose initializer, or a value assigned
// to it, isn't a fresh one can hold another's storage, and the assignment
// doesn't refer to the variable. Code can replace a variable whose address
// it takes, or that a selector names, as a method with a pointer receiver
// does. Other aliases, such as &v[0], v[:], or w := v, come from code that
// refers to v, so what's stored in v is reachable once that code is. Only
// the package can assign its unexported variables, so with its other files
// and its test files, that's all of them. Assembly that names a variable,
// and a linkname in another package, refer to its node.
func (w summarizer) sharedVars(p *packages.Package, f *ast.File) {
	share := func(e ast.Expr) {
		if v := w.storedVar(e); v != nil {
			w.g.shared[w.g.node(varID(v), KindVariable)] = true
		}
	}
	// Code fipsy can't follow can replace a variable a linkname names.
	for _, cg := range f.Comments {
		for _, c := range cg.List {
			if fields := linkname(c.Text); len(fields) > 0 {
				if _, ok := p.Types.Scope().Lookup(fields[0]).(*types.Var); ok {
					w.g.shared[w.g.node(p.PkgPath+"."+fields[0], KindVariable)] = true
				}
			}
		}
	}
	for _, d := range f.Decls {
		gd, ok := d.(*ast.GenDecl)
		if !ok {
			continue
		}
		for _, s := range gd.Specs {
			vs, ok := s.(*ast.ValueSpec)
			if !ok || len(vs.Values) == 0 {
				continue
			}
			for i, name := range vs.Names {
				v, ok := w.info.Defs[name].(*types.Var)
				if !ok || len(vs.Values) == len(vs.Names) && w.fresh(vs.Values[i]) {
					continue
				}
				w.g.shared[w.g.node(varID(v), KindVariable)] = true
			}
		}
	}
	ast.Inspect(f, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.AssignStmt:
			// a, b = f() refers to both from the code that runs it.
			if len(n.Lhs) != len(n.Rhs) {
				break
			}
			for i, lhs := range n.Lhs {
				if !w.fresh(n.Rhs[i]) {
					share(lhs)
				}
			}
		case *ast.UnaryExpr:
			if n.Op == token.AND {
				share(n.X)
			}
		case *ast.SelectorExpr:
			share(n.X)
		}
		return true
	})
}

// fresh reports whether e makes new storage: a composite literal, a call to
// the builtin make, or nil.
func (w summarizer) fresh(e ast.Expr) bool {
	e = ast.Unparen(e)
	switch e := e.(type) {
	case *ast.CompositeLit:
		return true
	case *ast.CallExpr:
		id, ok := ast.Unparen(e.Fun).(*ast.Ident)
		if !ok {
			return false
		}
		b, ok := w.info.Uses[id].(*types.Builtin)
		return ok && b.Name() == "make"
	}
	return w.info.Types[e].IsNil()
}

// elemRead returns e as an index expression when it reads an element of a
// package-level variable, v[k] or pkg.V[k], or nil.
func (w summarizer) elemRead(e ast.Expr) *ast.IndexExpr {
	ix, ok := ast.Unparen(e).(*ast.IndexExpr)
	if !ok {
		return nil
	}
	id := calledIdent(ix.X)
	if id == nil {
		return nil
	}
	if v, ok := w.info.Uses[id].(*types.Var); ok && isPackageVar(v) {
		return ix
	}
	return nil
}

// presence returns the index expression that n reads only to test whether
// an element of a package-level variable is there, or nil: _, ok := v[k],
// and v[k] == nil or v[k] != nil. Such a read gets no element, so it
// doesn't refer to the variable.
func (w summarizer) presence(n ast.Node) *ast.IndexExpr {
	switch n := n.(type) {
	case *ast.AssignStmt:
		if len(n.Lhs) != 2 || len(n.Rhs) != 1 {
			return nil
		}
		if id, ok := n.Lhs[0].(*ast.Ident); !ok || id.Name != "_" {
			return nil
		}
		return w.elemRead(n.Rhs[0])
	case *ast.BinaryExpr:
		if n.Op != token.EQL && n.Op != token.NEQ {
			return nil
		}
		if w.info.Types[n.Y].IsNil() {
			return w.elemRead(n.X)
		}
		if w.info.Types[n.X].IsNil() {
			return w.elemRead(n.Y)
		}
	}
	return nil
}

func varID(v *types.Var) string {
	return v.Pkg().Path() + "." + v.Name()
}

// isPackageVar reports whether v is a package-level variable.
func isPackageVar(v *types.Var) bool {
	return v.Pkg() != nil && v.Parent() == v.Pkg().Scope()
}

// TestRoots returns the test functions in the _test.go files added, which a
// test binary's generated main calls.
func (g *Graph) TestRoots() []string {
	return slices.Clone(g.tests)
}

// Exported returns the roots of p's exported API, for a package other
// modules can import: its exported functions and package-level variables,
// and the named types an importer can use through them, other than
// interfaces. Those are the types an exported type or alias is or is made
// of, such as T in type Public = *dep.T, and those in an exported
// function's signature, a variable's or constant's type, or an interface
// method's signature among them: lib.New().M() reaches
// (dep.T).M when New returns a dep.T. A type's root reaches its methods
// and the types it contains, as its node does once code uses it, because
// an importer can use the type, by reflection too. p needs types, and it
// should be added already.
func (g *Graph) Exported(p *packages.Package) []string {
	var out []string
	seen := map[types.Type]bool{}
	var root func(n *types.Named)
	use := func(t types.Type) { g.named(t, seen, root) }
	// An importer chooses a type argument, but a constraint names what
	// it can get from one: New[V]().Next().M() when New's T is
	// interface{ Next() dep.T }.
	constraints := func(tps *types.TypeParamList) {
		for tp := range tps.TypeParams() {
			use(tp.Constraint())
		}
	}
	root = func(n *types.Named) {
		// An interface has no code, but its methods' signatures give an
		// importer values, as p.Next().M() does. Through a type's fields
		// and methods, an importer can get to an interface too, as
		// p.X.Next().M() does. In the program, a call through an
		// interface is an expression of the result's type, so only an
		// importer needs this.
		constraints(n.TypeParams())
		if !types.IsInterface(n) {
			out = append(out, g.names[g.typeNode(p.Fset, n)])
			for _, t := range []types.Type{n, types.NewPointer(n)} {
				for sel := range types.NewMethodSet(t).Methods() {
					g.named(sel.Obj().Type(), seen, root)
				}
			}
		}
		g.named(n.Underlying(), seen, root)
	}
	scope := p.Types.Scope()
	for _, name := range scope.Names() {
		obj := scope.Lookup(name)
		if !obj.Exported() {
			continue
		}
		switch obj := obj.(type) {
		case *types.Func:
			out = append(out, FuncID(obj))
			constraints(obj.Signature().TypeParams())
			use(obj.Signature())
		case *types.Var:
			out = append(out, varID(obj))
			use(obj.Type())
		case *types.Const:
			// const Public dep.T = 0 lets an importer call Public.M().
			use(obj.Type())
		case *types.TypeName:
			// A generic alias's type parameters don't survive Unalias.
			if a, ok := obj.Type().(*types.Alias); ok {
				constraints(a.TypeParams())
			}
			use(obj.Type())
		}
	}
	return out
}

// walk records what the code in n refers to, from the node from. A function
// literal is a node of its own, which from refers to, or calls when the
// literal is called where it's written. An assignment to one of the
// package's variables, v = x, or to an element of one that storedElem
// allows, v[k] = x, records the references of x outside its calls from the
// variable instead (storeWalk): only code that reads the variable can use
// them. A read that only tests whether an element is there doesn't refer
// to the variable.
func (w summarizer) walk(from int, n ast.Node) {
	g, info := w.g, w.info
	called := map[ast.Node]bool{}
	seen := map[types.Type]bool{}
	ast.Inspect(n, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.CallExpr:
			if w.callsFrom >= 0 && w.isCall(n) {
				cw := w
				cw.callsFrom = -1
				cw.stored, cw.storeNode = calledIdent(uninstantiated(n.Fun)), from
				cw.walk(w.callsFrom, n)
				return false
			}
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
		case *ast.BlockStmt:
			w.stmts(from, n.List)
			return false
		case *ast.CaseClause:
			for _, e := range n.List {
				w.walk(from, e)
			}
			w.stmts(from, n.Body)
			return false
		case *ast.CommClause:
			if n.Comm != nil {
				w.walk(from, n.Comm)
			}
			w.stmts(from, n.Body)
			return false
		case *ast.IfStmt:
			if !g.FoldFIPS {
				break
			}
			w.ifStmt(from, n)
			return false
		case *ast.FuncLit:
			lit := g.node(LitID(w.fset, w.pkg, n.Pos()), KindFunction)
			w.declare(lit, n.Pos())
			g.body[lit] = true
			kind := refers
			if called[n] {
				kind = calls
			}
			// Only what gets the function's result can call a literal it
			// returns. In code a guard skips, it stays the branch's.
			if w.returned[n] && from == w.decl {
				g.link(w.result(from), lit, refers)
			} else {
				g.link(from, lit, kind)
			}
			w.mention(from, info.Types[n].Type, seen)
			// A literal outside a function declaration, in a package
			// variable's initializer, has guards of its own.
			lw := w
			lw.callsFrom = -1
			if lw.guards == nil && lw.gotos == nil {
				lw.guards, lw.gotos = w.findGuards(n.Body), findGotos(n.Body)
			}
			lw.walk(lit, n.Body)
			return false
		case *ast.AssignStmt:
			if ix := w.presence(n); ix != nil {
				w.walk(from, n.Lhs[1])
				w.walk(from, ix.Index)
				return false
			}
			if n.Tok != token.ASSIGN || len(n.Lhs) != len(n.Rhs) {
				break
			}
			for i, lhs := range n.Lhs {
				if v := w.storedVar(lhs); v != nil && !w.skipped {
					w.storeWalk(from, w.varNode(v), n.Rhs[i])
					continue
				}
				if v, index := w.storedElem(lhs); v != nil && !w.skipped {
					w.walk(from, index)
					w.storeWalk(from, w.varNode(v), n.Rhs[i])
					continue
				}
				// A store into an element gets none of the variable's
				// other elements, so it doesn't refer to the variable.
				if ix := w.elemRead(lhs); ix != nil {
					w.walk(from, ix.Index)
				} else {
					w.walk(from, lhs)
				}
				w.walk(from, n.Rhs[i])
			}
			return false
		case *ast.BinaryExpr:
			if ix := w.presence(n); ix != nil {
				w.walk(from, ix.Index)
				return false
			}
		case *ast.Ident:
			if fn, ok := info.Uses[n].(*types.Func); ok && fn.Pkg() != nil {
				p := w.fset.Position(n.Pos())
				k := Pos{p.Filename, p.Line, p.Column}
				// //line directives can give two references one
				// position, and then neither owner is the use's.
				if o, ok := w.owners[k]; ok && o != g.names[from] {
					w.owners[k] = ""
				} else {
					w.owners[k] = g.names[from]
				}
				if !isAbstract(fn) {
					kind := refers
					if called[n] {
						kind = calls
					}
					to := g.node(FuncID(fn), KindFunction)
					if n == w.stored && called[n] {
						kind = storedCall
						g.link(w.storeNode, to, holds)
					}
					g.link(from, to, kind)
				}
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

// uninstantiated returns e without an explicit instantiation, F for F[T]
// or F[A, B].
func uninstantiated(e ast.Expr) ast.Expr {
	switch x := ast.Unparen(e).(type) {
	case *ast.IndexExpr:
		return x.X
	case *ast.IndexListExpr:
		return x.X
	}
	return e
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
		w.g.link(from, w.g.typeNode(w.fset, n), usesType)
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
	case *types.Interface:
		// A named interface's methods are abstract, but their signatures,
		// like an anonymous interface's, give values of other types, and
		// so do a constraint's type terms.
		for m := range t.Methods() {
			g.named(m.Type(), seen, f)
		}
		for e := range t.EmbeddedTypes() {
			g.named(e, seen, f)
		}
	case *types.Union:
		for term := range t.Terms() {
			g.named(term.Type(), seen, f)
		}
	case *types.TypeParam:
		// What a value of type T can give is what its constraint names.
		g.named(t.Constraint(), seen, f)
	}
}

// typeNode returns the node of n's origin, recording the first time its
// methods, for n and *n, and the named types it contains, including those in
// its methods' signatures. A type declared in a function is named by its
// position too, from fset, since a package can have several types with its
// name.
func (g *Graph) typeNode(fset *token.FileSet, n *types.Named) int {
	n = n.Origin()
	obj := n.Obj()
	name := obj.Name()
	if obj.Pkg() != nil {
		name = obj.Pkg().Path() + "." + name
		if obj.Parent() != obj.Pkg().Scope() {
			p := fset.PositionFor(obj.Pos(), false)
			name += fmt.Sprintf("@%s:%d:%d", filepath.Base(p.Filename), p.Line, p.Column)
		}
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
			g.link(id, g.typeNode(fset, c), contains)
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

// directives records the functions and variables in f that code fipsy
// can't follow can use: a //go:linkname or //go:linknamestd target, in
// either direction, and a cgo //export. The compiler handles the two
// linkname directives alike. A linkname that pulls another package's symbol
// into a declaration also refers to that symbol.
func (g *Graph) directives(p *packages.Package, f *ast.File) {
	for _, cg := range f.Comments {
		for _, c := range cg.List {
			if name, ok := strings.CutPrefix(c.Text, "//export "); ok {
				g.unproven = append(g.unproven, g.node(p.PkgPath+"."+strings.TrimSpace(name), KindFunction))
				continue
			}
			fields := linkname(c.Text)
			if len(fields) == 0 {
				continue
			}
			kind := KindFunction
			if _, ok := p.Types.Scope().Lookup(fields[0]).(*types.Var); ok {
				kind = KindVariable
			}
			local := g.node(p.PkgPath+"."+fields[0], kind)
			g.unproven = append(g.unproven, local)
			if len(fields) > 1 {
				remote := g.node(linknameID(fields[1]), kind)
				g.unproven = append(g.unproven, remote)
				g.link(local, remote, refers)
			}
		}
	}
}

// linkname returns the arguments of comment when it's a //go:linkname or
// //go:linknamestd directive, or nil.
func linkname(comment string) []string {
	rest, ok := strings.CutPrefix(comment, "//go:linkname ")
	if !ok {
		rest, ok = strings.CutPrefix(comment, "//go:linknamestd ")
	}
	if !ok {
		return nil
	}
	return strings.Fields(rest)
}

// linknameID converts a linker symbol name, such as "example.com/p.F" or
// "example.com/p.(*T).M", to a FuncID. The linker escapes a package path's
// dots after its last slash, and some other bytes, as %xx
// (cmd/internal/objabi.PathToPrefix), so the path is unescaped.
func linknameID(sym string) string {
	slash := strings.LastIndex(sym, "/") + 1
	dot := strings.Index(sym[slash:], ".")
	if dot < 0 {
		return sym
	}
	pkg, rest := sym[:slash+dot], sym[slash+dot+1:]
	if u, err := url.PathUnescape(pkg); err == nil {
		pkg = u
	}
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
	depth  []int
	// parts are the results Merge combined, and pick, for each node, the
	// one whose path Path follows.
	parts []Result
	pick  []int
}

// Merge combines results from one graph. For each node, it takes the state
// of the result that reaches it best: reachable, then unproven, then
// guarded, and among those, by a shortest path, then in order.
func Merge(results ...Result) Result {
	g := results[0].g
	n := len(g.names)
	m := Result{g: g, state: make([]uint8, n), depth: make([]int, n), parts: results, pick: make([]int, n)}
	rank := [...]int{stateReachable: 0, stateUnproven: 1, stateGuarded: 2, stateNone: 3}
	for id := range n {
		for i, r := range results {
			s := r.state[id]
			if s == stateNone {
				continue
			}
			if m.state[id] == stateNone || cmp.Or(cmp.Compare(rank[s], rank[m.state[id]]), cmp.Compare(r.depth[id], m.depth[id])) < 0 {
				m.state[id], m.depth[id], m.pick[id] = s, r.depth[id], i
			}
		}
	}
	return m
}

const (
	stateNone uint8 = iota
	stateReachable
	stateUnproven
	stateGuarded
)

// Reach finds what roots reach, by FuncID, InitID, or a name from Exported.
// A root with no summary, such as the init of a package with no
// initialization, is skipped. Then it marks what the functions that only
// code fipsy can't follow can call reach, unless the roots reach them
// already. With FoldFIPS, what only a guarded edge reaches is guarded.
func (g *Graph) Reach(roots []string) Result {
	return g.reach(roots, true)
}

// ReachOpen is Reach for roots whose program may not run in FIPS 140-3
// mode, such as a library's exported API, whose importer chooses the mode.
// A guarded edge counts like any other, so nothing is guarded.
func (g *Graph) ReachOpen(roots []string) Result {
	return g.reach(roots, false)
}

// reached returns the nodes that e reaches, each with the steps past e's
// target it takes: its target, unless e is a holds edge, and the target's
// result node, unless e is a call whose result is stored. Code that gets a
// function any other way, such as a root, a function value, an interface
// method, or code fipsy can't follow, can call what it returns. The result
// node is a step past the function, as Path shows it, except from a
// variable that holds it.
func (g *Graph) reached(e edge) iter.Seq2[int, int] {
	return func(yield func(int, int) bool) {
		id, ok := g.results[e.to]
		switch {
		case e.kind == holds:
			if ok {
				yield(id, 0)
			}
		case !yield(e.to, 0):
		case ok && e.kind != storedCall:
			yield(id, 1)
		}
	}
}

func (g *Graph) reach(roots []string, fold bool) Result {
	n := len(g.names)
	r := Result{g: g, state: make([]uint8, n), parent: make([]int, n), via: make([]edgeKind, n), depth: make([]int, n)}
	// open reports whether the search can still reach id.
	open := func(id int) bool {
		return r.state[id] == stateNone && (g.without == nil || !g.without[id])
	}
	// The search goes in depth order, and a node takes the first path
	// that reaches it at its least depth. A result node is two steps
	// from the edge into its function, so the next steps wait by depth.
	type step struct {
		to, from, depth int
		kind            edgeKind
	}
	var byDepth [][]step
	push := func(s step) {
		if !open(s.to) {
			return
		}
		for len(byDepth) <= s.depth {
			byDepth = append(byDepth, nil)
		}
		byDepth[s.depth] = append(byDepth[s.depth], s)
	}
	search := func(state uint8, follow func(edgeKind) bool) {
		// A level grows only past the one being searched.
		for d := 0; d < len(byDepth); d++ {
			for _, s := range byDepth[d] {
				if !open(s.to) {
					continue
				}
				r.state[s.to], r.parent[s.to], r.via[s.to], r.depth[s.to] = state, s.from, s.kind, d
				for _, e := range g.out[s.to] {
					if !follow(e.kind) {
						continue
					}
					for to, past := range g.reached(e) {
						push(step{to, s.to, d + 1 + past, e.kind})
					}
				}
			}
		}
		byDepth = nil
	}
	follow := func(k edgeKind) bool { return !fold || k != guarded }
	start := func(ids []int, state uint8) {
		for _, id := range ids {
			for to, past := range g.reached(edge{id, root}) {
				push(step{to, id, past, root})
			}
		}
		search(state, follow)
	}
	var ids []int
	for _, name := range roots {
		id, ok := g.ids[name]
		if !ok {
			// A package-level type's name can't be a function's or a
			// variable's too.
			id, ok = g.ids["type "+name]
		}
		if ok {
			ids = append(ids, id)
		}
	}
	start(ids, stateReachable)
	start(g.unproven, stateUnproven)
	if !fold {
		return r
	}
	// What runs only outside FIPS 140-3 mode: guarded edges from what
	// the program reaches, and everything past them that nothing else
	// reaches. The seeds start at different depths, so they join the
	// search in depth order, and each node keeps a shortest path.
	for id := range n {
		if r.state[id] == stateNone {
			continue
		}
		for _, e := range g.out[id] {
			if e.kind == guarded {
				push(step{e.to, id, r.depth[id] + 1, guarded})
			}
		}
	}
	search(stateGuarded, func(edgeKind) bool { return true })
	return r
}

// Without returns a view of g whose searches leave out the code whose
// names Under accepts for prefixes: functions, function literals, packages' initializations, and
// guarded branches. Its types and variables stay, since other code can use
// a value of a type, by reflection too, or read a variable, such as a
// function value, without running that code. Add every package to g
// first.
func (g *Graph) Without(prefixes ...string) *Graph {
	v := *g
	v.without = make([]bool, len(g.names))
	for id, name := range g.names {
		if k := g.kinds[id]; k == KindType || k == KindVariable {
			continue
		}
		v.without[id] = Under(name, prefixes)
	}
	return &v
}

// Under reports whether name, a node's or a path step's, without a
// method's receiver parentheses, starts with one of prefixes. A prefix
// ending in "." is a package's path and the dot, which matches only names
// in that package, not in one whose path goes on past the dot, such as
// example.com/p.v2/q's for "example.com/p.". One ending in "/" matches
// every package below it.
func Under(name string, prefixes []string) bool {
	name = strings.TrimLeft(name, "(*")
	return slices.ContainsFunc(prefixes, func(p string) bool {
		rest, ok := strings.CutPrefix(name, p)
		return ok && (!strings.HasSuffix(p, ".") || !strings.Contains(rest, "/"))
	})
}

// State returns whether the entry points reach fn, a function's or
// variable's name as Owners gives it: policy.ReachYes, ReachNo,
// ReachUnproven, or ReachGuarded. A function reached only from one that
// code fipsy can't follow calls is unproven, and so is one whose source
// wasn't summarized, since fipsy can't tell what calls it. One reached only
// through code a fips140.Enabled() guard skips is guarded.
func (r Result) State(fn string) string {
	id, ok := r.g.ids[fn]
	switch {
	case !ok || !r.g.body[id]:
		return policy.ReachUnproven
	case r.state[id] == stateNone:
		return policy.ReachNo
	case r.state[id] == stateUnproven:
		return policy.ReachUnproven
	case r.state[id] == stateGuarded:
		return policy.ReachGuarded
	}
	return policy.ReachYes
}

// Runs reports whether fn's own code makes a call, directly or through a
// function value, other than to a builtin that changes nothing or a
// conversion. A package's initialization that only stores values, such as
// lookup tables, makes none.
func (r Result) Runs(fn string) bool {
	id, ok := r.g.ids[fn]
	return ok && r.g.runs[id]
}

// Depth returns the length of a shortest path to fn, or -1 if nothing
// reaches it.
func (r Result) Depth(fn string) int {
	id, ok := r.g.ids[fn]
	if !ok || r.state[id] == stateNone {
		return -1
	}
	return r.depth[id]
}

// Path returns a shortest path to fn from an entry point, or from a
// function only code fipsy can't follow calls, or nil if neither reaches it.
func (r Result) Path(fn string) []policy.Step {
	id, ok := r.g.ids[fn]
	if !ok || r.state[id] == stateNone {
		return nil
	}
	if r.parts != nil {
		return r.parts[r.pick[id]].Path(fn)
	}
	step := func(id int, edge string) policy.Step {
		st := policy.Step{Name: r.g.names[id], Kind: r.g.kinds[id], Edge: edge}
		if d := r.g.decl[id]; d.file != 0 {
			st.File, st.Line, st.Column = r.g.files[d.file-1], int(d.line), int(d.column)
		}
		return st
	}
	var steps []policy.Step
	for {
		// An edge into a function reaches its result node too (reached),
		// so the path names the function before its result.
		if fn, ok := r.g.resultOf[id]; ok && r.via[id] != holds {
			steps = append(steps, step(id, EdgeReturns), step(fn, edgeKinds[r.via[id]]))
		} else {
			steps = append(steps, step(id, edgeKinds[r.via[id]]))
		}
		if r.via[id] == root {
			break
		}
		id = r.parent[id]
	}
	slices.Reverse(steps)
	return steps
}
