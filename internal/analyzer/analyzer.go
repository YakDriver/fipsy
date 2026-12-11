// Package analyzer is fipsy's go/analysis analyzer. It finds references in a
// package's source to cryptography that a rule covers, such as crypto/md5.Sum
// or crypto.SHA1.New, and classifies them with the rules in package policy.
package analyzer

import (
	"fmt"
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"reflect"
	"slices"
	"strings"

	"github.com/YakDriver/fipsy/internal/policy"
	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ast/inspector"
)

// Config describes the build the analyzer checks.
type Config struct {
	// Deps maps module paths to versions, as for policy.RuleFor. Without a
	// version, an x/crypto function that forwards to the standard library in
	// later versions counts as implementing the algorithm itself.
	Deps map[string]string
	// Packages holds the build's package paths, as for policy.HashRule, or
	// is nil when they aren't known.
	Packages map[string]bool
	// Module is the target's module version, such as "v1.26.0", or empty
	// when it isn't known. Rules that don't cover it don't apply.
	Module string
	// IncludeTests checks files ending in _test.go too.
	IncludeTests bool
	// CustomRand maps package paths to whether a program that links the
	// package has cryptocustomrand=1 in its DefaultGODEBUG, so crypto APIs
	// use a caller's random io.Reader instead of ignoring it. A package
	// that isn't in the map may be in either kind of program.
	CustomRand map[string]bool
}

// New returns an analyzer whose result is the package's uses, a
// []policy.Use, in source order. It also reports each use as a diagnostic
// with the rule ID as its category.
func New(cfg Config) *analysis.Analyzer {
	return &analysis.Analyzer{
		Name:       "fipsy",
		Doc:        "report uses of cryptography outside the Go Cryptographic Module, and module algorithms used in ways the Security Policy doesn't allow",
		URL:        "https://github.com/YakDriver/fipsy",
		ResultType: reflect.TypeFor[[]policy.Use](),
		Run: func(pass *analysis.Pass) (any, error) {
			return run(pass, cfg), nil
		},
	}
}

func run(pass *analysis.Pass, cfg Config) []policy.Use {
	var uses []policy.Use
	add := func(pos token.Pos, fn *types.Func, arg, direction string, r policy.Rule) {
		if !r.Covers(cfg.Module) {
			return
		}
		// The adjusted position, so a cgo file's use points into the .go file
		// rather than the generated one the compiler sees.
		p := pass.Fset.Position(pos)
		uses = append(uses, policy.Use{
			Rule: r.ID, Class: r.Class, Function: fn.FullName(), Argument: arg, Direction: direction,
			Package: pass.Pkg.Path(), File: p.Filename, Line: p.Line, Column: p.Column,
			Message: r.Reason, Source: r.Source, Evidence: []string{policy.EvidenceReferenced},
		})
		msg := fmt.Sprintf("%s (%s): %s", fn.FullName(), r.Class, r.Reason)
		if arg != "" {
			msg = fmt.Sprintf("%s with %s (%s): %s", fn.FullName(), arg, r.Class, r.Reason)
		}
		// A source can name a section after its URL, such as "...pdf
		// Table 8". The link is the URL, and the message names the section.
		url, section := r.SourceURL()
		if section != "" {
			msg += " See " + section + "."
		}
		pass.Report(analysis.Diagnostic{Pos: pos, Category: r.ID, Message: msg, URL: url})
	}

	// The file's own name: a //line directive can name any file, so the
	// adjusted name could pass a program file off as a test.
	files := slices.DeleteFunc(slices.Clone(pass.Files), func(f *ast.File) bool {
		return !cfg.IncludeTests && strings.HasSuffix(pass.Fset.File(f.FileStart).Name(), "_test.go")
	})
	in := inspector.New(files)
	k := &checker{pass: pass, locals: newLocals(pass, in), cfg: cfg, add: add}
	for c := range in.Root().Preorder((*ast.SelectorExpr)(nil), (*ast.Ident)(nil)) {
		switch n := c.Node().(type) {
		case *ast.SelectorExpr:
			// A method is always referred to through a selector, so
			// (crypto.Hash).New is handled here, with its receiver.
			if fn := funcOf(pass, n.Sel); fn != nil && fn.FullName() == hashNew {
				arg, name := hashArgument(pass, n, fn)
				if r, ok := policy.HashRule(name, cfg.Deps, cfg.Packages); ok {
					add(n.Sel.Pos(), fn, arg, "", r)
				}
			}
		case *ast.Ident:
			fn := funcOf(pass, n)
			if fn == nil || fn.FullName() == hashNew {
				continue
			}
			k.use(c, fn)
			switch {
			case fn.FullName() == "crypto.RegisterHash":
				add(n.Pos(), fn, "", "", policy.RegisterHashRule())
			// A call through an interface doesn't choose an algorithm. The
			// call that made the value did, and it's a use itself.
			case !isInterfaceMethod(fn):
				if r, ok := policy.RuleFor(fn.Pkg().Path(), symbolName(fn), cfg.Deps); ok {
					add(n.Pos(), fn, "", "", r)
				}
			}
		}
	}
	return uses
}

const hashNew = "(crypto.Hash).New"

// funcOf returns the function or method id refers to, or nil. For a generic
// function, it's the generic declaration rather than an instance.
func funcOf(pass *analysis.Pass, id *ast.Ident) *types.Func {
	fn, ok := pass.TypesInfo.Uses[id].(*types.Func)
	if !ok || fn.Pkg() == nil {
		return nil
	}
	return fn.Origin()
}

func isInterfaceMethod(fn *types.Func) bool {
	recv := fn.Signature().Recv()
	return recv != nil && types.IsInterface(recv.Type())
}

// hashArgument returns the crypto.Hash that sel, a reference to
// (crypto.Hash).New, applies to. When it's a constant, name is the constant's
// name in package crypto, such as "MD5", and arg is "crypto.MD5". Otherwise
// name is empty and arg is the receiver expression, or empty for the method
// expression crypto.Hash.New, which has no receiver. Only a constant names a
// hash, so a variable called SHA256 is never taken for crypto.SHA256.
func hashArgument(pass *analysis.Pass, sel *ast.SelectorExpr, fn *types.Func) (arg, name string) {
	if s, ok := pass.TypesInfo.Selections[sel]; !ok || s.Kind() != types.MethodVal {
		return "", ""
	}
	tv := pass.TypesInfo.Types[sel.X]
	if tv.Value == nil {
		return types.ExprString(sel.X), ""
	}
	return hashConst(fn.Pkg(), tv)
}

// hashConst names tv, a constant crypto.Hash, by its constant in crypto, the
// package: "crypto.MD5" and "MD5". A value with no constant, such as
// crypto.Hash(0), has an empty name.
func hashConst(crypto *types.Package, tv types.TypeAndValue) (arg, name string) {
	scope := crypto.Scope()
	for _, n := range scope.Names() {
		c, ok := scope.Lookup(n).(*types.Const)
		if ok && types.Identical(c.Type(), tv.Type) && constant.Compare(c.Val(), token.EQL, tv.Value) {
			return "crypto." + n, n
		}
	}
	return "crypto.Hash(" + tv.Value.ExactString() + ")", ""
}

// symbolName returns fn's name as a Go symbol name has it after the package:
// "Sum", "(*digest).Write", or "Hash.New".
func symbolName(fn *types.Func) string {
	recv := fn.Signature().Recv()
	if recv == nil {
		return fn.Name()
	}
	t, ptr := recv.Type(), false
	if p, ok := t.(*types.Pointer); ok {
		t, ptr = p.Elem(), true
	}
	name := types.TypeString(t, func(*types.Package) string { return "" })
	if n, ok := types.Unalias(t).(*types.Named); ok {
		name = n.Obj().Name()
	}
	if ptr {
		return "(*" + name + ")." + fn.Name()
	}
	return name + "." + fn.Name()
}
