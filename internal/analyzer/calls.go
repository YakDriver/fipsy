package analyzer

import (
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/YakDriver/fipsy/internal/policy"
	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ast/inspector"
	"golang.org/x/tools/go/types/typeutil"
)

// maxDepth bounds how many local variables a value is followed through.
const maxDepth = 8

// locals records how a package's local variables are assigned and used, so
// a deciding value can be followed to the expression that made it. Only a
// variable assigned once, by a plain assignment, is followed.
type locals struct {
	// assigns holds each assignment's value, or nil when it isn't a plain
	// one: a parameter, an increment, a range variable, or an address taken.
	assigns map[*types.Var][]ast.Expr
	// methods lists the methods called on the variable.
	methods map[*types.Var][]string
	// escapes is set when the variable is used other than as the receiver
	// of a method call, such as passed to a function or returned.
	escapes map[*types.Var]bool
}

func newLocals(pass *analysis.Pass, in *inspector.Inspector) *locals {
	l := &locals{assigns: map[*types.Var][]ast.Expr{}, methods: map[*types.Var][]string{}, escapes: map[*types.Var]bool{}}
	for c := range in.Root().Preorder((*ast.Ident)(nil)) {
		id := c.Node().(*ast.Ident)
		v := localVar(pass, id)
		if v == nil {
			continue
		}
		// Parentheses don't change a write: (n) = 1, (n)++, and &(n).
		var n ast.Node = id
		pc := c.Parent()
		for {
			paren, ok := pc.Node().(*ast.ParenExpr)
			if !ok {
				break
			}
			n, pc = paren, pc.Parent()
		}
		switch p := pc.Node().(type) {
		case *ast.AssignStmt:
			if i := slices.Index(p.Lhs, n.(ast.Expr)); i >= 0 {
				var value ast.Expr
				if p.Tok == token.DEFINE || p.Tok == token.ASSIGN {
					value = valueAt(p.Rhs, len(p.Lhs), i)
				}
				l.assigns[v] = append(l.assigns[v], value)
				continue
			}
		case *ast.ValueSpec:
			if i := slices.Index(p.Names, id); i >= 0 && n == id {
				l.assigns[v] = append(l.assigns[v], valueAt(p.Values, len(p.Names), i))
				continue
			}
		case *ast.IncDecStmt:
			l.assigns[v] = append(l.assigns[v], nil)
			continue
		case *ast.UnaryExpr:
			if p.Op == token.AND {
				l.assigns[v] = append(l.assigns[v], nil)
				l.escapes[v] = true
				continue
			}
		case *ast.RangeStmt:
			if p.Key == n || p.Value == n {
				l.assigns[v] = append(l.assigns[v], nil)
				continue
			}
		case *ast.SelectorExpr:
			if call, ok := pc.Parent().Node().(*ast.CallExpr); ok && p.X == n && call.Fun == p {
				l.methods[v] = append(l.methods[v], p.Sel.Name)
				continue
			}
		}
		if _, ok := pass.TypesInfo.Defs[id]; ok && n == id {
			// A parameter, a result, or a type switch variable.
			l.assigns[v] = append(l.assigns[v], nil)
			continue
		}
		l.escapes[v] = true
	}
	return l
}

// valueAt returns the value assigned to the i-th of n names: the i-th
// value, or for a call returning several, the call when i is 0.
func valueAt(values []ast.Expr, n, i int) ast.Expr {
	switch {
	case len(values) == n:
		return values[i]
	case len(values) == 1 && i == 0:
		return values[0]
	}
	return nil
}

// value returns the expression assigned to v, if it's assigned exactly once.
func (l *locals) value(v *types.Var) ast.Expr {
	if a := l.assigns[v]; len(a) == 1 {
		return a[0]
	}
	return nil
}

// localVar returns the local variable id names, or nil.
func localVar(pass *analysis.Pass, id *ast.Ident) *types.Var {
	v, ok := pass.TypesInfo.ObjectOf(id).(*types.Var)
	if !ok || v.IsField() || v.Parent() == nil || v.Parent() == pass.Pkg.Scope() || v.Parent() == types.Universe {
		return nil
	}
	return v
}

// checker classifies calls of module functions by their arguments.
type checker struct {
	pass   *analysis.Pass
	locals *locals
	cfg    Config
	add    func(pos token.Pos, fn *types.Func, arg, direction string, r policy.Rule)
}

func (k *checker) rule(id string) policy.Rule {
	r, ok := policy.RuleByID(id)
	if !ok {
		panic("analyzer: no rule " + id)
	}
	return r
}

// use checks a reference to fn at the identifier at cursor c: a call, or a
// function value such as newHMAC := hmac.New. A function value's arguments
// aren't known, so rules that depend on them report unknown.
func (k *checker) use(c inspector.Cursor, fn *types.Func) {
	id := c.Node().(*ast.Ident)
	pos := id.Pos()
	var call *ast.CallExpr
	callCursor, isCall := callAt(c)
	if isCall {
		call = callCursor.Node().(*ast.CallExpr)
		pos = funPos(call)
	}
	arg := func(i int) ast.Expr {
		if call != nil && i < len(call.Args) {
			return call.Args[i]
		}
		return nil
	}
	switch name := fn.FullName(); name {
	case "crypto/cipher.NewCFBEncrypter":
		k.add(pos, fn, "", "encrypt", k.rule("cfb"))
	case "crypto/cipher.NewCFBDecrypter":
		k.add(pos, fn, "", "decrypt", k.rule("cfb"))
	case "crypto/cipher.NewOFB":
		k.add(pos, fn, "", "", k.rule("ofb"))
	// NewGCMWithRandomNonce needs no check: it returns an error for any
	// block but AES, so it never runs GCM outside the module.
	case "crypto/cipher.NewCBCEncrypter", "crypto/cipher.NewCBCDecrypter", "crypto/cipher.NewCTR":
		k.block(pos, fn, arg(0), "")
	case "crypto/cipher.NewGCM", "crypto/cipher.NewGCMWithNonceSize", "crypto/cipher.NewGCMWithTagSize":
		k.block(pos, fn, arg(0), "")
		k.gcm(callCursor, call, pos, fn)
	case "(crypto/cipher.Block).Encrypt", "(crypto/cipher.Block).Decrypt":
		k.blockMethod(c, id, fn, pos, arg)
	default:
		if check, ok := policy.ParamCheckFor(name); ok {
			k.params(pos, fn, call, check)
			return
		}
		// An interface the program declares can hold an AES block too,
		// such as interface{ Encrypt(dst, src []byte) }.
		if isBlockMethod(fn) {
			k.blockMethod(c, id, fn, pos, arg)
		}
	}
}

// isBlockMethod reports whether fn is an interface method with the name
// and signature of cipher.Block's Encrypt or Decrypt.
func isBlockMethod(fn *types.Func) bool {
	if !isInterfaceMethod(fn) || fn.Name() != "Encrypt" && fn.Name() != "Decrypt" {
		return false
	}
	sig := fn.Signature()
	bytes := types.NewSlice(types.Typ[types.Byte])
	return sig.Results().Len() == 0 && sig.Params().Len() == 2 && !sig.Variadic() &&
		types.Identical(sig.Params().At(0).Type(), bytes) && types.Identical(sig.Params().At(1).Type(), bytes)
}

// blockMethod checks Encrypt or Decrypt on a block: ECB on an AES block.
func (k *checker) blockMethod(c inspector.Cursor, id *ast.Ident, fn *types.Func, pos token.Pos, arg func(int) ast.Expr) {
	direction := "encrypt"
	if fn.Name() == "Decrypt" {
		direction = "decrypt"
	}
	// The receiver: x in x.Encrypt, or the first argument of the method
	// expression cipher.Block.Encrypt(x, ...).
	var b ast.Expr
	if sel, ok := c.Parent().Node().(*ast.SelectorExpr); ok && sel.Sel == id {
		if s, ok := k.pass.TypesInfo.Selections[sel]; ok && s.Kind() == types.MethodVal {
			b = sel.X
		} else {
			b = arg(0)
		}
	}
	k.ecb(pos, fn, b, direction)
}

// valueArg describes the arguments of a function value.
const valueArg = "arguments: function value"

// block reports a mode over a cipher.Block that may not be AES. A block
// another rule already reports, such as DES, isn't reported again. b is nil
// for a function value.
func (k *checker) block(pos token.Pos, fn *types.Func, b ast.Expr, direction string) {
	if b == nil {
		k.add(pos, fn, valueArg, direction, k.rule("block-unknown"))
		return
	}
	switch k.blockOrigin(b, 0) {
	case "other":
		k.add(pos, fn, "block: "+types.ExprString(b), direction, k.rule("mode-non-aes"))
	case "":
		k.add(pos, fn, "block: "+types.ExprString(b), direction, k.rule("block-unknown"))
	}
}

// ecb reports Encrypt or Decrypt on an AES block, or on a block that may be
// AES. A value of a concrete type reaches (cipher.Block).Encrypt only by
// embedding a cipher.Block, which may be AES, so it's unknown.
func (k *checker) ecb(pos token.Pos, fn *types.Func, b ast.Expr, direction string) {
	if b == nil {
		k.add(pos, fn, valueArg, direction, k.rule("block-unknown"))
		return
	}
	switch k.blockOrigin(b, 0) {
	case "aes":
		k.add(pos, fn, "block: "+types.ExprString(b), direction, k.rule("ecb"))
	case "", "other":
		k.add(pos, fn, "block: "+types.ExprString(b), direction, k.rule("block-unknown"))
	}
}

// blockOrigin returns "aes" for a block from crypto/aes.NewCipher,
// "reported" for one from a constructor another rule reports, "other" for a
// value of a concrete type, and "" when it can't tell. crypto/aes.NewCipher
// returns an interface, and its block type is internal, so a value of a
// concrete type is never the module's AES.
func (k *checker) blockOrigin(e ast.Expr, depth int) string {
	if depth > maxDepth {
		return ""
	}
	e = ast.Unparen(e)
	// A call with several results, such as aes.NewCipher's, has a tuple
	// type, which says nothing about the block.
	if t := k.pass.TypesInfo.TypeOf(e); t != nil && !types.IsInterface(t) {
		if _, ok := t.(*types.Tuple); !ok {
			return "other"
		}
	}
	switch e := e.(type) {
	case *ast.CallExpr:
		// A conversion to an interface, such as encrypter(b), keeps the
		// block.
		if k.pass.TypesInfo.Types[e.Fun].IsType() && len(e.Args) == 1 {
			return k.blockOrigin(e.Args[0], depth+1)
		}
		fn, ok := typeutil.Callee(k.pass.TypesInfo, e).(*types.Func)
		if !ok || fn.Pkg() == nil {
			return ""
		}
		if fn.FullName() == "crypto/aes.NewCipher" {
			return "aes"
		}
		if _, ok := policy.RuleFor(fn.Pkg().Path(), symbolName(fn), k.cfg.Deps); ok {
			return "reported"
		}
	case *ast.Ident:
		if v := localVar(k.pass, e); v != nil {
			if rhs := k.locals.value(v); rhs != nil {
				return k.blockOrigin(rhs, depth+1)
			}
		}
	}
	return ""
}

// gcm reports an AEAD with caller-chosen nonces that encrypts, or that may.
// The Security Policy allows it for decryption, so an AEAD that a local
// variable holds and that only Open uses isn't reported.
func (k *checker) gcm(c inspector.Cursor, call *ast.CallExpr, pos token.Pos, fn *types.Func) {
	if call == nil {
		k.add(pos, fn, valueArg, "", k.rule("gcm-unknown"))
		return
	}
	var lhs ast.Expr
	switch p := c.Parent().Node().(type) {
	case *ast.AssignStmt:
		if len(p.Rhs) == 1 && p.Rhs[0] == c.Node() {
			lhs = p.Lhs[0]
		}
	case *ast.ValueSpec:
		if len(p.Values) == 1 && p.Values[0] == c.Node() {
			lhs = p.Names[0]
		}
	}
	id, ok := lhs.(*ast.Ident)
	if ok && id.Name == "_" {
		return // The AEAD is never used.
	}
	var v *types.Var
	if ok {
		v = localVar(k.pass, id)
	}
	switch {
	case v == nil || len(k.locals.assigns[v]) != 1:
		k.add(pos, fn, "", "", k.rule("gcm-unknown"))
	case slices.Contains(k.locals.methods[v], "Seal"):
		// It encrypts, whatever else happens to it.
		k.add(pos, fn, "", "encrypt", k.rule("gcm-nonce"))
	case k.locals.escapes[v]:
		k.add(pos, fn, "", "", k.rule("gcm-unknown"))
	}
}

// params checks the deciding arguments of an HMAC, HKDF, or PBKDF2 call. A
// value below its minimum is reported under that parameter's rule. When
// none is, and no hash argument is reported by another rule, values fipsy
// can't resolve are reported together.
func (k *checker) params(pos token.Pos, fn *types.Func, call *ast.CallExpr, check policy.ParamCheck) {
	if check.Forwards {
		if _, ok := policy.RuleFor(fn.Pkg().Path(), symbolName(fn), k.cfg.Deps); ok {
			return // Not forwarding at this version, so it's reported already.
		}
	}
	if call == nil {
		k.add(pos, fn, valueArg, "", k.rule(check.Unknown))
		return
	}
	var bad, unknown []string
	var rules []string
	reported := false
	for _, p := range check.Covering(k.cfg.Module) {
		if p.Index >= len(call.Args) {
			continue
		}
		e := call.Args[p.Index]
		desc := p.Name + ": " + types.ExprString(e)
		switch p.Kind {
		case policy.ParamHash:
			switch k.hashKind(e, 0) {
			case hashNotApproved:
				bad, rules = append(bad, desc), append(rules, p.Rule)
			case hashReported:
				reported = true
			case hashUnknown:
				unknown = append(unknown, desc)
			}
		case policy.ParamBytes:
			n, ok := k.byteLen(e, 0)
			switch {
			case !ok:
				unknown = append(unknown, desc)
			case n < p.Min:
				bad, rules = append(bad, p.Name+": "+strconv.Itoa(n)+" bytes"), append(rules, p.Rule)
			}
		case policy.ParamInt:
			n, ok := k.intValue(e, 0)
			switch {
			case !ok:
				unknown = append(unknown, desc)
			case n < p.Min:
				bad, rules = append(bad, p.Name+": "+strconv.Itoa(n)), append(rules, p.Rule)
			}
		}
	}
	for i := range bad {
		k.add(pos, fn, bad[i], "", k.rule(rules[i]))
	}
	if len(bad) == 0 && !reported && len(unknown) > 0 {
		k.add(pos, fn, strings.Join(unknown, ", "), "", k.rule(check.Unknown))
	}
}

// Kinds of a hash constructor argument.
const (
	hashApproved = iota
	// hashReported is a hash another rule reports, such as sha1.New.
	hashReported
	// hashNotApproved is a standard library hash that no rule reports and
	// that isn't SHA-2 or SHA-3, such as fnv.New128. Any other constructor
	// is unknown, wherever it's from.
	hashNotApproved
	hashUnknown
)

// hashKind classifies a hash constructor: a function such as sha256.New, a
// method value such as crypto.SHA256.New, a function literal that returns
// one's result, or a local variable holding one.
func (k *checker) hashKind(e ast.Expr, depth int) int {
	if depth > maxDepth {
		return hashUnknown
	}
	switch e := ast.Unparen(e).(type) {
	case *ast.FuncLit:
		if len(e.Body.List) == 1 {
			if ret, ok := e.Body.List[0].(*ast.ReturnStmt); ok && len(ret.Results) == 1 {
				if call, ok := ast.Unparen(ret.Results[0]).(*ast.CallExpr); ok && len(call.Args) == 0 {
					return k.hashKind(call.Fun, depth+1)
				}
			}
		}
	case *ast.SelectorExpr:
		fn := funcOf(k.pass, e.Sel)
		if fn != nil && fn.FullName() == hashNew {
			_, name := hashArgument(k.pass, e, fn)
			if _, ok := policy.HashRule(name, k.cfg.Deps, k.cfg.Packages); ok {
				return hashReported
			}
			return hashApproved
		}
		if fn != nil {
			return k.hashFunc(fn)
		}
	case *ast.Ident:
		if fn := funcOf(k.pass, e); fn != nil {
			return k.hashFunc(fn)
		}
		if v := localVar(k.pass, e); v != nil {
			if rhs := k.locals.value(v); rhs != nil {
				return k.hashKind(rhs, depth+1)
			}
		}
	}
	return hashUnknown
}

func (k *checker) hashFunc(fn *types.Func) int {
	_, reported := policy.RuleFor(fn.Pkg().Path(), symbolName(fn), k.cfg.Deps)
	switch {
	case reported:
		return hashReported
	case policy.ApprovedHashFunc(fn.FullName()):
		return hashApproved
	case policy.NotApprovedHashFunc(fn.FullName()):
		return hashNotApproved
	}
	return hashUnknown
}

// byteLen returns len of a slice or array, when it's known
// statically: a [N]byte, make([]byte, N), []byte("..."), a slice
// literal, a constant slice of one of these, nil, or a local variable
// assigned one of these once.
func (k *checker) byteLen(e ast.Expr, depth int) (int, bool) {
	if depth > maxDepth {
		return 0, false
	}
	e = ast.Unparen(e)
	tv, ok := k.pass.TypesInfo.Types[e]
	if !ok {
		return 0, false
	}
	if tv.IsNil() {
		return 0, true
	}
	if a, ok := tv.Type.Underlying().(*types.Array); ok {
		return int(a.Len()), true
	}
	switch e := e.(type) {
	case *ast.Ident:
		if v := localVar(k.pass, e); v != nil {
			if rhs := k.locals.value(v); rhs != nil {
				return k.byteLen(rhs, depth+1)
			}
		}
	case *ast.CallExpr:
		if k.pass.TypesInfo.Types[e.Fun].IsType() && len(e.Args) == 1 {
			return k.conversionLen(tv.Type, e.Args[0], depth)
		}
		if b, ok := typeutil.Callee(k.pass.TypesInfo, e).(*types.Builtin); ok && b.Name() == "make" && len(e.Args) >= 2 {
			return k.intValue(e.Args[1], depth+1)
		}
	case *ast.CompositeLit:
		if slices.ContainsFunc(e.Elts, func(x ast.Expr) bool { _, ok := x.(*ast.KeyValueExpr); return ok }) {
			return 0, false
		}
		return len(e.Elts), true
	case *ast.SliceExpr:
		n, ok := k.byteLen(e.X, depth+1)
		if !ok {
			return 0, false
		}
		lo, hi := 0, n
		if e.Low != nil {
			if lo, ok = k.intValue(e.Low, depth+1); !ok {
				return 0, false
			}
		}
		if e.High != nil {
			if hi, ok = k.intValue(e.High, depth+1); !ok {
				return 0, false
			}
		}
		if lo < 0 || lo > hi || hi > n {
			return 0, false
		}
		return hi - lo, true
	}
	return 0, false
}

// conversionLen returns the length of the conversion of x to type t. A
// constant string has its length in bytes as []byte and in runes as
// []rune. A slice converted to a slice of the same element type keeps its
// length. Other conversions are unknown.
func (k *checker) conversionLen(t types.Type, x ast.Expr, depth int) (int, bool) {
	to, ok := t.Underlying().(*types.Slice)
	if !ok {
		return 0, false
	}
	elem, _ := to.Elem().Underlying().(*types.Basic)
	if c := k.pass.TypesInfo.Types[x].Value; c != nil && c.Kind() == constant.String && elem != nil {
		switch elem.Kind() {
		case types.Byte:
			return len(constant.StringVal(c)), true
		case types.Rune:
			return utf8.RuneCountInString(constant.StringVal(c)), true
		}
		return 0, false
	}
	if from, ok := k.pass.TypesInfo.TypeOf(x).Underlying().(*types.Slice); ok && types.Identical(from.Elem(), to.Elem()) {
		return k.byteLen(x, depth+1)
	}
	return 0, false
}

// intValue returns an integer that's a constant, len of a byte slice whose
// length is known, or a local variable assigned one of these once.
func (k *checker) intValue(e ast.Expr, depth int) (int, bool) {
	if depth > maxDepth {
		return 0, false
	}
	e = ast.Unparen(e)
	if c := k.pass.TypesInfo.Types[e].Value; c != nil {
		n, exact := constant.Int64Val(constant.ToInt(c))
		return int(n), exact
	}
	switch e := e.(type) {
	case *ast.Ident:
		if v := localVar(k.pass, e); v != nil {
			if rhs := k.locals.value(v); rhs != nil {
				return k.intValue(rhs, depth+1)
			}
		}
	case *ast.CallExpr:
		if b, ok := typeutil.Callee(k.pass.TypesInfo, e).(*types.Builtin); ok && b.Name() == "len" && len(e.Args) == 1 {
			return k.byteLen(e.Args[0], depth+1)
		}
	}
	return 0, false
}

// funPos returns the position of the called function's name.
func funPos(call *ast.CallExpr) token.Pos {
	switch f := ast.Unparen(call.Fun).(type) {
	case *ast.SelectorExpr:
		return f.Sel.Pos()
	case *ast.IndexExpr:
		return funPos(&ast.CallExpr{Fun: f.X})
	case *ast.IndexListExpr:
		return funPos(&ast.CallExpr{Fun: f.X})
	}
	return call.Fun.Pos()
}

// callAt returns the call whose function the identifier at c names,
// directly or through a package selector, type arguments, or parentheses.
func callAt(c inspector.Cursor) (inspector.Cursor, bool) {
	n := c.Node()
	p := c.Parent()
	if sel, ok := p.Node().(*ast.SelectorExpr); ok && sel.Sel == n {
		n, p = sel, p.Parent()
	}
	switch x := p.Node().(type) {
	case *ast.IndexExpr:
		if x.X == n {
			n, p = x, p.Parent()
		}
	case *ast.IndexListExpr:
		if x.X == n {
			n, p = x, p.Parent()
		}
	}
	for {
		paren, ok := p.Node().(*ast.ParenExpr)
		if !ok {
			break
		}
		n, p = paren, p.Parent()
	}
	if call, ok := p.Node().(*ast.CallExpr); ok && call.Fun == n {
		return p, true
	}
	return inspector.Cursor{}, false
}
