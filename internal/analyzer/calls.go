package analyzer

import (
	"fmt"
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
	// why says, for each nil, what kind of assignment it is, for a trace.
	assigns map[*types.Var][]ast.Expr
	why     map[*types.Var][]string
	// methods lists the methods called on the variable.
	methods map[*types.Var][]string
	// escapes is set when the variable is used other than as the receiver
	// of a method call, such as passed to a function or returned.
	escapes map[*types.Var]bool
	// reads counts the variable's uses other than assignments to it.
	reads map[*types.Var]int
	// uses holds every identifier that uses the variable, including
	// assignments to it.
	uses map[*types.Var][]inspector.Cursor
	// results holds the functions' named results, which a bare return
	// returns.
	results map[*types.Var]bool
}

func newLocals(pass *analysis.Pass, in *inspector.Inspector) *locals {
	l := &locals{
		assigns: map[*types.Var][]ast.Expr{}, why: map[*types.Var][]string{}, methods: map[*types.Var][]string{},
		escapes: map[*types.Var]bool{}, reads: map[*types.Var]int{}, uses: map[*types.Var][]inspector.Cursor{},
		results: map[*types.Var]bool{},
	}
	for c := range in.Root().Preorder((*ast.FuncType)(nil)) {
		if res := c.Node().(*ast.FuncType).Results; res != nil {
			for _, f := range res.List {
				for _, name := range f.Names {
					if v, ok := pass.TypesInfo.Defs[name].(*types.Var); ok {
						l.results[v] = true
					}
				}
			}
		}
	}
	// A type switch's case variables have no identifier that defines them:
	// each takes the switched value.
	for c := range in.Root().Preorder((*ast.CaseClause)(nil)) {
		if v, ok := pass.TypesInfo.Implicits[c.Node()].(*types.Var); ok {
			l.assign(v, nil, "a type switch's case variable")
		}
	}
	for c := range in.Root().Preorder((*ast.Ident)(nil)) {
		id := c.Node().(*ast.Ident)
		v := localVar(pass, id)
		if v == nil {
			continue
		}
		if _, ok := pass.TypesInfo.Uses[id]; ok {
			l.uses[v] = append(l.uses[v], c)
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
				why := "changed by an assignment operator, such as +="
				var value ast.Expr
				if p.Tok == token.DEFINE || p.Tok == token.ASSIGN {
					value, why = valueAt(p.Rhs, len(p.Lhs), i), "a result of a call with several results"
				}
				l.assign(v, value, why)
				continue
			}
		case *ast.ValueSpec:
			if i := slices.Index(p.Names, id); i >= 0 && n == id {
				why := "a result of a call with several results"
				if len(p.Values) == 0 {
					why = "declared without a value"
				}
				l.assign(v, valueAt(p.Values, len(p.Names), i), why)
				continue
			}
		case *ast.IncDecStmt:
			l.assign(v, nil, "changed by ++ or --")
			continue
		case *ast.UnaryExpr:
			if p.Op == token.AND {
				l.assign(v, nil, "its address is taken, so code can change it")
				l.escapes[v] = true
				continue
			}
		case *ast.RangeStmt:
			if p.Key == n || p.Value == n {
				l.assign(v, nil, "a range variable")
				continue
			}
		case *ast.SelectorExpr:
			// A pointer method of a variable that isn't a pointer takes its
			// address, as &v does, so the method can assign to it.
			if p.X == n && takesAddress(pass, p, v) {
				l.assign(v, nil, "a pointer method's receiver, so the method can change it")
			}
			if call, ok := pc.Parent().Node().(*ast.CallExpr); ok && p.X == n && call.Fun == p {
				l.methods[v] = append(l.methods[v], p.Sel.Name)
				l.reads[v]++
				continue
			}
		}
		if _, ok := pass.TypesInfo.Defs[id]; ok && n == id {
			why := "a type switch variable"
			switch {
			case l.results[v]:
				why = "a named result"
			case pc.Node() != nil:
				if _, ok := pc.Node().(*ast.Field); ok {
					why = "a parameter"
				}
			}
			l.assign(v, nil, why)
			continue
		}
		l.escapes[v] = true
		l.reads[v]++
	}
	return l
}

// assign records an assignment to v of value, or of nil with why, what kind
// of assignment it is.
func (l *locals) assign(v *types.Var, value ast.Expr, why string) {
	if value != nil {
		why = ""
	}
	l.assigns[v] = append(l.assigns[v], value)
	l.why[v] = append(l.why[v], why)
}

// takesAddress reports whether sel, a selector on variable v, is a method
// value or call whose pointer receiver takes v's address implicitly.
func takesAddress(pass *analysis.Pass, sel *ast.SelectorExpr, v *types.Var) bool {
	s, ok := pass.TypesInfo.Selections[sel]
	if !ok || s.Kind() != types.MethodVal {
		return false
	}
	recv := s.Obj().(*types.Func).Signature().Recv()
	_, ptrRecv := recv.Type().(*types.Pointer)
	_, ptrVar := v.Type().Underlying().(*types.Pointer)
	return ptrRecv && !ptrVar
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

// What a trace follows, as the check that reads the argument does.
const (
	// traceValue follows local variables, as most checks do.
	traceValue = iota
	// traceConst follows nothing: the check reads only a constant.
	traceConst
	// traceKey follows an RSA, ECDSA, or ECDH key as keyOrigin does.
	traceKey
	// traceDigest follows an ECDSA digest as digest does, and traceHash
	// the hash that made it, as heldHash does.
	traceDigest
	traceHash
)

// trace follows e, the argument of a call that the parameter name takes,
// to the expression that made its value, or to where fipsy stops, as the
// check that reads it would, by kind.
func (k *checker) trace(name string, e ast.Expr, kind int) policy.Trace {
	t := policy.Trace{Argument: name}
	for depth := 0; ; depth++ {
		e = ast.Unparen(e)
		p := k.pass.Fset.Position(e.Pos())
		t.Steps = append(t.Steps, policy.TraceStep{Expr: types.ExprString(e), File: p.Filename, Line: p.Line, Column: p.Column})
		next, stopped := k.traceNext(e, kind, depth)
		if t.Stopped = stopped; next == nil {
			return t
		}
		// The checks give up past this many steps, but an origin at the
		// limit still counts.
		if depth == maxDepth {
			t.Stopped = "fipsy follows at most " + strconv.Itoa(maxDepth) + " steps"
			return t
		}
		// For a digest, a call that leads on is h.Sum(nil), to the hash.
		if _, ok := e.(*ast.CallExpr); ok && kind == traceDigest {
			kind = traceHash
		}
		e = next
	}
}

// traceNext returns what a trace of kind follows e, depth steps in, to, or
// nil with why it stops there, which is empty at an origin.
func (k *checker) traceNext(e ast.Expr, kind, depth int) (next ast.Expr, stopped string) {
	switch x := e.(type) {
	case *ast.Ident:
		return k.traceVar(x, kind, depth)
	case *ast.SelectorExpr:
		s, ok := k.pass.TypesInfo.Selections[x]
		switch {
		case !ok || s.Kind() != types.FieldVal:
			// Another package's variable, such as crypto/rand.Reader, is
			// an origin: the checks know it by name.
			return nil, ""
		case kind == traceKey && x.Sel.Name == "PublicKey":
			return x.X, ""
		}
		return nil, "a field, which fipsy doesn't follow"
	case *ast.IndexExpr:
		return nil, "an element of a slice, array, or map, which fipsy doesn't follow"
	case *ast.UnaryExpr:
		if kind == traceKey && x.Op == token.AND {
			return x.X, ""
		}
	case *ast.StarExpr:
		if kind == traceKey {
			return x.X, ""
		}
	case *ast.TypeAssertExpr:
		if kind == traceKey {
			return x.X, ""
		}
	case *ast.SliceExpr:
		// A slice of a whole array or slice is all of it.
		if kind == traceDigest && x.Low == nil && x.High == nil && !x.Slice3 {
			return x.X, ""
		}
	case *ast.CallExpr:
		fn, ok := typeutil.Callee(k.pass.TypesInfo, x).(*types.Func)
		if !ok || fn.Pkg() == nil {
			return nil, ""
		}
		sel, isSel := ast.Unparen(x.Fun).(*ast.SelectorExpr)
		switch {
		case kind == traceKey && slices.Contains(publicMethods, fn.FullName()) && isSel:
			if s, ok := k.pass.TypesInfo.Selections[sel]; ok && s.Kind() == types.MethodExpr {
				if len(x.Args) == 1 {
					return x.Args[0], ""
				}
				return nil, ""
			}
			return sel.X, ""
		case kind == traceDigest && isSel && sel.Sel.Name == "Sum" && len(x.Args) == 1 && k.pass.TypesInfo.Types[x.Args[0]].IsNil():
			// A method, as digest requires: a package's Sum isn't a hash's.
			if s, ok := k.pass.TypesInfo.Selections[sel]; ok && s.Kind() == types.MethodVal {
				return sel.X, ""
			}
		}
	}
	return nil, ""
}

// traceVar returns the value a trace of kind follows id, depth steps in,
// to, or nil with why it stops there. keyKept follows a key's copies from
// depth, as keyOrigin does.
func (k *checker) traceVar(id *ast.Ident, kind, depth int) (next ast.Expr, stopped string) {
	v := localVar(k.pass, id)
	if v == nil {
		// The package's own variables aren't followed.
		if g, ok := k.pass.TypesInfo.Uses[id].(*types.Var); ok && !g.IsField() && g.Pkg() == k.pass.Pkg {
			return nil, "a package-level variable, which code anywhere in the package can change"
		}
		return nil, ""
	}
	a, why := k.locals.assigns[v], k.locals.why[v]
	switch {
	case kind == traceConst:
		return nil, "a variable: fipsy reads this value only from a constant at the call"
	case len(a) != 1:
		stopped = "assigned " + strconv.Itoa(len(a)) + " times"
		if i := slices.IndexFunc(why, func(w string) bool { return w != "" }); i >= 0 {
			stopped += ", and " + why[i]
		}
		return nil, stopped
	case a[0] == nil:
		return nil, why[0]
	case kind == traceKey && !k.keyKept(v, v, depth):
		return nil, "a use of the variable could change the key, so fipsy doesn't follow it"
	case kind == traceDigest && !k.digestKept(v):
		return nil, "a use of the variable could change the digest, so fipsy doesn't follow it"
	case kind == traceHash && !k.hashHeld(v):
		return nil, "a use of the variable could replace the hash, so fipsy doesn't follow it"
	}
	return a[0], ""
}

// traces traces each of a call's arguments, args as from operands, and its
// receiver, recv, if it has one. An argument is named as its argument check
// names it in a use's argument, such as "key length", or else by fn's
// parameter.
func (k *checker) traces(fn *types.Func, recv ast.Expr, args func(int) ast.Expr) []policy.Trace {
	var out []policy.Trace
	sig := fn.Signature()
	if recv != nil {
		kind := traceValue
		if r := sig.Recv(); r != nil && isKeyType(r.Type()) {
			kind = traceKey
		}
		out = append(out, k.trace("receiver", recv, kind))
	}
	params := sig.Params()
	for i := 0; args(i) != nil; i++ {
		name, kind := "argument "+strconv.Itoa(i+1), traceValue
		if j := min(i, params.Len()-1); j >= 0 {
			p := params.At(j)
			if p.Name() != "" && p.Name() != "_" {
				name = p.Name()
			}
			if c, ok := policy.ParamCheckFor(fn.FullName()); ok {
				if q := slices.IndexFunc(c.Params, func(q policy.Param) bool { return q.Index == i }); q >= 0 {
					name = c.Params[q].Name
				}
			}
			switch {
			case isKeyType(p.Type()):
				kind = traceKey
			// ECDSA's digest arguments, which digest checks.
			case fn.Pkg().Path() == "crypto/ecdsa" && (p.Name() == "hash" || p.Name() == "digest") && types.Identical(p.Type(), types.NewSlice(types.Typ[types.Byte])):
				kind = traceDigest
			}
		}
		out = append(out, k.trace(name, args(i), kind))
	}
	return out
}

// isKeyType reports whether t is an RSA, ECDSA, or ECDH key, or a pointer
// to one, which keyOrigin follows.
func isKeyType(t types.Type) bool {
	if p, ok := t.Underlying().(*types.Pointer); ok {
		t = p.Elem()
	}
	n, ok := types.Unalias(t).(*types.Named)
	if !ok || n.Obj().Pkg() == nil {
		return false
	}
	switch n.Obj().Pkg().Path() {
	case "crypto/rsa", "crypto/ecdsa", "crypto/ecdh":
		return n.Obj().Name() == "PrivateKey" || n.Obj().Name() == "PublicKey"
	}
	return false
}

// localVar returns the local variable id names, or nil.
func localVar(pass *analysis.Pass, id *ast.Ident) *types.Var {
	v, ok := pass.TypesInfo.ObjectOf(id).(*types.Var)
	// A dot import names another package's variable without a selector.
	if !ok || v.IsField() || v.Pkg() != pass.Pkg || v.Parent() == nil || v.Parent() == pass.Pkg.Scope() || v.Parent() == types.Universe {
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
	// addUnresolved is add for a use of a rule for values fipsy can't
	// resolve, with the names of those values and the values it resolved
	// to allowed ones, for policy.UnresolvedReason.
	addUnresolved func(pos token.Pos, fn *types.Func, arg, direction string, r policy.Rule, unresolved []string, known []policy.Known)
	// open checks the package as an importer of the exported API may run
	// it (Config.Open): the programs' settings for cryptocustomrand,
	// crypto/rand.Reader, and hash registrations don't hold.
	open bool
}

func (k *checker) rule(id string) policy.Rule {
	r, ok := policy.RuleByID(id)
	if !ok {
		panic("analyzer: no rule " + id)
	}
	return r
}

// Results of checking a use's arguments, for whether it can be approved.
const (
	// argsUnchecked is a function with no argument checks.
	argsUnchecked = iota
	// argsPassed is a use whose every argument check resolved its value
	// and found it allowed.
	argsPassed
	// argsNotPassed is a use with a finding, or one a check can't vouch
	// for. use returns it after every check but params, the only one that
	// reports a pass, so a new check can't approve a use by accident.
	argsNotPassed
)

// use checks a reference to fn at the identifier at cursor c: a call, or a
// function value such as newHMAC := hmac.New. A function value's arguments
// aren't known, so rules that depend on them report unknown. It returns
// whether the arguments passed every check. A service that relies on the
// module's DRBG doesn't pass in a program whose randomness a test can
// replace.
func (k *checker) use(c inspector.Cursor, fn *types.Func) int {
	r := k.checkUse(c, fn)
	if r != argsNotPassed && slices.Contains(drbgServices, fn.FullName()) && k.testRandom() {
		return argsNotPassed
	}
	return r
}

// drbgServices are the approved services whose output comes from the
// module's DRBG: key generation, ECDSA and hedged ML-DSA signatures, ML-KEM
// encapsulation, and GCM with random nonces. A shared secret from an ECDH
// key relies on the key's generation, which moduleRandom checks.
var drbgServices = []string{
	"crypto/rsa.GenerateKey", "crypto/rsa.GenerateMultiPrimeKey",
	"crypto/ecdsa.GenerateKey", "crypto/ecdsa.SignASN1", "crypto/ecdsa.Sign", "(*crypto/ecdsa.PrivateKey).Sign",
	"crypto/ed25519.GenerateKey", "golang.org/x/crypto/ed25519.GenerateKey",
	"(crypto/ecdh.Curve).GenerateKey",
	"crypto/mldsa.GenerateKey", "(*crypto/mldsa.PrivateKey).Sign",
	"crypto/mlkem.GenerateKey768", "crypto/mlkem.GenerateKey1024",
	"(*crypto/mlkem.EncapsulationKey768).Encapsulate", "(*crypto/mlkem.EncapsulationKey1024).Encapsulate",
	"crypto/cipher.NewGCMWithRandomNonce",
}

// testRandom reports whether a test binary that links the package can call
// testing/cryptotest.SetGlobalRandom, which replaces the module's DRBG output
// with a deterministic stream for the rest of a test. With module v1.0.0 or
// v1.0.1, it panics first
// (https://github.com/golang/go/blob/go1.27.5/src/crypto/internal/rand/rand_fips140v1.0.go).
// Without the scanner's programs, as in fipsy-vet, a package that imports
// testing/cryptotest counts.
func (k *checker) testRandom() bool {
	if k.cfg.Module == "v1.0.0" || k.cfg.Module == "v1.0.1" {
		return false
	}
	if k.cfg.TestRandom != nil {
		return k.cfg.TestRandom[k.pass.Pkg.Path()]
	}
	return imports(k.pass.Pkg, "testing/cryptotest", map[*types.Package]bool{})
}

// imports reports whether pkg imports the package at path, directly or not.
func imports(pkg *types.Package, path string, seen map[*types.Package]bool) bool {
	if seen[pkg] {
		return false
	}
	seen[pkg] = true
	for _, p := range pkg.Imports() {
		if p.Path() == path || imports(p, path, seen) {
			return true
		}
	}
	return false
}

func (k *checker) checkUse(c inspector.Cursor, fn *types.Func) int {
	id := c.Node().(*ast.Ident)
	pos := id.Pos()
	var call *ast.CallExpr
	callCursor, isCall := callAt(c)
	if isCall {
		call = callCursor.Node().(*ast.CallExpr)
		pos = funPos(call)
	}
	recv, arg := k.operands(c, id, call)
	switch name := fn.FullName(); name {
	case "crypto/cipher.NewCFBEncrypter":
		k.add(pos, fn, "", "encrypt", k.rule("cfb"))
	case "crypto/cipher.NewCFBDecrypter":
		k.add(pos, fn, "", "decrypt", k.rule("cfb"))
	case "crypto/cipher.NewOFB":
		k.add(pos, fn, "", "", k.rule("ofb"))
	// NewGCMWithRandomNonce needs no check: it returns an error for any
	// block but AES, so it never runs GCM outside the module. It's
	// approved only over a block from aes.NewCipher, so it does run.
	case "crypto/cipher.NewGCMWithRandomNonce":
		if !isCall {
			break
		}
		if origin, gen := k.blockOrigin(arg(0), 0); origin == "aes" && k.aesKey(gen) {
			return argsPassed
		}
	// NewCipher makes a key schedule, not a service, so it's never
	// approved, but where its key comes from decides whether a mode over
	// its block can be (aesKey).
	case "crypto/aes.NewCipher":
		if isCall {
			if rule, desc := k.secretOrigin(arg(0)); rule != "" {
				k.add(pos, fn, "key: "+desc, "", k.rule(rule))
			}
		}
	case "crypto/cipher.NewCBCEncrypter", "crypto/cipher.NewCBCDecrypter", "crypto/cipher.NewCTR":
		if k.block(pos, fn, arg(0), "") {
			return argsPassed
		}
	case "crypto/cipher.NewGCM", "crypto/cipher.NewGCMWithNonceSize", "crypto/cipher.NewGCMWithTagSize":
		aes := k.block(pos, fn, arg(0), "")
		// Only NewGCM's default nonce and tag sizes are in the table.
		if k.gcm(callCursor, call, pos, fn) && aes && name == "crypto/cipher.NewGCM" {
			return argsPassed
		}
	case "(crypto/cipher.Block).Encrypt", "(crypto/cipher.Block).Decrypt":
		k.ecb(pos, fn, recv, blockDirection(fn))
	case "crypto/hpke.AES128GCM", "crypto/hpke.AES256GCM":
		k.hpkeGCM(callCursor, call, pos, fn, "")
	// With module v1.0.0 or v1.0.1, mldsa-unavailable reports it, so it
	// isn't approved whatever this returns.
	case "crypto/mldsa.GenerateKey":
		if isCall && k.madeBy(arg(0), policy.MLDSAParameters, 0) != "" {
			return argsPassed
		}
	// Signing reads the module's DRBG, ignoring any io.Reader.
	case "(*crypto/mldsa.PrivateKey).Sign":
		if isCall && k.mldsaOpts(arg(2)) {
			return argsPassed
		}
	case "(*crypto/mldsa.PrivateKey).SignDeterministic":
		if isCall && k.mldsaOpts(arg(1)) {
			return argsPassed
		}
	case "crypto/sha3.SumSHAKE128", "crypto/sha3.SumSHAKE256":
		if n, ok := k.intValue(arg(1), 0); isCall && ok && policy.XOFLength(n) {
			return argsPassed
		}
	case "golang.org/x/crypto/sha3.ShakeSum128", "golang.org/x/crypto/sha3.ShakeSum256":
		if n, ok := k.byteLen(arg(0), 0); isCall && ok && policy.XOFLength(n) {
			return argsPassed
		}
	case "(*crypto/sha3.SHAKE).Read":
		if isCall && k.xofRead(callCursor, recv, arg(0)) {
			return argsPassed
		}
	case "crypto/hpke.NewAEAD", "crypto/hpke.NewKEM":
		k.hpkeID(callCursor, call, pos, fn)
	default:
		if check, ok := policy.ParamCheckFor(name); ok {
			return k.params(pos, fn, call, check)
		}
		if r := k.publicKey(pos, fn, recv, arg); r != argsUnchecked {
			return r
		}
		// An interface the program declares can hold an AES block too,
		// such as interface{ Encrypt(dst, src []byte) }.
		if isBlockMethod(fn) {
			k.ecb(pos, fn, recv, blockDirection(fn))
			return argsNotPassed
		}
		return argsUnchecked
	}
	return argsNotPassed
}

// operands returns the receiver and arguments of the use of fn at the
// identifier id at cursor c. For a method expression, such as
// cipher.Block.Encrypt(b, dst, src), the receiver is the first argument. A
// function value has no arguments: arg returns nil, as it does past the
// last argument.
func (k *checker) operands(c inspector.Cursor, id *ast.Ident, call *ast.CallExpr) (recv ast.Expr, arg func(int) ast.Expr) {
	var args []ast.Expr
	if call != nil {
		args = call.Args
	}
	if sel, ok := c.Parent().Node().(*ast.SelectorExpr); ok && sel.Sel == id {
		if s, ok := k.pass.TypesInfo.Selections[sel]; ok {
			switch s.Kind() {
			case types.MethodVal:
				recv = sel.X
			case types.MethodExpr:
				if len(args) > 0 {
					recv, args = args[0], args[1:]
				}
			}
		}
	}
	return recv, func(i int) ast.Expr {
		if i < len(args) {
			return args[i]
		}
		return nil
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

func blockDirection(fn *types.Func) string {
	if fn.Name() == "Decrypt" {
		return "decrypt"
	}
	return "encrypt"
}

// valueArg describes the arguments of a function value.
const valueArg = policy.UnresolvedArguments + ": function value"

// block reports a mode over a cipher.Block that may not be AES. A block
// another rule already reports, such as DES, isn't reported again. b is nil
// for a function value. It returns whether the block is from
// crypto/aes.NewCipher with a key that aesKey accepts.
func (k *checker) block(pos token.Pos, fn *types.Func, b ast.Expr, direction string) bool {
	if b == nil {
		k.add(pos, fn, valueArg, direction, k.rule("block-unknown"))
		return false
	}
	switch origin, gen := k.blockOrigin(b, 0); origin {
	case "aes":
		return k.aesKey(gen)
	case "other":
		k.add(pos, fn, "block: "+types.ExprString(b), direction, k.rule("mode-non-aes"))
	case "":
		k.add(pos, fn, "block: "+types.ExprString(b), direction, k.rule("block-unknown"))
	}
	return false
}

// ecb reports Encrypt or Decrypt on an AES block, or on a block that may be
// AES. A value of a concrete type reaches (cipher.Block).Encrypt only by
// embedding a cipher.Block, which may be AES, so it's unknown.
func (k *checker) ecb(pos token.Pos, fn *types.Func, b ast.Expr, direction string) {
	if b == nil {
		k.add(pos, fn, valueArg, direction, k.rule("block-unknown"))
		return
	}
	switch origin, _ := k.blockOrigin(b, 0); origin {
	case "aes":
		k.add(pos, fn, "block: "+types.ExprString(b), direction, k.rule("ecb"))
	case "", "other":
		k.add(pos, fn, "block: "+types.ExprString(b), direction, k.rule("block-unknown"))
	}
}

// blockOrigin returns "aes" for a block from crypto/aes.NewCipher, with
// that call, "reported" for one from a constructor another rule reports,
// "other" for a value of a concrete type, and "" when it can't tell.
// crypto/aes.NewCipher returns an interface, and its block type is
// internal, so a value of a concrete type is never the module's AES.
func (k *checker) blockOrigin(e ast.Expr, depth int) (origin string, gen *ast.CallExpr) {
	if depth > maxDepth {
		return "", nil
	}
	e = ast.Unparen(e)
	// A call with several results, such as aes.NewCipher's, has a tuple
	// type, which says nothing about the block.
	if t := k.pass.TypesInfo.TypeOf(e); t != nil && !types.IsInterface(t) {
		if _, ok := t.(*types.Tuple); !ok {
			return "other", nil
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
			return "", nil
		}
		if fn.FullName() == "crypto/aes.NewCipher" {
			return "aes", e
		}
		if _, ok := policy.RuleFor(fn.Pkg().Path(), symbolName(fn), k.cfg.Deps); ok {
			return "reported", nil
		}
	case *ast.Ident:
		if v := localVar(k.pass, e); v != nil {
			if rhs := k.locals.value(v); rhs != nil {
				return k.blockOrigin(rhs, depth+1)
			}
		}
	}
	return "", nil
}

// aesKey reports whether gen, a call of crypto/aes.NewCipher, has a key
// that secretOrigin doesn't report. The call's own use reports it.
func (k *checker) aesKey(gen *ast.CallExpr) bool {
	if len(gen.Args) != 1 {
		return false
	}
	rule, _ := k.secretOrigin(gen.Args[0])
	return rule == ""
}

// gcm reports an AEAD with caller-chosen nonces that encrypts, or that may.
// The Security Policy allows it for decryption, so an AEAD that a local
// variable holds and that only Open uses isn't reported, and neither is one
// that nothing uses. It returns whether the AEAD only decrypts: Open uses
// it, and nothing else can. Parentheses around the call don't change it,
// and neither does assigning the variable to the blank identifier.
func (k *checker) gcm(c inspector.Cursor, call *ast.CallExpr, pos token.Pos, fn *types.Func) bool {
	if call == nil {
		k.add(pos, fn, valueArg, "", k.rule("gcm-unknown"))
		return false
	}
	c = outerParen(c)
	var lhs ast.Expr
	switch p := c.Parent().Node().(type) {
	case *ast.ExprStmt:
		return false // The AEAD is never used, so it's no finding but no service.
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
		return false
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
	case k.usedOtherwise(v):
		k.add(pos, fn, "", "", k.rule("gcm-unknown"))
	default:
		return slices.Contains(k.locals.methods[v], "Open")
	}
	return false
}

// usedOtherwise reports whether v, a local variable, is used other than as
// the receiver of a method call, as locals.methods records them, or by
// assignment to the blank identifier, which doesn't use it.
func (k *checker) usedOtherwise(v *types.Var) bool {
	if !k.locals.escapes[v] {
		return false
	}
	for _, u := range k.locals.uses[v] {
		u = outerParen(u)
		if isDiscard(u) {
			continue
		}
		if sel, ok := u.Parent().Node().(*ast.SelectorExpr); ok && sel.X == u.Node() {
			if call, ok := u.Parent().Parent().Node().(*ast.CallExpr); ok && call.Fun == sel {
				continue
			}
		}
		return true
	}
	return false
}

// hpkeSinks are the crypto/hpke functions that take an AEAD, with the
// AEAD's argument index and the direction the call uses it in.
var hpkeSinks = map[string]struct {
	index     int
	direction string
}{
	"crypto/hpke.Seal":         {2, "encrypt"},
	"crypto/hpke.NewSender":    {2, "encrypt"},
	"crypto/hpke.Open":         {2, "decrypt"},
	"crypto/hpke.NewRecipient": {3, "decrypt"},
}

// hpkeSink reports the direction of the HPKE call that takes the
// expression at c as its AEAD, or false when c isn't one's AEAD argument.
func (k *checker) hpkeSink(c inspector.Cursor) (string, bool) {
	call, ok := c.Parent().Node().(*ast.CallExpr)
	if !ok {
		return "", false
	}
	fn, ok := typeutil.Callee(k.pass.TypesInfo, call).(*types.Func)
	if !ok {
		return "", false
	}
	s, ok := hpkeSinks[fn.FullName()]
	if !ok || s.index >= len(call.Args) || call.Args[s.index] != c.Node() {
		return "", false
	}
	return s.direction, true
}

// outerParen returns the cursor of the outermost parentheses around the
// expression at c, or c when there are none.
func outerParen(c inspector.Cursor) inspector.Cursor {
	for {
		if _, ok := c.Parent().Node().(*ast.ParenExpr); !ok {
			return c
		}
		c = c.Parent()
	}
}

// isDiscard reports whether the expression at c is assigned to the blank
// identifier, as in _ = aead or var _ hpke.AEAD = aead, which doesn't use
// it.
func isDiscard(c inspector.Cursor) bool {
	var lhs ast.Expr
	switch p := c.Parent().Node().(type) {
	case *ast.AssignStmt:
		if p.Tok == token.ASSIGN {
			lhs = boundTo(p.Lhs, p.Rhs, c.Node())
		}
	case *ast.ValueSpec:
		lhs = boundTo(identExprs(p.Names), p.Values, c.Node())
	}
	id, ok := lhs.(*ast.Ident)
	return ok && id.Name == "_"
}

// identExprs returns names as expressions.
func identExprs(names []*ast.Ident) []ast.Expr {
	var e []ast.Expr
	for _, n := range names {
		e = append(e, n)
	}
	return e
}

// hpkeDirection returns how the AEAD that the call at c makes is used:
// "encrypt" if any use encrypts, "decrypt" if every use only decrypts, or
// "" when fipsy can't follow it. It's followed into an HPKE call directly,
// or through a local variable assigned once.
func (k *checker) hpkeDirection(c inspector.Cursor) string {
	c = outerParen(c)
	if d, ok := k.hpkeSink(c); ok {
		return d
	}
	if isIDCall(c) {
		return "decrypt" // Only its ID is used.
	}
	var lhs ast.Expr
	switch p := c.Parent().Node().(type) {
	case *ast.ExprStmt:
		return "decrypt" // The AEAD is never used.
	case *ast.AssignStmt:
		lhs = boundTo(p.Lhs, p.Rhs, c.Node())
	case *ast.ValueSpec:
		lhs = boundTo(identExprs(p.Names), p.Values, c.Node())
	}
	id, ok := lhs.(*ast.Ident)
	if ok && id.Name == "_" {
		return "decrypt" // The AEAD is never used.
	}
	var v *types.Var
	if ok {
		v = localVar(k.pass, id)
	}
	if v == nil || len(k.locals.assigns[v]) != 1 {
		return ""
	}
	direction := "decrypt"
	for _, u := range k.locals.uses[v] {
		u = outerParen(u)
		d, ok := k.hpkeSink(u)
		switch {
		case d == "encrypt":
			return d // It encrypts, whatever else happens to it.
		case !ok && !isIDCall(u) && !isDiscard(u):
			direction = ""
		}
	}
	return direction
}

// boundTo returns the name in lhs that value v, one of rhs, is assigned
// to: the name at v's index when each name has a value, or the first name
// when v is the only value, which for a call returning several is its
// first result. It returns nil when v isn't in rhs.
func boundTo(lhs, rhs []ast.Expr, v ast.Node) ast.Expr {
	i := slices.IndexFunc(rhs, func(e ast.Expr) bool { return e == v })
	switch {
	case i < 0 || len(lhs) == 0:
		return nil
	case len(lhs) == len(rhs):
		return lhs[i]
	case len(rhs) == 1:
		return lhs[0]
	}
	return nil
}

// isIDCall reports whether the expression at c is the receiver of an ID
// method call, such as aead.ID() or (aead.ID)(), which doesn't use the
// algorithm.
func isIDCall(c inspector.Cursor) bool {
	sel, ok := c.Parent().Node().(*ast.SelectorExpr)
	if !ok || sel.X != c.Node() || sel.Sel.Name != "ID" {
		return false
	}
	f := outerParen(c.Parent())
	call, ok := f.Parent().Node().(*ast.CallExpr)
	return ok && call.Fun == f.Node()
}

// hpkeGCM checks an HPKE AES-GCM AEAD made at the call at c, or by a
// function value when call is nil. With module v1.0.x, it can decrypt but
// not encrypt. arg is the argument that chose AES-GCM, if any.
func (k *checker) hpkeGCM(c inspector.Cursor, call *ast.CallExpr, pos token.Pos, fn *types.Func, arg string) {
	if call == nil {
		k.add(pos, fn, valueArg, "", k.rule("hpke-gcm-unknown"))
		return
	}
	switch k.hpkeDirection(c) {
	case "encrypt":
		k.add(pos, fn, arg, "encrypt", k.rule("hpke-gcm-nonce"))
	case "":
		k.add(pos, fn, arg, "", k.rule("hpke-gcm-unknown"))
	}
}

// HPKE algorithm IDs (RFC 9180 and crypto/hpke) that select an algorithm
// with a rule.
const (
	hpkeAES128GCM        = 0x0001
	hpkeAES256GCM        = 0x0002
	hpkeChaCha20Poly1305 = 0x0003
	hpkeDHKEMX25519      = 0x0020
)

// hpkeID checks hpke.NewAEAD or hpke.NewKEM by the algorithm ID it gets.
func (k *checker) hpkeID(c inspector.Cursor, call *ast.CallExpr, pos token.Pos, fn *types.Func) {
	if call == nil || len(call.Args) != 1 {
		k.add(pos, fn, valueArg, "", k.rule("hpke-id-unknown"))
		return
	}
	id, ok := k.intValue(call.Args[0], 0)
	if !ok {
		k.add(pos, fn, "id: "+types.ExprString(call.Args[0]), "", k.rule("hpke-id-unknown"))
		return
	}
	arg := fmt.Sprintf("id: %#04x", id)
	switch {
	case fn.Name() == "NewKEM" && id == hpkeDHKEMX25519:
		k.add(pos, fn, arg, "", k.rule("ecdh-x25519"))
	case fn.Name() == "NewAEAD" && id == hpkeChaCha20Poly1305:
		k.add(pos, fn, arg, "", k.rule("hpke-chacha20poly1305"))
	case fn.Name() == "NewAEAD" && (id == hpkeAES128GCM || id == hpkeAES256GCM):
		k.hpkeGCM(c, call, pos, fn, arg)
	}
}

// params checks the deciding arguments of an HMAC, HKDF, or PBKDF2 call. A
// value below its minimum is reported under that parameter's rule. When
// none is, and no hash argument is reported by another rule, values fipsy
// can't resolve are reported together. It returns argsPassed only when
// every parameter resolved and is allowed.
func (k *checker) params(pos token.Pos, fn *types.Func, call *ast.CallExpr, check policy.ParamCheck) int {
	if check.Forwards {
		if _, ok := policy.RuleFor(fn.Pkg().Path(), symbolName(fn), k.cfg.Deps); ok {
			return argsNotPassed // Not forwarding at this version, so it's reported already.
		}
	}
	if call == nil {
		k.addUnresolved(pos, fn, valueArg, "", k.rule(check.Unknown), []string{policy.UnresolvedArguments}, nil)
		return argsNotPassed
	}
	var bad, unknown, constants []string
	var rules, unresolved []string
	var known []policy.Known
	reported, passed := false, true
	for _, p := range check.Covering(k.cfg.Module) {
		// Such as f(g()), where g returns every argument.
		if p.Index >= len(call.Args) {
			passed = false
			continue
		}
		e := call.Args[p.Index]
		desc := p.Name + ": " + types.ExprString(e)
		switch p.Kind {
		case policy.ParamHash:
			kind, _ := k.hashKind(e, 0)
			switch kind {
			case hashNotApproved:
				bad, rules = append(bad, desc), append(rules, p.Rule)
			case hashReported:
				reported = true
			case hashUnknown:
				unknown, unresolved = append(unknown, desc), append(unresolved, p.Name)
			case hashApproved:
				known = append(known, policy.Known{Name: p.Name, Value: hashExpr(e)})
			}
			// Only a constructor of the module's SHA-2 or SHA-3 passes.
			if kind != hashApproved {
				passed = false
			}
		case policy.ParamBytes:
			// A key, secret, or salt that math/rand wrote or that's a
			// constant is reported, and so is its length. A constant is
			// unknown, so it doesn't hide the other unknown values.
			origin, from := k.secretOrigin(e)
			switch origin {
			case "key-math-rand":
				bad, rules = append(bad, p.Name+": "+from), append(rules, origin)
			case "key-constant":
				constants = append(constants, p.Name+": "+from)
			}
			n, ok := k.byteLen(e, 0)
			switch {
			case !ok:
				unknown, unresolved = append(unknown, desc), append(unresolved, p.Name)
			case n < p.Min:
				bad, rules = append(bad, p.Name+": "+strconv.Itoa(n)+" bytes"), append(rules, p.Rule)
			// A value whose origin a rule fails isn't allowed, whatever its
			// length.
			case origin == "":
				known = append(known, policy.Known{Name: p.Name, Value: strconv.Itoa(n)})
			}
		case policy.ParamInt:
			n, ok := k.intValue(e, 0)
			switch {
			case !ok:
				unknown, unresolved = append(unknown, desc), append(unresolved, p.Name)
			case n < p.Min:
				bad, rules = append(bad, p.Name+": "+strconv.Itoa(n)), append(rules, p.Rule)
			default:
				known = append(known, policy.Known{Name: p.Name, Value: strconv.Itoa(n)})
			}
		}
	}
	// An approval needs every minimum met, including those of rules that
	// don't cover the module, such as PBKDF2's key length with v1.0.0:
	// below one, the use isn't a finding, but it isn't approved either.
	for _, p := range check.Params {
		if slices.Contains(check.Covering(k.cfg.Module), p) || p.Kind == policy.ParamHash {
			continue
		}
		if p.Index >= len(call.Args) {
			passed = false
			continue
		}
		var n int
		var ok bool
		if p.Kind == policy.ParamBytes {
			n, ok = k.byteLen(call.Args[p.Index], 0)
		} else {
			n, ok = k.intValue(call.Args[p.Index], 0)
		}
		if !ok || n < p.Min {
			passed = false
		}
	}
	for i := range bad {
		k.add(pos, fn, bad[i], "", k.rule(rules[i]))
	}
	for _, c := range constants {
		k.add(pos, fn, c, "", k.rule("key-constant"))
	}
	if len(bad) == 0 && !reported && len(unknown) > 0 {
		k.addUnresolved(pos, fn, strings.Join(unknown, ", "), "", k.rule(check.Unknown), unresolved, known)
	}
	if !passed || len(bad) > 0 || len(constants) > 0 || reported || len(unknown) > 0 {
		return argsNotPassed
	}
	return argsPassed
}

// hashExpr describes a hash constructor that hashKind approved: its
// expression, or for a function literal, which ExprString leaves out, the
// call it returns.
func hashExpr(e ast.Expr) string {
	if lit, ok := ast.Unparen(e).(*ast.FuncLit); ok && len(lit.Body.List) == 1 {
		if ret, ok := lit.Body.List[0].(*ast.ReturnStmt); ok && len(ret.Results) == 1 {
			return "a function literal that returns " + types.ExprString(ret.Results[0])
		}
	}
	return types.ExprString(e)
}

// Kinds of a hash constructor argument.
const (
	hashApproved = iota
	// hashRegistered is (crypto.Hash).New with SHA-2 or SHA-3 in a program
	// that may register another implementation for it, or with a hash that
	// a dependency fipsy doesn't scan may register: no finding, but no
	// basis for approval.
	hashRegistered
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
// one's result, or a local variable holding one. For hashApproved, name is
// the hash's crypto.Hash constant, such as "SHA256".
func (k *checker) hashKind(e ast.Expr, depth int) (kind int, name string) {
	if depth > maxDepth {
		return hashUnknown, ""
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
			if _, ok := policy.HashRule(name, k.cfg.Deps, k.cfg.AllDeps, k.cfg.Packages); ok {
				return hashReported, ""
			}
			if k.hashNewApproved(name) {
				return hashApproved, name
			}
			return hashRegistered, ""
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
	return hashUnknown, ""
}

// hashKept reports whether every program that links the package keeps the
// standard library's registration for the crypto.Hash constant name, as
// for Config.HashKept.
func (k *checker) hashKept(name string) bool {
	return !k.open && k.cfg.HashKept[k.pass.Pkg.Path()][name]
}

// readerKept reports whether every program that links the package keeps
// crypto/rand.Reader, as for Config.ReaderKept.
func (k *checker) readerKept() bool {
	return !k.open && k.cfg.ReaderKept[k.pass.Pkg.Path()]
}

// customRand returns whether the programs that link the package have
// cryptocustomrand=1, as for Config.CustomRand, and whether that's known.
// An importer of the exported API can set it, so with open settings only
// cryptocustomrand=1 is known.
func (k *checker) customRand() (custom, known bool) {
	custom, known = k.cfg.CustomRand[k.pass.Pkg.Path()]
	if k.open && !custom {
		return false, false
	}
	return custom, known
}

func (k *checker) hashFunc(fn *types.Func) (kind int, name string) {
	_, reported := policy.RuleFor(fn.Pkg().Path(), symbolName(fn), k.cfg.Deps)
	switch {
	case reported:
		return hashReported, ""
	case policy.ApprovedHashFunc(fn.FullName()):
		return hashApproved, policy.FuncHash(fn.FullName())
	case policy.NotApprovedHashFunc(fn.FullName()):
		return hashNotApproved, ""
	}
	return hashUnknown, ""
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
	// A map's or channel's len isn't the size make was given.
	if !sliceLike(tv.Type) {
		return 0, false
	}
	if a, ok := tv.Type.Underlying().(*types.Array); ok {
		if int64(int(a.Len())) != a.Len() {
			return 0, false
		}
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
// sliceLike reports whether t is a slice or array, or a type parameter
// whose every type is one.
func sliceLike(t types.Type) bool {
	switch t.Underlying().(type) {
	case *types.Slice, *types.Array:
		return true
	case *types.Interface:
		tp, ok := types.Unalias(t).(*types.TypeParam)
		return ok && termsSliceLike(tp.Constraint())
	}
	return false
}

// termsSliceLike reports whether the constraint c restricts its types to
// slices and arrays: its embedded types and union terms, of which it has at
// least one, are all slice-like.
func termsSliceLike(c types.Type) bool {
	iface, ok := c.Underlying().(*types.Interface)
	if !ok || iface.NumEmbeddeds() == 0 {
		return false
	}
	for e := range iface.EmbeddedTypes() {
		if u, ok := e.(*types.Union); ok {
			for t := range u.Terms() {
				if !sliceLike(t.Type()) {
					return false
				}
			}
			continue
		}
		if _, ok := e.Underlying().(*types.Interface); ok {
			if !termsSliceLike(e) {
				return false
			}
			continue
		}
		if !sliceLike(e) {
			return false
		}
	}
	return true
}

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
		// A value that doesn't fit in fipsy's int, as on a 32-bit host
		// scanning a 64-bit target, isn't known.
		n, exact := constant.Int64Val(constant.ToInt(c))
		if !exact || int64(int(n)) != n {
			return 0, false
		}
		return int(n), true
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

// mathRandPackages are the packages whose random numbers aren't from an
// approved RBG.
var mathRandPackages = []string{"math/rand", "math/rand/v2"}

// mathRandReads are the functions of mathRandPackages that fill their
// first argument with random bytes.
var mathRandReads = []string{"math/rand.Read", "(*math/rand.Rand).Read", "(*math/rand/v2.ChaCha8).Read"}

// secretOrigin checks where e, a key, secret, or salt, comes from (SP
// 800-133 Rev. 2 §4, SP 800-132 §5.1). It follows e as byteLen does,
// through local variables, slices, and conversions between slice types,
// which share its memory. It returns key-math-rand when math/rand or
// math/rand/v2 writes into one of those variables, and key-constant when e
// is a constant that nothing can change, each with a description of e and
// what made it. A constant written at the call is described only as a
// constant, so a report doesn't repeat a secret. A value fipsy can't
// follow, such as a parameter that nothing in the function writes to from
// math/rand, gets "".
func (k *checker) secretOrigin(e ast.Expr) (rule, desc string) {
	if e == nil {
		return "", ""
	}
	vars, origin := k.secretChain(e)
	for _, v := range vars {
		if w := k.mathRandWrite(v, 0); w != "" {
			return "key-math-rand", types.ExprString(e) + " from " + w
		}
	}
	if origin == nil || !k.constantBytes(origin) {
		return "", ""
	}
	if len(vars) == 0 {
		return "key-constant", "a constant"
	}
	if !slices.ContainsFunc(vars, func(v *types.Var) bool { return !k.secretKept(v, 0) }) {
		return "key-constant", types.ExprString(e) + ", a constant"
	}
	return "", ""
}

// secretChain returns the local variables that e, a byte slice or array,
// goes through, as secretOrigin follows it, including one it stops at, such
// as a parameter, and the expression that made the value, or nil when it
// stops at a variable or after maxDepth steps.
func (k *checker) secretChain(e ast.Expr) (vars []*types.Var, origin ast.Expr) {
	for range maxDepth + 1 {
		switch x := ast.Unparen(e).(type) {
		case *ast.Ident:
			v := localVar(k.pass, x)
			if v == nil {
				return vars, nil
			}
			vars = append(vars, v)
			if e = k.locals.value(v); e == nil {
				return vars, nil
			}
		case *ast.SliceExpr:
			e = x.X
		case *ast.CallExpr:
			if !k.sliceConversion(x) {
				return vars, x
			}
			e = x.Args[0]
		default:
			return vars, x
		}
	}
	return vars, nil
}

// sliceConversion reports whether call converts a slice to a slice type
// with the same element type, which keeps the slice's memory.
func (k *checker) sliceConversion(call *ast.CallExpr) bool {
	if !k.pass.TypesInfo.Types[call.Fun].IsType() || len(call.Args) != 1 {
		return false
	}
	to, ok := k.pass.TypesInfo.TypeOf(call).Underlying().(*types.Slice)
	if !ok {
		return false
	}
	from, ok := k.pass.TypesInfo.TypeOf(call.Args[0]).Underlying().(*types.Slice)
	return ok && types.Identical(from.Elem(), to.Elem())
}

// constantBytes reports whether e is a constant: the conversion of a
// constant string, or a slice or array literal whose elements, keyed or
// not, are all constants, including an array literal without elements,
// which is all zeros.
func (k *checker) constantBytes(e ast.Expr) bool {
	switch x := e.(type) {
	case *ast.CallExpr:
		if k.pass.TypesInfo.Types[x.Fun].IsType() && len(x.Args) == 1 {
			c := k.pass.TypesInfo.Types[x.Args[0]].Value
			return c != nil && c.Kind() == constant.String
		}
	case *ast.CompositeLit:
		for _, elt := range x.Elts {
			if kv, ok := elt.(*ast.KeyValueExpr); ok {
				elt = kv.Value
			}
			if k.pass.TypesInfo.Types[elt].Value == nil {
				return false
			}
		}
		if len(x.Elts) > 0 {
			return true
		}
		a, ok := k.pass.TypesInfo.TypeOf(x).Underlying().(*types.Array)
		return ok && a.Len() > 0
	}
	return false
}

// secretKept reports whether every use of v, a local variable holding a
// secret, only reads it: as the argument of len or cap, as a key, secret,
// or salt that secretReader accepts, or as the value of a local variable
// assigned once whose uses are kept too, directly, sliced, or converted as
// sliceConversion accepts. Any other use
// could change it, such as a write to an element or passing it to another
// function.
func (k *checker) secretKept(v *types.Var, depth int) bool {
	if depth > maxDepth {
		return false
	}
	for _, u := range k.locals.uses[v] {
		c := k.outerSlice(u)
		switch p := c.Parent().Node().(type) {
		case *ast.CallExpr:
			i := slices.IndexFunc(p.Args, func(a ast.Expr) bool { return a == c.Node() })
			if i < 0 {
				return false
			}
			if b, ok := typeutil.Callee(k.pass.TypesInfo, p).(*types.Builtin); ok && (b.Name() == "len" || b.Name() == "cap") {
				continue
			}
			if fn, ok := typeutil.Callee(k.pass.TypesInfo, p).(*types.Func); ok && secretReader(fn.FullName(), i) {
				continue
			}
		case *ast.AssignStmt:
			if (p.Tok == token.DEFINE || p.Tok == token.ASSIGN) && k.secretCopyKept(c, boundTo(p.Lhs, p.Rhs, c.Node()), depth) {
				continue
			}
		case *ast.ValueSpec:
			if k.secretCopyKept(c, boundTo(identExprs(p.Names), p.Values, c.Node()), depth) {
				continue
			}
		}
		return false
	}
	return true
}

// secretCopyKept reports whether the secret at c, assigned to lhs, is
// kept: lhs is _, the secret is an array, which the assignment copies, or
// lhs is a local variable assigned once whose uses secretKept accepts. A
// copy that the key argument reads is on secretOrigin's chain, which
// checks it too.
func (k *checker) secretCopyKept(c inspector.Cursor, lhs ast.Expr, depth int) bool {
	id, ok := lhs.(*ast.Ident)
	if !ok {
		return false
	}
	if _, isArray := k.pass.TypesInfo.TypeOf(c.Node().(ast.Expr)).Underlying().(*types.Array); id.Name == "_" || isArray {
		return true
	}
	v := localVar(k.pass, id)
	return v != nil && len(k.locals.assigns[v]) == 1 && k.secretKept(v, depth+1)
}

// secretReader reports whether argument i of the function with the full
// name is a key, secret, or salt that the function only reads:
// crypto/aes.NewCipher's key, or a byte slice that an argument check of
// HMAC, HKDF, or PBKDF2 reads.
func secretReader(name string, i int) bool {
	if name == "crypto/aes.NewCipher" {
		return i == 0
	}
	c, ok := policy.ParamCheckFor(name)
	return ok && slices.ContainsFunc(c.Params, func(p policy.Param) bool { return p.Index == i && p.Kind == policy.ParamBytes })
}

// outerSlice returns the cursor of the outermost parentheses, slice
// expressions, and conversions that sliceConversion accepts around the
// expression at c, such as key[:16], which share its memory.
func (k *checker) outerSlice(c inspector.Cursor) inspector.Cursor {
	for {
		c = outerParen(c)
		switch p := c.Parent().Node().(type) {
		case *ast.SliceExpr:
			if p.X == c.Node() {
				c = c.Parent()
				continue
			}
		case *ast.CallExpr:
			if len(p.Args) == 1 && p.Args[0] == c.Node() && k.sliceConversion(p) {
				c = c.Parent()
				continue
			}
		}
		return c
	}
}

// mathRandWrite returns what writes random numbers from mathRandPackages
// into v, a local variable holding a secret, or into a slice of v's memory
// that a local variable assigned once holds, or "": a function of
// mathRandReads; io.ReadFull, io.ReadAtLeast, or an io.Reader's Read on a
// reader of a type of mathRandPackages; or an assignment to an element
// whose value calls a function of mathRandPackages. A write counts
// wherever it is in v's memory and in the function: fipsy doesn't compare
// slice bounds or order writes, and in a loop a later write can come
// first.
func (k *checker) mathRandWrite(v *types.Var, depth int) string {
	if depth > maxDepth {
		return ""
	}
	for _, u := range k.locals.uses[v] {
		c := k.outerSlice(u)
		var lhs ast.Expr
		switch p := c.Parent().Node().(type) {
		case *ast.CallExpr:
			if w := k.mathRandFill(p, c.Node()); w != "" {
				return w
			}
		case *ast.IndexExpr:
			if p.X == c.Node() {
				if w := k.mathRandElem(outerParen(c.Parent())); w != "" {
					return w
				}
			}
		case *ast.AssignStmt:
			if p.Tok == token.DEFINE || p.Tok == token.ASSIGN {
				lhs = boundTo(p.Lhs, p.Rhs, c.Node())
			}
		case *ast.ValueSpec:
			lhs = boundTo(identExprs(p.Names), p.Values, c.Node())
		}
		// A slice assigned once shares the memory. An array is a copy, and
		// a variable assigned again may hold other memory.
		id, ok := lhs.(*ast.Ident)
		if !ok {
			continue
		}
		if _, isSlice := k.pass.TypesInfo.TypeOf(c.Node().(ast.Expr)).Underlying().(*types.Slice); !isSlice {
			continue
		}
		if alias := localVar(k.pass, id); alias != nil && len(k.locals.assigns[alias]) == 1 {
			if w := k.mathRandWrite(alias, depth+1); w != "" {
				return w
			}
		}
	}
	return ""
}

// mathRandFill returns the function that call is, when it fills arg, one
// of its arguments, with random bytes from mathRandPackages, or "". Read
// on an interface counts when its receiver is a reader of mathRandPackages.
// A
// method expression, such as (*rand.Rand).Read(r, key), takes its receiver
// first.
func (k *checker) mathRandFill(call *ast.CallExpr, arg ast.Node) string {
	fn, ok := typeutil.Callee(k.pass.TypesInfo, call).(*types.Func)
	if !ok {
		return ""
	}
	args := call.Args
	var recv ast.Expr
	if sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr); ok {
		if s, ok := k.pass.TypesInfo.Selections[sel]; ok {
			switch s.Kind() {
			case types.MethodVal:
				recv = sel.X
			case types.MethodExpr:
				if len(args) > 0 {
					recv, args = args[0], args[1:]
				}
			}
		}
	}
	switch i, name := slices.IndexFunc(args, func(a ast.Expr) bool { return a == arg }), fn.FullName(); {
	case i == 0 && slices.Contains(mathRandReads, name):
		return name
	case i == 0 && recv != nil && isReadMethod(fn):
		if t := k.mathRandReader(recv, 0); t != "" {
			return "(" + t + ").Read"
		}
	case i == 1 && (name == "io.ReadFull" || name == "io.ReadAtLeast"):
		if t := k.mathRandReader(args[0], 0); t != "" {
			return name + " of a " + t
		}
	}
	return ""
}

// isReadMethod reports whether fn is an interface method with io.Reader's
// Read signature, such as (io.Reader).Read.
func isReadMethod(fn *types.Func) bool {
	sig := fn.Signature()
	return isInterfaceMethod(fn) && fn.Name() == "Read" && sig.Params().Len() == 1 && sig.Results().Len() == 2 &&
		types.Identical(sig.Params().At(0).Type(), types.NewSlice(types.Typ[types.Byte]))
}

// mathRandReader returns the type of e, a reader, when it's a type of
// mathRandPackages, such as *math/rand.Rand, directly or through local
// variables assigned once, or "".
func (k *checker) mathRandReader(e ast.Expr, depth int) string {
	if depth > maxDepth {
		return ""
	}
	e = ast.Unparen(e)
	t := k.pass.TypesInfo.TypeOf(e)
	if tuple, ok := t.(*types.Tuple); ok && tuple.Len() > 0 {
		t = tuple.At(0).Type()
	}
	if t == nil {
		return ""
	}
	if !types.IsInterface(t) {
		elem := t
		if p, ok := t.Underlying().(*types.Pointer); ok {
			elem = p.Elem()
		}
		if n, ok := types.Unalias(elem).(*types.Named); ok && n.Obj().Pkg() != nil && slices.Contains(mathRandPackages, n.Obj().Pkg().Path()) {
			return types.TypeString(t, nil)
		}
		return ""
	}
	switch x := e.(type) {
	case *ast.Ident:
		if v := localVar(k.pass, x); v != nil {
			if rhs := k.locals.value(v); rhs != nil {
				return k.mathRandReader(rhs, depth+1)
			}
		}
	case *ast.CallExpr:
		// A conversion to an interface, such as io.Reader(r), keeps the
		// reader.
		if k.pass.TypesInfo.Types[x.Fun].IsType() && len(x.Args) == 1 {
			return k.mathRandReader(x.Args[0], depth+1)
		}
	}
	return ""
}

// mathRandElem returns the function of mathRandPackages that the value
// assigned to the element at c calls, as in key[i] = byte(rand.IntN(256)),
// or "".
func (k *checker) mathRandElem(c inspector.Cursor) string {
	a, ok := c.Parent().Node().(*ast.AssignStmt)
	if !ok {
		return ""
	}
	i := slices.IndexFunc(a.Lhs, func(e ast.Expr) bool { return e == c.Node() })
	if i < 0 {
		return ""
	}
	value := valueAt(a.Rhs, len(a.Lhs), i)
	if value == nil {
		return ""
	}
	var w string
	ast.Inspect(value, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok {
			if fn, ok := typeutil.Callee(k.pass.TypesInfo, call).(*types.Func); ok && fn.Pkg() != nil && slices.Contains(mathRandPackages, fn.Pkg().Path()) {
				w = fn.FullName()
			}
		}
		return w == ""
	})
	return w
}

// argFindings collects what a call's deciding arguments show: values that
// aren't allowed, each under its rule, values fipsy can't resolve, under
// the unknown rule for that kind of value, and values that resolved to
// allowed ones, which an unknown rule's use names.
type argFindings struct {
	bad, unknown []argFinding
	known        []policy.Known
}

// argFinding is a value under a rule. arg is the value's name and what
// fipsy found, as "name: value", as Use.Argument gives it. name is the
// value's name for policy.UnresolvedReason.
type argFinding struct{ rule, name, arg string }

func (a *argFindings) notAllowed(rule, arg string) {
	a.bad = append(a.bad, argFinding{rule: rule, arg: arg})
}

// notKnown adds a value fipsy can't resolve, named as in arg.
func (a *argFindings) notKnown(rule, arg string) {
	name, _, _ := strings.Cut(arg, ": ")
	a.notKnownAs(rule, name, arg)
}

// notKnownAs adds a value fipsy can't resolve under a name other than
// arg's, for options whose checks depend on the function.
func (a *argFindings) notKnownAs(rule, name, arg string) {
	a.unknown = append(a.unknown, argFinding{rule, name, arg})
}

func (a *argFindings) allowed(name, value string) {
	a.known = append(a.known, policy.Known{Name: name, Value: value})
}

// report adds a use for each value that isn't allowed. When there are none,
// it adds one use for each unknown rule, with that rule's values together.
func (k *checker) report(pos token.Pos, fn *types.Func, a argFindings) {
	for _, f := range a.bad {
		k.add(pos, fn, f.arg, "", k.rule(f.rule))
	}
	if len(a.bad) > 0 {
		return
	}
	var rules []string
	args, names := map[string][]string{}, map[string][]string{}
	for _, f := range a.unknown {
		if !slices.Contains(rules, f.rule) {
			rules = append(rules, f.rule)
		}
		if !slices.Contains(args[f.rule], f.arg) {
			args[f.rule] = append(args[f.rule], f.arg)
		}
		names[f.rule] = append(names[f.rule], f.name)
	}
	for _, r := range rules {
		k.addUnresolved(pos, fn, strings.Join(args[r], ", "), "", k.rule(r), names[r], a.known)
	}
}

// publicKey checks the deciding arguments of RSA, ECDSA, Ed25519, and ECDH
// functions (Security Policy Table 8). It returns argsUnchecked when fn
// isn't one, argsPassed for a key generation or signature whose every
// deciding argument resolved and is allowed, and argsNotPassed otherwise.
// recv and arg are as from operands.
//
// ECDSA's SignASN1, Sign, and VerifyASN1 take a digest without naming its
// hash, so only the random source can be a finding. The hash that made the
// digest is a use of its own, and approval needs digest to trace it.
func (k *checker) publicKey(pos token.Pos, fn *types.Func, recv ast.Expr, arg func(int) ast.Expr) int {
	var a argFindings
	// pass is set where the checks below vouch for every deciding argument
	// when they find nothing.
	pass := false
	switch fn.FullName() {
	case "crypto/rsa.GenerateKey":
		k.reader(&a, arg(0), false, false)
		bits, ok := k.rsaBits(&a, arg(1))
		pass = ok && slices.Contains(policy.RSAKeyBits, bits) && k.moduleRandom(arg(0), false)
	case "crypto/rsa.GenerateMultiPrimeKey":
		k.reader(&a, arg(0), false, false)
		if k.rsaPrimes(&a, arg(1)) {
			bits, ok := k.rsaBits(&a, arg(2))
			primes, known := 0, false
			if arg(1) != nil {
				primes, known = k.intValue(arg(1), 0)
			}
			pass = ok && known && primes == 2 && slices.Contains(policy.RSAKeyBits, bits) && k.moduleRandom(arg(0), false)
		}
	case "crypto/rsa.SignPKCS1v15":
		// The random source is ignored.
		key := k.rsaKey(&a, arg(1))
		k.cryptoHash(&a, arg(2), "hash", "rsa-hash", "rsa-unknown", false)
		pass = key && slices.Contains(policy.RSASignatureHashes, k.hashName(arg(2))) && k.keyRandom(arg(1))
	case "crypto/rsa.VerifyPKCS1v15":
		key := k.rsaKey(&a, arg(0))
		k.cryptoHash(&a, arg(1), "hash", "rsa-hash", "rsa-unknown", false)
		pass = key && slices.Contains(policy.RSASignatureHashes, k.hashName(arg(1)))
	case "crypto/rsa.SignPSS":
		// PSS uses the caller's random source whatever cryptocustomrand is.
		k.reader(&a, arg(0), true, false)
		key := k.rsaKey(&a, arg(1))
		pass = k.pss(&a, arg(2), arg(4), pssSign) && key && k.pssRandom(arg(0)) && k.keyRandom(arg(1))
	case "crypto/rsa.VerifyPSS":
		key := k.rsaKey(&a, arg(0))
		pass = k.pss(&a, arg(1), arg(4), pssVerify) && key
	case "crypto/rsa.EncryptOAEP":
		k.hashValue(&a, arg(0))
		k.reader(&a, arg(1), true, false)
		k.rsaKey(&a, arg(2))
	case "crypto/rsa.EncryptOAEPWithOptions":
		k.reader(&a, arg(0), true, false)
		k.rsaKey(&a, arg(1))
		k.oaep(&a, arg(3))
	case "crypto/rsa.DecryptOAEP":
		k.hashValue(&a, arg(0))
		k.rsaKey(&a, arg(2))
	case "crypto/rsa.EncryptPKCS1v15", "crypto/rsa.DecryptPKCS1v15", "crypto/rsa.DecryptPKCS1v15SessionKey":
		a.notAllowed("rsa-pkcs1v15-encryption", "")
	case "(*crypto/rsa.PrivateKey).Sign":
		key := k.rsaKey(&a, recv)
		pass = k.rsaSignerOpts(&a, arg(0), arg(2)) && key && k.keyRandom(recv)
	case "(*crypto/rsa.PrivateKey).Decrypt":
		k.rsaKey(&a, recv)
		k.rsaDecrypterOpts(&a, arg(2))
	case "crypto/ecdsa.GenerateKey":
		k.reader(&a, arg(1), false, false)
		pass = k.madeBy(arg(0), policy.ECDSACurves, 0) != "" && k.moduleRandom(arg(1), false)
	case "crypto/ecdsa.SignASN1", "crypto/ecdsa.Sign":
		k.reader(&a, arg(0), false, false)
		pass = k.approvedECDSAKey(arg(1)) && k.digest(arg(2), 0) != "" && k.moduleRandom(arg(0), false) && k.keyRandom(arg(1))
	case "crypto/ecdsa.VerifyASN1", "crypto/ecdsa.Verify":
		pass = k.approvedECDSAKey(arg(0)) && k.digest(arg(1), 0) != ""
	case "(*crypto/ecdsa.PrivateKey).Sign":
		// A nil random source makes a deterministic signature (RFC 6979),
		// whose HMAC_DRBG uses the options' hash from (crypto.Hash).New.
		// Otherwise the options only check the digest's length.
		// crypto/rand.Reader is a variable any code can set to nil, so it's
		// surely not nil only where every program keeps it, as is a value
		// of a concrete type.
		k.reader(&a, arg(0), false, true)
		k.ecdsaOpts(&a, arg(2), k.mayBeNil(arg(0)))
		hedged := arg(0) != nil && (k.readerKind(arg(0), 0) == readerOther || k.readerKind(arg(0), 0) == readerDefault && k.readerKept())
		deterministic := arg(0) != nil && k.pass.TypesInfo.Types[arg(0)].IsNil()
		name := k.hashName(arg(2))
		_, approvedHash := policy.ApprovedHash(name)
		// A deterministic signature needs the options to name the hash
		// that made the digest.
		made := k.digest(arg(1), 0)
		pass = k.approvedECDSAKey(recv) && k.keyRandom(recv) && made != "" &&
			(hedged && k.moduleRandom(arg(0), false) || deterministic && made == name && approvedHash && k.hashNewApproved(name))
	case "crypto/ed25519.GenerateKey":
		// Ed25519 uses the caller's random source whatever cryptocustomrand
		// is. nil means crypto/rand.Reader.
		k.reader(&a, arg(0), true, true)
		pass = k.moduleRandom(arg(0), true)
	case "golang.org/x/crypto/ed25519.GenerateKey":
		if _, ok := policy.RuleFor(fn.Pkg().Path(), symbolName(fn), k.cfg.Deps); ok {
			return argsNotPassed // Not forwarding at this version, so it's reported already.
		}
		k.reader(&a, arg(0), true, true)
		pass = k.moduleRandom(arg(0), true)
	case "(crypto/ed25519.PrivateKey).Sign":
		pass = k.ed25519Opts(&a, arg(2))
	case "crypto/ed25519.VerifyWithOptions":
		pass = k.ed25519Opts(&a, arg(3))
	case "(crypto/ecdh.Curve).GenerateKey":
		if k.reportedCall(recv, 0) {
			return argsNotPassed // A curve outside the module, such as X25519.
		}
		k.reader(&a, arg(0), false, false)
		pass = k.madeBy(recv, policy.ECDHCurves, 0) != "" && k.moduleRandom(arg(0), false)
	case "(*crypto/ecdh.PrivateKey).ECDH":
		// keyKept rejects a key with a method value, such as key.ECDH,
		// whose holder can replace the key before calling it.
		pass = k.approvedECDHKey(recv)
	default:
		return argsUnchecked
	}
	k.report(pos, fn, a)
	if !pass || len(a.bad) > 0 || len(a.unknown) > 0 {
		return argsNotPassed
	}
	return argsPassed
}

// mldsaOpts reports whether opts, the crypto.SignerOpts of an ML-DSA
// signature, resolves to a message, with nil, crypto.Hash(0), or any
// *mldsa.Options, whose context may be empty, or to an external μ, with
// crypto.MLDSAMu. Sign returns an error for any other hash.
func (k *checker) mldsaOpts(opts ast.Expr) bool {
	if opts == nil {
		return false
	}
	t := k.pass.TypesInfo.TypeOf(opts)
	switch {
	case k.pass.TypesInfo.Types[opts].IsNil(), isNamed(t, "crypto/mldsa.Options"):
		return true
	case isNamed(t, "crypto.Hash"):
		return k.isZero(opts) || k.hashName(opts) == "MLDSAMu"
	}
	return false
}

// xofMethods are the methods of a SHAKE that leave Read's output the whole
// output. MarshalBinary and UnmarshalBinary can copy or restore a state that
// has already been read.
var xofMethods = []string{"Write", "Read", "Reset", "BlockSize"}

// xofRead reports whether the call of (*sha3.SHAKE).Read at c returns all
// of its SHAKE's output, and that output is a length policy.XOFLength
// accepts. The SHAKE comes from one of policy.XOFConstructors, directly or
// through a local variable whose only uses are this Read and xofMethods. The Read can't
// repeat on the same SHAKE: it isn't in a loop unless the loop's body
// declares the variable, so each iteration has a new SHAKE, nor in a
// function literal, a go statement, or a function with a goto. Several
// Reads would make the output their total.
func (k *checker) xofRead(c inspector.Cursor, recv, p ast.Expr) bool {
	if n, ok := k.byteLen(p, 0); !ok || !policy.XOFLength(n) {
		return false
	}
	switch x := ast.Unparen(recv).(type) {
	case *ast.CallExpr:
		return k.xofMade(x)
	case *ast.Ident:
		v := localVar(k.pass, x)
		if v == nil || k.locals.escapes[v] || !k.xofMade(k.locals.value(v)) {
			return false
		}
		reads := 0
		for _, m := range k.locals.methods[v] {
			if !slices.Contains(xofMethods, m) {
				return false
			}
			if m == "Read" {
				reads++
			}
		}
		if reads != 1 {
			return false
		}
		// A use in a function literal or a go statement, such as go
		// h.Reset(), can run during the Read or repeat it.
		for _, u := range k.locals.uses[v] {
			for f := range u.Enclosing((*ast.FuncLit)(nil), (*ast.GoStmt)(nil)) {
				if f.Node().Pos() > v.Pos() {
					return false
				}
			}
		}
		for f := range c.Enclosing((*ast.ForStmt)(nil), (*ast.RangeStmt)(nil), (*ast.FuncLit)(nil), (*ast.GoStmt)(nil)) {
			var body *ast.BlockStmt
			switch l := f.Node().(type) {
			case *ast.ForStmt:
				body = l.Body
			case *ast.RangeStmt:
				body = l.Body
			}
			switch {
			case body != nil && (v.Pos() < body.Pos() || body.End() <= v.Pos()):
				// A loop whose header or enclosing code declares the SHAKE.
				return false
			case body == nil && f.Node().Pos() > v.Pos():
				return false
			}
		}
		return !hasGoto(c, v)
	}
	return false
}

// xofMade reports whether e is a call of one of policy.XOFConstructors.
func (k *checker) xofMade(e ast.Expr) bool {
	call, ok := ast.Unparen(e).(*ast.CallExpr)
	if !ok {
		return false
	}
	fn, ok := typeutil.Callee(k.pass.TypesInfo, call).(*types.Func)
	return ok && slices.Contains(policy.XOFConstructors, fn.FullName())
}

// hasGoto reports whether the function that declares v, enclosing c, has a
// goto, which can run a statement more than once without a loop.
func hasGoto(c inspector.Cursor, v *types.Var) bool {
	for f := range c.Enclosing((*ast.FuncLit)(nil), (*ast.FuncDecl)(nil)) {
		if f.Node().Pos() > v.Pos() {
			continue
		}
		for b := range f.Preorder((*ast.BranchStmt)(nil)) {
			if b.Node().(*ast.BranchStmt).Tok != token.GOTO {
				continue
			}
			// A goto in a function literal jumps within it.
			for g := range b.Enclosing((*ast.FuncLit)(nil), (*ast.FuncDecl)(nil)) {
				if g.Node() == f.Node() {
					return true
				}
				break
			}
		}
		return false
	}
	return true
}

// madeBy returns the full name of the function among fns, all without
// parameters, whose call made e, directly or through a local variable, or
// "" when it's none of them or fipsy can't tell.
func (k *checker) madeBy(e ast.Expr, fns []string, depth int) string {
	if e == nil || depth > maxDepth {
		return ""
	}
	switch x := ast.Unparen(e).(type) {
	case *ast.CallExpr:
		if fn, ok := typeutil.Callee(k.pass.TypesInfo, x).(*types.Func); ok && len(x.Args) == 0 && slices.Contains(fns, fn.FullName()) {
			return fn.FullName()
		}
	case *ast.Ident:
		if v := localVar(k.pass, x); v != nil {
			if rhs := k.locals.value(v); rhs != nil {
				return k.madeBy(rhs, fns, depth+1)
			}
		}
	}
	return ""
}

// moduleRandom reports whether the randomness Go uses for e, a random
// source, is the module's DRBG, in a program where no test can replace the
// DRBG's output (testRandom). Go ignores the caller's source when
// cryptocustomrand is off, unless always is set, as for reader. Otherwise
// it reads the source, and crypto/rand.Reader is the DRBG only when every
// program that links the package keeps it (Config.ReaderKept): it's a
// variable any code can replace. A nil source is crypto/rand.Reader for
// Ed25519, and with cryptocustomrand off, the DRBG itself.
func (k *checker) moduleRandom(e ast.Expr, always bool) bool {
	custom, known := k.customRand()
	if !known || k.testRandom() {
		return false
	}
	if !custom && !always {
		return true
	}
	if e == nil {
		return false
	}
	switch k.readerKind(e, 0) {
	case readerNil:
		return always && (!custom || k.readerKept())
	case readerDefault:
		return k.readerKept()
	}
	return false
}

// mayBeNil reports whether the random source e may be nil at run time: nil,
// an interface value fipsy can't follow, or a function value's argument.
func (k *checker) mayBeNil(e ast.Expr) bool {
	if e == nil {
		return true
	}
	kind := k.readerKind(e, 0)
	return kind == readerNil || kind == readerUnknown
}

// Kinds of a random source.
const (
	readerDefault = iota // crypto/rand.Reader
	readerNil
	// readerOther is a value of a concrete type, which can't be
	// crypto/rand.Reader: its type is internal to the standard library.
	readerOther
	readerUnknown
)

// reader checks a random source. Unless always is set, Go uses it only
// with cryptocustomrand=1, and ignores it otherwise. nilOK accepts nil,
// which some functions treat as crypto/rand.Reader or as deterministic.
func (k *checker) reader(a *argFindings, e ast.Expr, always, nilOK bool) {
	custom, known := k.customRand()
	if !always && known && !custom {
		return
	}
	if e == nil {
		a.notKnown("rand-unknown", valueArg)
		return
	}
	desc := "random: " + types.ExprString(e)
	switch kind := k.readerKind(e, 0); {
	case kind == readerDefault, kind == readerNil && nilOK:
	case kind == readerUnknown, !always && !known:
		a.notKnown("rand-unknown", desc)
	default:
		a.notAllowed("rand-custom", desc)
	}
}

func (k *checker) readerKind(e ast.Expr, depth int) int {
	if depth > maxDepth {
		return readerUnknown
	}
	e = ast.Unparen(e)
	tv := k.pass.TypesInfo.Types[e]
	if tv.IsNil() {
		return readerNil
	}
	var id *ast.Ident
	switch x := e.(type) {
	case *ast.Ident:
		id = x
	case *ast.SelectorExpr:
		id = x.Sel
	}
	if id != nil {
		if v, ok := k.pass.TypesInfo.Uses[id].(*types.Var); ok && v.Pkg() != nil &&
			v.Pkg().Path() == "crypto/rand" && v.Name() == "Reader" && v.Parent() == v.Pkg().Scope() {
			return readerDefault
		}
		if v := localVar(k.pass, id); v != nil && id == e {
			if rhs := k.locals.value(v); rhs != nil {
				return k.readerKind(rhs, depth+1)
			}
		}
	}
	// A call with several results, followed from r, err := f(), has a
	// tuple type, and the reader is the first.
	t := tv.Type
	if tuple, ok := t.(*types.Tuple); ok && tuple.Len() > 0 {
		t = tuple.At(0).Type()
	}
	if t != nil && !types.IsInterface(t) {
		return readerOther
	}
	return readerUnknown
}

// rsaBits checks the size of an RSA key to generate, and returns it when
// it's known.
func (k *checker) rsaBits(a *argFindings, e ast.Expr) (int, bool) {
	if e == nil {
		a.notKnown("rsa-unknown", valueArg)
		return 0, false
	}
	n, ok := k.intValue(e, 0)
	switch {
	case !ok:
		a.notKnown("rsa-unknown", "bits: "+types.ExprString(e))
	case n < 2048 || n%2 != 0:
		a.notAllowed("rsa-key-size", "bits: "+strconv.Itoa(n))
	default:
		a.allowed("bits", strconv.Itoa(n))
	}
	return n, ok
}

// rsaPrimes checks the number of primes of an RSA key to generate. It
// reports false when it isn't two, and the key size then doesn't matter.
func (k *checker) rsaPrimes(a *argFindings, e ast.Expr) bool {
	if e == nil {
		a.notKnown("rsa-unknown", valueArg)
		return true
	}
	switch n, ok := k.intValue(e, 0); {
	case !ok:
		a.notKnown("rsa-unknown", "primes: "+types.ExprString(e))
	case n != 2:
		a.notAllowed("rsa-multi-prime", "primes: "+strconv.Itoa(n))
		return false
	default:
		a.allowed("primes", "2")
	}
	return true
}

// rsaKey checks an RSA key's size. A key from crypto/rsa.GenerateKey is
// checked there, as a use of its own. Any other key's size is unknown,
// such as one that crypto/x509 parsed, and the argument names the function
// that returned it when fipsy can follow the key to one. It reports whether
// the key comes from a key generation whose size and primes are
// approvedRSAKey's.
func (k *checker) rsaKey(a *argFindings, e ast.Expr) bool {
	if e == nil {
		a.notKnown("rsa-unknown", valueArg)
		return false
	}
	gen, origin := k.keyOrigin(e, 0)
	if gen != nil {
		return k.approvedRSAKey(gen)
	}
	desc := "key: " + types.ExprString(e)
	if origin != "" {
		desc += " from " + origin
	}
	a.notKnown("rsa-unknown", desc)
	return false
}

// approvedRSAKey reports whether gen, a call of crypto/rsa.GenerateKey or
// GenerateMultiPrimeKey, makes a key of a size in policy.RSAKeyBits with two
// primes. GenerateKey's public exponent is always 65,537, the one CAVP
// tested for verification.
func (k *checker) approvedRSAKey(gen *ast.CallExpr) bool {
	fn, ok := typeutil.Callee(k.pass.TypesInfo, gen).(*types.Func)
	if !ok {
		return false
	}
	bits := 1
	switch fn.FullName() {
	case "crypto/rsa.GenerateKey":
	case "crypto/rsa.GenerateMultiPrimeKey":
		if len(gen.Args) != 3 {
			return false
		}
		if primes, ok := k.intValue(gen.Args[1], 0); !ok || primes != 2 {
			return false
		}
		bits = 2
	default:
		return false
	}
	if len(gen.Args) <= bits {
		return false
	}
	n, ok := k.intValue(gen.Args[bits], 0)
	return ok && slices.Contains(policy.RSAKeyBits, n)
}

// keyRandom reports whether e, a private key that signs, comes from an RSA
// or ECDSA key generation whose randomness is the module's DRBG
// (moduleRandom), as its own use requires. Table 8 doesn't allow a
// signature with a key a non-approved DRBG made. Verification reads only
// the public key, which needs no such origin, as for a key from outside
// the module.
func (k *checker) keyRandom(e ast.Expr) bool {
	if e == nil {
		return false
	}
	gen, _ := k.keyOrigin(e, 0)
	if gen == nil {
		return false
	}
	fn, ok := typeutil.Callee(k.pass.TypesInfo, gen).(*types.Func)
	if !ok {
		return false
	}
	i := 0
	switch fn.FullName() {
	case "crypto/rsa.GenerateKey", "crypto/rsa.GenerateMultiPrimeKey":
	case "crypto/ecdsa.GenerateKey":
		i = 1
	default:
		return false
	}
	return i < len(gen.Args) && k.moduleRandom(gen.Args[i], false)
}

// approvedECDSAKey reports whether e is an ECDSA key from crypto/ecdsa.GenerateKey
// on a curve in policy.ECDSACurves.
func (k *checker) approvedECDSAKey(e ast.Expr) bool {
	if e == nil {
		return false
	}
	gen, _ := k.keyOrigin(e, 0)
	if gen == nil || len(gen.Args) != 2 {
		return false
	}
	fn, ok := typeutil.Callee(k.pass.TypesInfo, gen).(*types.Func)
	return ok && fn.FullName() == "crypto/ecdsa.GenerateKey" && k.madeBy(gen.Args[0], policy.ECDSACurves, 0) != ""
}

// approvedECDHKey reports whether e is an ECDH private key from
// (ecdh.Curve).GenerateKey on a curve in policy.ECDHCurves, from the module's DRBG.
// Table 8 doesn't allow a shared secret from a key that a non-approved DRBG
// made, so a key from NewPrivateKey, whose origin fipsy can't see, isn't
// approved.
func (k *checker) approvedECDHKey(e ast.Expr) bool {
	if e == nil {
		return false
	}
	gen, _ := k.keyOrigin(e, 0)
	if gen == nil {
		return false
	}
	fn, ok := typeutil.Callee(k.pass.TypesInfo, gen).(*types.Func)
	if !ok || fn.FullName() != "(crypto/ecdh.Curve).GenerateKey" {
		return false
	}
	sel, ok := ast.Unparen(gen.Fun).(*ast.SelectorExpr)
	if !ok {
		return false
	}
	// curve.GenerateKey(r), or the method expression
	// ecdh.Curve.GenerateKey(curve, r).
	curve, args := sel.X, gen.Args
	if s, ok := k.pass.TypesInfo.Selections[sel]; ok && s.Kind() == types.MethodExpr && len(args) > 0 {
		curve, args = args[0], args[1:]
	}
	if len(args) != 1 {
		return false
	}
	return k.madeBy(curve, policy.ECDHCurves, 0) != "" && k.moduleRandom(args[0], false)
}

// keyGenerators are the key generations keyOrigin follows a key to.
var keyGenerators = []string{
	"crypto/rsa.GenerateKey", "crypto/rsa.GenerateMultiPrimeKey", "crypto/ecdsa.GenerateKey",
	"(crypto/ecdh.Curve).GenerateKey",
}

// publicMethods return a private key's public half, which keyOrigin
// follows.
var publicMethods = []string{"(*crypto/rsa.PrivateKey).Public", "(*crypto/ecdsa.PrivateKey).Public"}

// keyOrigin follows an RSA, ECDSA, or ECDH key through local variables, &, *,
// type assertions, the PublicKey field, and the private key's Public
// method. gen is the call of a function in keyGenerators that made the key.
// Otherwise origin is the full name of the function that returned the key,
// or empty. A variable is followed only when keyKept says its uses leave
// the key as it was made.
func (k *checker) keyOrigin(e ast.Expr, depth int) (gen *ast.CallExpr, origin string) {
	if depth > maxDepth {
		return nil, ""
	}
	switch x := ast.Unparen(e).(type) {
	case *ast.Ident:
		if v := localVar(k.pass, x); v != nil && k.keyKept(v, v, depth) {
			if rhs := k.locals.value(v); rhs != nil {
				return k.keyOrigin(rhs, depth+1)
			}
		}
	case *ast.UnaryExpr:
		if x.Op == token.AND {
			return k.keyOrigin(x.X, depth+1)
		}
	case *ast.StarExpr:
		return k.keyOrigin(x.X, depth+1)
	case *ast.TypeAssertExpr:
		return k.keyOrigin(x.X, depth+1)
	case *ast.SelectorExpr:
		if s, ok := k.pass.TypesInfo.Selections[x]; ok && s.Kind() == types.FieldVal && x.Sel.Name == "PublicKey" {
			return k.keyOrigin(x.X, depth+1)
		}
	case *ast.CallExpr:
		fn, ok := typeutil.Callee(k.pass.TypesInfo, x).(*types.Func)
		if !ok || fn.Pkg() == nil {
			return nil, ""
		}
		switch name := fn.FullName(); {
		case slices.Contains(keyGenerators, name):
			return x, ""
		case slices.Contains(publicMethods, name):
			sel, ok := ast.Unparen(x.Fun).(*ast.SelectorExpr)
			if !ok {
				break
			}
			// priv.Public(), or the method expression
			// (*rsa.PrivateKey).Public(priv).
			if s, ok := k.pass.TypesInfo.Selections[sel]; ok && s.Kind() == types.MethodExpr {
				if len(x.Args) == 1 {
					return k.keyOrigin(x.Args[0], depth+1)
				}
				break
			}
			return k.keyOrigin(sel.X, depth+1)
		}
		return nil, fn.Origin().FullName()
	}
	return nil, ""
}

// keyKept reports whether every use of v, a local variable holding an RSA,
// ECDSA, or ECDH key, leaves the key as it was made. A kept use passes the key,
// &v.PublicKey, v.PublicKey, or v.Public() to one of keyReaders or a method
// of the key, returns it from the function that declares root, the
// variable the key was first followed to, or copies it to a local variable
// whose uses are kept. Any other use could change the key, such as a write
// to a field, or a call of a function that keeps the key, as
// ssh.NewPublicKey does, for code that changes it later.
func (k *checker) keyKept(v, root *types.Var, depth int) bool {
	if depth > maxDepth {
		return false
	}
	for _, c := range k.locals.uses[v] {
		if !k.keyUseKept(c, root, depth) {
			return false
		}
	}
	return true
}

// keyUseKept reports whether the key expression at c is kept, as for
// keyKept with root.
func (k *checker) keyUseKept(c inspector.Cursor, root *types.Var, depth int) bool {
	if depth > maxDepth {
		return false
	}
	n, p := c.Node(), c.Parent()
climb:
	for {
		switch x := p.Node().(type) {
		case *ast.ParenExpr, *ast.StarExpr, *ast.TypeAssertExpr:
		case *ast.UnaryExpr:
			if x.Op != token.AND {
				return false
			}
		case *ast.SelectorExpr:
			s, ok := k.pass.TypesInfo.Selections[x]
			if !ok || x.X != n || s.Kind() != types.FieldVal || x.Sel.Name != "PublicKey" {
				break climb
			}
		default:
			break climb
		}
		n, p = p.Node(), p.Parent()
	}
	switch x := p.Node().(type) {
	case *ast.SelectorExpr:
		// A method of the key, such as priv.Sign.
		s, ok := k.pass.TypesInfo.Selections[x]
		if !ok || x.X != n || s.Kind() != types.MethodVal || !keyMethod(s.Obj().Pkg()) {
			return false
		}
		// A method value holds the key, and code it reaches can replace
		// the key before calling it. A call such as (key.ECDH)(peer)
		// isn't one.
		fun, q := ast.Node(x), p.Parent()
		for {
			paren, ok := q.Node().(*ast.ParenExpr)
			if !ok {
				break
			}
			fun, q = paren, q.Parent()
		}
		call, ok := q.Node().(*ast.CallExpr)
		if !ok || call.Fun != fun {
			return false
		}
		// Public returns the key's public half, which is followed.
		if s.Obj().Name() == "Public" {
			return k.keyUseKept(q, root, depth+1)
		}
		return true
	case *ast.CallExpr:
		fn, ok := typeutil.Callee(k.pass.TypesInfo, x).(*types.Func)
		if !ok || !slices.Contains(x.Args, n.(ast.Expr)) {
			return false
		}
		name := fn.FullName()
		switch {
		case slices.Contains(publicMethods, name):
			return k.keyUseKept(p, root, depth+1)
		case fn.Signature().Recv() != nil:
			// A method expression, such as (*rsa.PrivateKey).Sign(priv, ...).
			return keyMethod(fn.Pkg())
		}
		return slices.Contains(keyReaders, name) || slices.Contains(digestReaders, name)
	case *ast.AssignStmt:
		if i := slices.Index(x.Rhs, n.(ast.Expr)); i >= 0 && len(x.Lhs) == len(x.Rhs) {
			return k.keyCopyKept(x.Lhs[i], root, depth)
		}
		// An assignment to the variable itself, which locals counts.
		return n == c.Node() && slices.Contains(x.Lhs, n.(ast.Expr))
	case *ast.ValueSpec:
		if i := slices.Index(x.Values, n.(ast.Expr)); i >= 0 && len(x.Names) == len(x.Values) {
			return k.keyCopyKept(x.Names[i], root, depth)
		}
	case *ast.ReturnStmt:
		// A return from the function that declares root ends the key's
		// uses, unless code there can run later, in a function literal or
		// a go statement, and use the key, or a copy of it, after the
		// caller changes it. A function literal's return hands the key
		// back to code that can still change it.
		for f := range p.Enclosing((*ast.FuncLit)(nil), (*ast.FuncDecl)(nil)) {
			return f.Node().Pos() <= root.Pos() && root.Pos() < f.Node().End() && !runsLater(f)
		}
	}
	return false
}

// runsLater reports whether function f holds code that may run after it
// returns: a function literal, or a go statement. A deferred call finishes
// before f's caller resumes.
func runsLater(f inspector.Cursor) bool {
	for c := range f.Preorder((*ast.FuncLit)(nil), (*ast.GoStmt)(nil)) {
		if c.Node() != f.Node() {
			return true
		}
	}
	return false
}

// keyCopyKept reports whether a key assigned to lhs is kept: lhs is _ or
// a local variable whose uses are kept, as for keyKept with root. A named
// result isn't: a bare return returns it with no use of it to check.
func (k *checker) keyCopyKept(lhs ast.Expr, root *types.Var, depth int) bool {
	id, ok := lhs.(*ast.Ident)
	if !ok {
		return false
	}
	if id.Name == "_" {
		return true
	}
	v := localVar(k.pass, id)
	return v != nil && !k.locals.results[v] && k.keyKept(v, root, depth+1)
}

// keyMethod reports whether a method of package pkg, called on a key,
// leaves it as it was: pkg declares the key's types, or the elliptic.Curve
// an ECDSA key embeds. An ECDH key's fields are unexported. None of their methods return the key itself but
// Public, which keyUseKept follows.
func keyMethod(pkg *types.Package) bool {
	return pkg != nil && slices.Contains([]string{"crypto/rsa", "crypto/ecdsa", "crypto/elliptic", "crypto/ecdh"}, pkg.Path())
}

// keyReaders are the functions, besides digestReaders, that only read a
// key they're given: RSA encryption, and crypto/x509's encodings and
// certificates, which return bytes.
var keyReaders = []string{
	"crypto/rsa.EncryptOAEP", "crypto/rsa.EncryptOAEPWithOptions", "crypto/rsa.DecryptOAEP",
	"crypto/rsa.EncryptPKCS1v15", "crypto/rsa.DecryptPKCS1v15", "crypto/rsa.DecryptPKCS1v15SessionKey",
	"crypto/x509.MarshalPKCS1PrivateKey", "crypto/x509.MarshalPKCS1PublicKey", "crypto/x509.MarshalPKCS8PrivateKey",
	"crypto/x509.MarshalPKIXPublicKey", "crypto/x509.MarshalECPrivateKey",
	"crypto/x509.CreateCertificate", "crypto/x509.CreateCertificateRequest",
}

// cryptoHash checks a crypto.Hash argument, reporting a value other than
// SHA-2 or SHA-3 under the rule bad and one it can't resolve under the rule
// unknown. When the function runs the hash, through (crypto.Hash).New, an
// approved hash can still get policy.HashRule's rule, because another
// implementation may be registered for it. It returns the hash's size in
// bytes when it's approved, and 0 otherwise.
func (k *checker) cryptoHash(a *argFindings, e ast.Expr, label, bad, unknown string, instantiates bool) int {
	if e == nil {
		a.notKnown(unknown, valueArg)
		return 0
	}
	tv, ok := k.constValue(e, 0)
	if !ok {
		a.notKnown(unknown, label+": "+types.ExprString(e))
		return 0
	}
	n, ok := types.Unalias(tv.Type).(*types.Named)
	if !ok || n.Obj().Pkg() == nil {
		a.notKnown(unknown, label+": "+types.ExprString(e))
		return 0
	}
	arg, name := hashConst(n.Obj().Pkg(), tv)
	size, ok := policy.ApprovedHash(name)
	if !ok {
		a.notAllowed(bad, label+": "+arg)
		return 0
	}
	switch r, ok := policy.HashRule(name, k.cfg.Deps, k.cfg.AllDeps, k.cfg.Packages); {
	case ok && instantiates:
		a.notKnown(r.ID, label+": "+arg)
	case !instantiates || k.hashNewApproved(name):
		a.allowed(label, arg)
	}
	return size
}

// constValue returns e's constant value, directly or through a local
// variable assigned once.
func (k *checker) constValue(e ast.Expr, depth int) (types.TypeAndValue, bool) {
	if depth > maxDepth {
		return types.TypeAndValue{}, false
	}
	e = ast.Unparen(e)
	if tv := k.pass.TypesInfo.Types[e]; tv.Value != nil {
		return tv, true
	}
	if id, ok := e.(*ast.Ident); ok {
		if v := localVar(k.pass, id); v != nil {
			if rhs := k.locals.value(v); rhs != nil {
				return k.constValue(rhs, depth+1)
			}
		}
	}
	return types.TypeAndValue{}, false
}

// isZero reports whether e is a constant zero, such as crypto.Hash(0).
func (k *checker) isZero(e ast.Expr) bool {
	tv, ok := k.constValue(e, 0)
	return ok && constant.Sign(tv.Value) == 0
}

// hashValue checks a hash.Hash argument for RSA-OAEP, such as sha256.New().
// A hash another rule reports, such as sha1.New(), isn't reported again.
func (k *checker) hashValue(a *argFindings, e ast.Expr) {
	if e == nil {
		a.notKnown("rsa-unknown", valueArg)
		return
	}
	switch kind, _ := k.hashValueKind(e, 0); kind {
	case hashNotApproved:
		a.notAllowed("rsa-hash", "hash: "+types.ExprString(e))
	case hashUnknown:
		a.notKnown("rsa-unknown", "hash: "+types.ExprString(e))
	case hashApproved:
		a.allowed("hash", types.ExprString(e))
	}
}

// hashValueKind classifies a hash.Hash: a call of a hash constructor that
// hashKind classifies, or a local variable holding one. name is as for
// hashKind.
func (k *checker) hashValueKind(e ast.Expr, depth int) (kind int, name string) {
	if depth > maxDepth {
		return hashUnknown, ""
	}
	switch x := ast.Unparen(e).(type) {
	case *ast.CallExpr:
		if len(x.Args) == 0 {
			return k.hashKind(x.Fun, depth+1)
		}
	case *ast.Ident:
		if v := localVar(k.pass, x); v != nil {
			if rhs := k.locals.value(v); rhs != nil {
				return k.hashValueKind(rhs, depth+1)
			}
		}
	}
	return hashUnknown, ""
}

// Ways a function takes RSA-PSS options.
const (
	pssSign   = iota // SignPSS: a nonzero opts.Hash overrides the hash.
	pssVerify        // VerifyPSS: opts.Hash is ignored.
	pssSigner        // (*rsa.PrivateKey).Sign: only opts.Hash names the hash.
)

// pss checks an RSA-PSS hash and the salt length in opts, a *rsa.PSSOptions.
// It reports whether they're what CAVP tested: a hash in policy.RSASignatureHashes,
// which (crypto.Hash).New returns the module's implementation of
// (hashNewApproved), and a salt as long as the hash. rsa.PSSSaltLengthAuto,
// also nil options, isn't: with FIPS 140-3 mode off, signing uses the
// longest salt that fits, and verification accepts any.
func (k *checker) pss(a *argFindings, hash, opts ast.Expr, mode int) bool {
	if opts == nil {
		a.notKnown("rsa-unknown", valueArg)
		return false
	}
	fields, ok := k.literal(opts, "crypto/rsa.PSSOptions", 0)
	if !ok {
		// Verification takes the hash from its argument. SignPSS takes it
		// from the options when it isn't zero, and (*rsa.PrivateKey).Sign
		// always does.
		name := map[int]string{pssVerify: "PSS options", pssSign: "PSS signing options", pssSigner: "PSS signer options"}[mode]
		a.notKnownAs("rsa-unknown", name, "opts: "+types.ExprString(opts))
		if mode == pssVerify {
			k.cryptoHash(a, hash, "hash", "rsa-hash", "rsa-unknown", true)
		}
		return false
	}
	var size int
	var used ast.Expr
	switch h := fields["Hash"]; {
	case mode == pssSigner && h == nil:
		a.notAllowed("rsa-hash", "hash: crypto.Hash(0)")
	case mode == pssSigner, mode == pssSign && h != nil && !k.isZero(h):
		// In SignPSS, a non-constant opts.Hash may override the hash, and
		// cryptoHash reports it as unknown.
		size, used = k.cryptoHash(a, h, "opts.Hash", "rsa-hash", "rsa-unknown", true), h
	default:
		size, used = k.cryptoHash(a, hash, "hash", "rsa-hash", "rsa-unknown", true), hash
	}
	salt := fields["SaltLength"]
	n, ok := 0, true
	if salt != nil {
		n, ok = k.intValue(salt, 0)
	}
	switch {
	case !ok:
		a.notKnown("rsa-unknown", "salt length: "+types.ExprString(salt))
	case n == 0 && mode == pssVerify:
		// rsa.PSSSaltLengthAuto. Verification takes the salt length from the
		// signature, and the module accepts one longer than the hash,
		// marking the operation non-approved rather than failing, even with
		// fips140=only.
		a.notKnown("rsa-unknown", "salt length: automatic")
	case n <= 0:
		// PSSSaltLengthAuto or PSSSaltLengthEqualsHash. When signing in
		// FIPS 140-3 mode, Go caps the automatic length at the hash size.
	case size > 0 && n > size:
		a.notAllowed("rsa-pss-salt", "salt length: "+strconv.Itoa(n))
	case size == 0 && n > policy.MinApprovedHashSize:
		a.notKnown("rsa-unknown", "salt length: "+strconv.Itoa(n))
	}
	name := k.hashName(used)
	return ok && size > 0 && (n == size || n == pssSaltLengthEqualsHash) && slices.Contains(policy.RSASignatureHashes, name) && k.hashNewApproved(name)
}

// pssSaltLengthEqualsHash is rsa.PSSSaltLengthEqualsHash.
const pssSaltLengthEqualsHash = -1

// pssRandom reports whether the random source of an RSA-PSS signature, from
// which Go reads the salt whatever cryptocustomrand is, is the module's
// DRBG: crypto/rand.Reader where it's kept. A nil source panics.
func (k *checker) pssRandom(e ast.Expr) bool {
	return e != nil && k.readerKind(e, 0) == readerDefault && k.moduleRandom(e, true)
}

// hashNewApproved reports whether (crypto.Hash).New on the crypto.Hash
// constant name returns the module's implementation: it's SHA-2 or SHA-3,
// no rule reports it, and every program that links the package keeps the
// standard library's registration (Config.HashKept).
func (k *checker) hashNewApproved(name string) bool {
	_, reported := policy.HashRule(name, k.cfg.Deps, k.cfg.AllDeps, k.cfg.Packages)
	return !reported && k.hashKept(name)
}

// oaep checks the hashes in opts, a *rsa.OAEPOptions. A zero MGFHash
// means Hash.
func (k *checker) oaep(a *argFindings, opts ast.Expr) {
	if opts == nil {
		a.notKnown("rsa-unknown", valueArg)
		return
	}
	fields, ok := k.literal(opts, "crypto/rsa.OAEPOptions", 0)
	if !ok {
		a.notKnownAs("rsa-unknown", "OAEP options", "opts: "+types.ExprString(opts))
		return
	}
	if h := fields["Hash"]; h != nil {
		k.cryptoHash(a, h, "hash", "rsa-hash", "rsa-unknown", true)
	} else {
		a.notAllowed("rsa-hash", "hash: crypto.Hash(0)")
	}
	if m := fields["MGFHash"]; m != nil && !k.isZero(m) {
		k.cryptoHash(a, m, "MGF hash", "rsa-hash", "rsa-unknown", true)
	}
}

// rsaSignerOpts checks the crypto.SignerOpts of (*rsa.PrivateKey).Sign: a
// crypto.Hash for PKCS #1 v1.5, which ignores the random source, or a
// *rsa.PSSOptions for PSS, which uses it. It reports whether the options
// are PKCS #1 v1.5 with a hash in policy.RSASignatureHashes, or PSS that pss and
// pssRandom accept.
func (k *checker) rsaSignerOpts(a *argFindings, random, opts ast.Expr) bool {
	if opts == nil {
		a.notKnown("rsa-unknown", valueArg)
		return false
	}
	switch t := k.pass.TypesInfo.TypeOf(opts); {
	case isNamed(t, "crypto.Hash"):
		k.cryptoHash(a, opts, "hash", "rsa-hash", "rsa-unknown", false)
		return slices.Contains(policy.RSASignatureHashes, k.hashName(opts))
	case isNamed(t, "crypto/rsa.PSSOptions"):
		k.reader(a, random, true, false)
		return k.pss(a, nil, opts, pssSigner) && k.pssRandom(random)
	default:
		a.notKnownAs("rsa-unknown", "signer options", "opts: "+types.ExprString(opts))
	}
	return false
}

// hashName returns the name of the crypto.Hash constant e resolves to, such
// as "SHA256", or "" when it doesn't resolve to one.
func (k *checker) hashName(e ast.Expr) string {
	if e == nil {
		return ""
	}
	tv, ok := k.constValue(e, 0)
	if !ok || !isNamed(tv.Type, "crypto.Hash") {
		return ""
	}
	n := types.Unalias(tv.Type).(*types.Named)
	_, name := hashConst(n.Obj().Pkg(), tv)
	return name
}

// digestReaders are the functions that read a digest without changing it,
// so a digest digest follows may be passed to them.
var digestReaders = []string{
	"crypto/rsa.SignPKCS1v15", "crypto/rsa.VerifyPKCS1v15", "crypto/rsa.SignPSS", "crypto/rsa.VerifyPSS",
	"(*crypto/rsa.PrivateKey).Sign",
	"crypto/ecdsa.SignASN1", "crypto/ecdsa.Sign", "crypto/ecdsa.VerifyASN1", "crypto/ecdsa.Verify",
	"(*crypto/ecdsa.PrivateKey).Sign",
}

// digest returns the hash, by crypto.Hash constant name such as "SHA256",
// when e is the whole output of SHA-2 or SHA-3 in the module: an array from
// a function such as sha256.Sum256, sliced whole, or h.Sum(nil) of a hash
// from a constructor such as sha256.New, directly or through local
// variables that only digestReaders read. Otherwise it returns "".
func (k *checker) digest(e ast.Expr, depth int) string {
	if e == nil || depth > maxDepth {
		return ""
	}
	switch x := ast.Unparen(e).(type) {
	case *ast.SliceExpr:
		id, ok := ast.Unparen(x.X).(*ast.Ident)
		if !ok || x.Low != nil || x.High != nil || x.Slice3 {
			return ""
		}
		v := localVar(k.pass, id)
		if v == nil || !k.digestKept(v) {
			return ""
		}
		value := k.locals.value(v)
		if call, ok := ast.Unparen(value).(*ast.CallExpr); ok {
			fn, ok := typeutil.Callee(k.pass.TypesInfo, call).(*types.Func)
			if ok && fn.Pkg() != nil && policy.ApprovedSumFunc(fn.FullName()) {
				if _, reported := policy.RuleFor(fn.Pkg().Path(), symbolName(fn), k.cfg.Deps); reported {
					return ""
				}
				return policy.FuncHash(fn.FullName())
			}
		}
		// A slice of a digest is all of it.
		return k.digest(value, depth+1)
	case *ast.CallExpr:
		// h.Sum(b) appends the digest to b, so only nil gives it alone.
		sel, ok := ast.Unparen(x.Fun).(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "Sum" || len(x.Args) != 1 || !k.pass.TypesInfo.Types[x.Args[0]].IsNil() {
			return ""
		}
		if s, ok := k.pass.TypesInfo.Selections[sel]; !ok || s.Kind() != types.MethodVal {
			return ""
		}
		return k.heldHash(sel.X, depth+1)
	case *ast.Ident:
		v := localVar(k.pass, x)
		if v == nil || !k.digestKept(v) {
			return ""
		}
		return k.digest(k.locals.value(v), depth+1)
	}
	return ""
}

// heldHash returns the hash, by crypto.Hash constant name, of e, a
// hash.Hash: a call of a constructor of SHA-2 or SHA-3 in the module, or a
// local variable holding one that only hashMethods use. Anything else could
// replace the hash, as by *h = *sha3.New512() or a function that's passed
// it. Otherwise it returns "".
func (k *checker) heldHash(e ast.Expr, depth int) string {
	if depth > maxDepth {
		return ""
	}
	switch x := ast.Unparen(e).(type) {
	case *ast.CallExpr:
		if len(x.Args) == 0 {
			if kind, name := k.hashKind(x.Fun, depth+1); kind == hashApproved {
				return name
			}
		}
	case *ast.Ident:
		v := localVar(k.pass, x)
		if v == nil || !k.hashHeld(v) {
			return ""
		}
		if rhs := k.locals.value(v); rhs != nil {
			return k.heldHash(rhs, depth+1)
		}
	}
	return ""
}

// hashMethods are the hash.Hash methods, and io.ByteWriter's and
// io.StringWriter's, which can't replace the hash.
var hashMethods = []string{"Write", "WriteByte", "WriteString", "Sum", "Reset", "Size", "BlockSize"}

// hashHeld reports whether every use of v, a local variable holding a hash,
// calls one of hashMethods on it.
func (k *checker) hashHeld(v *types.Var) bool {
	for _, c := range k.locals.uses[v] {
		n, p := c.Node(), c.Parent()
		for {
			paren, ok := p.Node().(*ast.ParenExpr)
			if !ok {
				break
			}
			n, p = paren, p.Parent()
		}
		sel, ok := p.Node().(*ast.SelectorExpr)
		if !ok || sel.X != n || !slices.Contains(hashMethods, sel.Sel.Name) {
			return false
		}
		if s, ok := k.pass.TypesInfo.Selections[sel]; !ok || s.Kind() != types.MethodVal {
			return false
		}
		call, ok := p.Parent().Node().(*ast.CallExpr)
		if !ok || call.Fun != sel {
			return false
		}
	}
	return true
}

// digestKept reports whether every use of v, a local variable holding a
// digest, passes it, or for an array all of it sliced, to one of
// digestReaders.
func (k *checker) digestKept(v *types.Var) bool {
	for _, c := range k.locals.uses[v] {
		n, p := c.Node(), c.Parent()
		for {
			paren, ok := p.Node().(*ast.ParenExpr)
			if !ok {
				break
			}
			n, p = paren, p.Parent()
		}
		if s, ok := p.Node().(*ast.SliceExpr); ok && s.X == n && s.Low == nil && s.High == nil && !s.Slice3 {
			n, p = s, p.Parent()
		}
		call, ok := p.Node().(*ast.CallExpr)
		if !ok || !slices.Contains(call.Args, n.(ast.Expr)) {
			return false
		}
		fn, ok := typeutil.Callee(k.pass.TypesInfo, call).(*types.Func)
		if !ok || !slices.Contains(digestReaders, fn.FullName()) {
			return false
		}
	}
	return true
}

// rsaDecrypterOpts checks the crypto.DecrypterOpts of
// (*rsa.PrivateKey).Decrypt: nil or a *rsa.PKCS1v15DecryptOptions for
// PKCS #1 v1.5, or a *rsa.OAEPOptions for OAEP.
func (k *checker) rsaDecrypterOpts(a *argFindings, opts ast.Expr) {
	if opts == nil {
		a.notKnown("rsa-unknown", valueArg)
		return
	}
	switch t := k.pass.TypesInfo.TypeOf(opts); {
	case k.pass.TypesInfo.Types[opts].IsNil(), isNamed(t, "crypto/rsa.PKCS1v15DecryptOptions"):
		a.notAllowed("rsa-pkcs1v15-encryption", "opts: "+types.ExprString(opts))
	case isNamed(t, "crypto/rsa.OAEPOptions"):
		k.oaep(a, opts)
	default:
		a.notKnownAs("rsa-unknown", "decrypter options", "opts: "+types.ExprString(opts))
	}
}

// ecdsaOpts checks the hash that the crypto.SignerOpts of
// (*ecdsa.PrivateKey).Sign names. nil names none. A deterministic signature,
// with a nil random source, runs the hash.
func (k *checker) ecdsaOpts(a *argFindings, opts ast.Expr, deterministic bool) {
	if opts == nil {
		a.notKnown("ecdsa-unknown", valueArg)
		return
	}
	if k.pass.TypesInfo.Types[opts].IsNil() {
		return
	}
	if isNamed(k.pass.TypesInfo.TypeOf(opts), "crypto.Hash") {
		k.cryptoHash(a, opts, "hash", "ecdsa-hash", "ecdsa-unknown", deterministic)
		return
	}
	a.notKnown("ecdsa-unknown", "opts: "+types.ExprString(opts))
}

// ed25519Opts checks Ed25519 options for Ed25519ctx: a context with a zero
// hash. A crypto.Hash has no context, and with crypto.SHA512 the context is
// Ed25519ph's. It reports whether the options resolve to pure Ed25519 or
// Ed25519ph, the variants CAVP tested. Sign returns an error for any other
// hash, and nil options panic.
func (k *checker) ed25519Opts(a *argFindings, opts ast.Expr) bool {
	if opts == nil {
		a.notKnown("ed25519-unknown", valueArg)
		return false
	}
	if k.pass.TypesInfo.Types[opts].IsNil() {
		return false
	}
	if isNamed(k.pass.TypesInfo.TypeOf(opts), "crypto.Hash") {
		return k.ed25519Hash(opts)
	}
	fields, ok := k.literal(opts, "crypto/ed25519.Options", 0)
	if !ok {
		a.notKnown("ed25519-unknown", "opts: "+types.ExprString(opts))
		return false
	}
	if fields == nil {
		return false // A nil *ed25519.Options.
	}
	h := fields["Hash"]
	ctx := fields["Context"]
	if ctx == nil {
		return h == nil || k.ed25519Hash(h)
	}
	c, ctxKnown := k.constValue(ctx, 0)
	if ctxKnown && constant.StringVal(c.Value) == "" {
		return h == nil || k.ed25519Hash(h)
	}
	if h != nil && !k.isZero(h) {
		if _, ok := k.constValue(h, 0); ok {
			// Ed25519ph, or a hash Sign rejects.
			return ctxKnown && k.ed25519Hash(h)
		}
		a.notKnown("ed25519-unknown", "hash: "+types.ExprString(h))
		return false
	}
	if !ctxKnown {
		a.notKnown("ed25519-unknown", "context: "+types.ExprString(ctx))
		return false
	}
	a.notAllowed("ed25519ctx", "context: "+types.ExprString(ctx))
	return false
}

// ed25519Hash reports whether h, an Ed25519 option's hash, is zero, for
// pure Ed25519, or crypto.SHA512, for Ed25519ph.
func (k *checker) ed25519Hash(h ast.Expr) bool {
	return k.isZero(h) || k.hashName(h) == "SHA512"
}

// literal returns the fields that e sets, where e is a composite literal of
// the struct type name, such as "crypto/rsa.PSSOptions", or its address,
// directly or through a local variable assigned once and read only here.
// A nil e sets none. ok is false when fipsy can't tell.
func (k *checker) literal(e ast.Expr, name string, depth int) (fields map[string]ast.Expr, ok bool) {
	if depth > maxDepth {
		return nil, false
	}
	e = ast.Unparen(e)
	if k.pass.TypesInfo.Types[e].IsNil() {
		return nil, true
	}
	var lit *ast.CompositeLit
	switch x := e.(type) {
	case *ast.CompositeLit:
		lit = x
	case *ast.UnaryExpr:
		if x.Op == token.AND {
			lit, _ = ast.Unparen(x.X).(*ast.CompositeLit)
		}
	case *ast.Ident:
		// A variable read elsewhere could be changed there, as by
		// opts.Hash = crypto.SHA1.
		if v := localVar(k.pass, x); v != nil && k.locals.reads[v] == 1 {
			if rhs := k.locals.value(v); rhs != nil {
				return k.literal(rhs, name, depth+1)
			}
		}
	}
	if lit == nil {
		return nil, false
	}
	t := k.pass.TypesInfo.TypeOf(lit)
	st, ok := t.Underlying().(*types.Struct)
	if !ok || !isNamed(t, name) {
		return nil, false
	}
	fields = map[string]ast.Expr{}
	for i, elt := range lit.Elts {
		if kv, ok := elt.(*ast.KeyValueExpr); ok {
			if id, ok := kv.Key.(*ast.Ident); ok {
				fields[id.Name] = kv.Value
			}
			continue
		}
		if i < st.NumFields() {
			fields[st.Field(i).Name()] = elt
		}
	}
	return fields, true
}

// isNamed reports whether t, or the type t points to, is the named type
// name, such as "crypto.Hash".
func isNamed(t types.Type, name string) bool {
	if p, ok := types.Unalias(t).(*types.Pointer); ok {
		t = p.Elem()
	}
	n, ok := types.Unalias(t).(*types.Named)
	return ok && n.Obj().Pkg() != nil && n.Obj().Pkg().Path()+"."+n.Obj().Name() == name
}

// reportedCall reports whether e, through local variables, is a call of a
// function that RuleFor reports, such as crypto/ecdh.X25519.
func (k *checker) reportedCall(e ast.Expr, depth int) bool {
	if e == nil || depth > maxDepth {
		return false
	}
	switch x := ast.Unparen(e).(type) {
	case *ast.CallExpr:
		fn, ok := typeutil.Callee(k.pass.TypesInfo, x).(*types.Func)
		if !ok || fn.Pkg() == nil {
			return false
		}
		_, reported := policy.RuleFor(fn.Pkg().Path(), symbolName(fn.Origin()), k.cfg.Deps)
		return reported
	case *ast.Ident:
		if v := localVar(k.pass, x); v != nil {
			if rhs := k.locals.value(v); rhs != nil {
				return k.reportedCall(rhs, depth+1)
			}
		}
	}
	return false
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
