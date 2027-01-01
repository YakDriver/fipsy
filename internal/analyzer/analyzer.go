// Package analyzer is fipsy's go/analysis analyzer. It finds references in a
// package's source to cryptography, such as crypto/md5.Sum or
// crypto.SHA1.New, and classifies them with the rules in package policy. A
// reference that no rule flags is approved when it's an approved service of
// the target's module, and unassessed otherwise.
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
	// AllDeps is set when Deps lists every module that provides a package
	// to the build, so a module it doesn't list isn't in the build.
	AllDeps bool
	// Packages holds the build's package paths, as for policy.HashRule, or
	// is nil when they aren't known.
	Packages map[string]bool
	// Module is the target's module version, such as "v1.26.0", or empty
	// when it isn't known. Rules that don't cover it don't apply, and with
	// an empty Module, rules whose class depends on the module are unknown.
	Module string
	// IncludeTests checks files ending in _test.go too.
	IncludeTests bool
	// CustomRand maps package paths to whether a program that links the
	// package has cryptocustomrand=1 in its DefaultGODEBUG, so crypto APIs
	// use a caller's random io.Reader instead of ignoring it. A package
	// that isn't in the map may be in either kind of program.
	CustomRand map[string]bool
	// ReaderKept maps package paths to whether every program that links the
	// package keeps crypto/rand.Reader as the standard library sets it, the
	// module's DRBG: nothing in the program can assign to it or take its
	// address. A package that isn't in the map may be in a program that
	// replaces it.
	ReaderKept map[string]bool
	// HashKept maps package paths to the crypto.Hash constants, by name
	// such as "SHA256", for which every program that links the package
	// keeps the standard library's registration, which the package's
	// imports initialize first: no package in the program outside the
	// standard library registers an implementation for the hash, so
	// (crypto.Hash).New returns the module's. A package that isn't
	// in the map, or a hash that isn't in its set, may be in a program that
	// registers another.
	HashKept map[string]map[string]bool
	// Open holds the packages that an importer of a scanned package's
	// exported API can link into a program of its own, which can set
	// cryptocustomrand=1, replace crypto/rand.Reader, or register a hash.
	// There, CustomRand, ReaderKept, and HashKept say only what the scanned
	// programs do. A use is classified with what they don't hold as unknown,
	// and also with them, and when the two differ, the reference is an
	// Alternative instead.
	Open map[string]bool
	// TestRandom maps package paths to whether a test binary that links the
	// package links testing/cryptotest, whose SetGlobalRandom replaces the
	// randomness of every crypto API, the module's DRBG included, for the
	// rest of a test. It panics outside a test binary. nil means the
	// programs aren't known, and then a package that imports
	// testing/cryptotest counts.
	TestRandom map[string]bool
	// FailOn lists the classes of use that get a diagnostic. nil means
	// policy.DefaultFailOn. Every use is in the result either way.
	FailOn []string
	// Waivers are the waiver blocks from fipsy.hcl and its waiver files.
	Waivers []policy.WaiverBlock
	// Date is the day expiry is checked against, YYYY-MM-DD. Empty expires
	// nothing, so a caller sets it.
	Date string
	// IgnoreComments ignores //fipsy:waive comments, for a dependency: a
	// waiver records the program owner's decision, and a dependency's
	// author can't make it (docs/design/initial.md, Waivers).
	IgnoreComments bool
	// Standard reports whether the package at an import path is in the
	// standard library, or is nil when none is analyzed. The standard
	// library's hashes and ciphers are the module's, or have rules, so its
	// types aren't implementations of their own.
	Standard func(pkg string) bool
}

// Result is what the analyzer finds in a package, in source order.
type Result struct {
	Uses []policy.Use
	// Waivers are problems with //fipsy:waive comments, and uses that an
	// expired waiver block matches.
	Waivers []policy.WaiverFinding
	// Matched names the waiver blocks that match a use in the package,
	// expired or not, so a caller that sees every package can report the
	// rest as stale.
	Matched []string
	// Alternatives are the references in an Open package whose uses
	// differ with the scanned programs' settings. Their uses, waiver
	// findings, and matched blocks are in neither Uses, Waivers, nor
	// Matched, so a caller can choose one outcome by what reaches them.
	Alternatives []Alternative
	// Omitted are the references that policy.Omitted says aren't uses. An
	// Open package's reference can be here twice.
	Omitted []Omission
}

// Omission is a reference that isn't a use, and the reason policy.Omitted
// gives. Pos is the position in the file as it is, without //line
// adjustments, which can give two files' references one position.
type Omission struct {
	Reason string
	Pos    token.Position
}

// Alternative is a reference's two outcomes: Open, with the settings that
// an importer of the exported API can change unknown, and Programs, with
// the settings of the scanned programs that link the package. Open holds
// for any program.
type Alternative struct {
	Open, Programs Outcome
}

// Outcome is a reference's uses, the findings of the expired waiver blocks
// that match them, and the names of the blocks that match them.
type Outcome struct {
	Uses    []policy.Use
	Waivers []policy.WaiverFinding
	Matched []string
}

// alternative is an Alternative while Run builds it.
type alternative struct {
	open, programs side
}

// side is an outcome's uses, with each one's diagnostic, and its waivers.
type side struct {
	uses    []policy.Use
	diags   []analysis.Diagnostic
	waivers []waiverFinding
	matched []string
}

func (s side) outcome() Outcome {
	return Outcome{Uses: s.uses, Waivers: findings(s.waivers), Matched: s.matched}
}

// findings returns ws without their positions.
func findings(ws []waiverFinding) []policy.WaiverFinding {
	var out []policy.WaiverFinding
	for _, w := range ws {
		out = append(out, w.WaiverFinding)
	}
	return out
}

// Doc describes the analyzer.
const Doc = "report uses of cryptography outside the Go Cryptographic Module, and module algorithms used in ways the Security Policy doesn't allow"

// New returns an analyzer whose result is a Result. It reports each unwaived
// use whose class is in cfg.FailOn, and each waiver problem, as a
// diagnostic with the rule ID as its category.
func New(cfg Config) *analysis.Analyzer {
	return &analysis.Analyzer{
		Name:       "fipsy",
		Doc:        Doc,
		URL:        "https://github.com/YakDriver/fipsy",
		ResultType: reflect.TypeFor[Result](),
		Run: func(pass *analysis.Pass) (any, error) {
			return Run(pass, cfg), nil
		},
	}
}

// Run analyzes the package in pass with cfg and reports diagnostics, as the
// analyzer from New does. It's for an analyzer that works out cfg for each
// package, such as from the package's fipsy.hcl.
func Run(pass *analysis.Pass, cfg Config) Result {
	var uses []policy.Use
	var diags []analysis.Diagnostic
	var omitted []Omission
	// The file's own name: a //line directive can name any file, so the
	// adjusted name could pass a program file off as a test.
	files := slices.DeleteFunc(slices.Clone(pass.Files), func(f *ast.File) bool {
		return !cfg.IncludeTests && strings.HasSuffix(pass.Fset.File(f.FileStart).Name(), "_test.go")
	})
	addUse := func(pos token.Pos, fn *types.Func, arg, direction string, r policy.Rule, unresolved []string, known []policy.Known) {
		r, ok := r.ForModule(cfg.Module)
		if !ok {
			return
		}
		reason, unresolved := policy.UnresolvedReason(r, unresolved, known)
		// The adjusted position, so a cgo file's use points into the .go file
		// rather than the generated one the compiler sees.
		p := pass.Fset.Position(pos)
		uses = append(uses, policy.Use{
			Rule: r.ID, Class: r.Class, Function: fn.FullName(), Argument: arg, Unresolved: unresolved, Direction: direction,
			Package: pass.Pkg.Path(), File: p.Filename, Line: p.Line, Column: p.Column,
			Message: reason, Source: r.Source, Evidence: []string{policy.EvidenceReferenced},
		})
		msg := fmt.Sprintf("%s (%s): %s", fn.FullName(), r.Class, reason)
		if arg != "" {
			msg = fmt.Sprintf("%s with %s (%s): %s", fn.FullName(), arg, r.Class, reason)
		}
		// A source can name a section after its URL, such as "...pdf
		// Table 8". The link is the URL, and the message names the section.
		url, section := r.SourceURL()
		if section != "" {
			msg += " See " + section + "."
		}
		diags = append(diags, analysis.Diagnostic{Pos: pos, Category: r.ID, Message: msg, URL: url})
	}
	add := func(pos token.Pos, fn *types.Func, arg, direction string, r policy.Rule) {
		addUse(pos, fn, arg, direction, r, nil, nil)
	}

	in := inspector.New(files)
	k := &checker{pass: pass, locals: newLocals(pass, in), cfg: cfg, add: add, addUnresolved: addUse, open: cfg.Open[pass.Pkg.Path()]}
	std := cfg.Standard != nil && cfg.Standard(pass.Pkg.Path())
	// reference adds the uses of the function that c, a selector or an
	// identifier, refers to.
	reference := func(c inspector.Cursor) {
		switch n := c.Node().(type) {
		case *ast.SelectorExpr:
			// A method is always referred to through a selector, so
			// (crypto.Hash).New is handled here, with its receiver.
			fn := funcOf(pass, n.Sel)
			if fn == nil || fn.FullName() != hashNew {
				return
			}
			arg, name := hashArgument(pass, n, fn)
			before := len(uses)
			if r, ok := policy.HashRule(name, cfg.Deps, cfg.AllDeps, cfg.Packages); ok {
				add(n.Sel.Pos(), fn, arg, "", r)
			} else if r, ok := policy.ApprovedRule(fn.Pkg().Path(), symbolName(fn), cfg.Module); ok && k.hashKept(name) {
				add(n.Sel.Pos(), fn, arg, "", r)
			}
			if len(uses) == before {
				add(n.Sel.Pos(), fn, arg, "", policy.UnassessedRule())
			}
			// The receiver is the hash, unless it's a method expression's
			// type, crypto.Hash.New.
			if !pass.TypesInfo.Types[n.X].IsType() {
				traces := []policy.Trace{k.trace("receiver", n.X, traceConst)}
				for i := before; i < len(uses); i++ {
					uses[i].Traces = traces
				}
			}
		case *ast.Ident:
			fn := funcOf(pass, n)
			if fn == nil || fn.FullName() == hashNew {
				return
			}
			before := len(uses)
			args := k.use(c, fn)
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
			// A use no rule covers is unassessed, including one whose rule
			// doesn't cover the target's module, unless it's an approved
			// service whose argument checks, if any, passed. A call through
			// an interface is a use only as an approved service whose checks
			// traced the value that chose the algorithm, such as
			// (ecdh.Curve).GenerateKey on a curve from ecdh.P256.
			if len(uses) == before && policy.Inventoried(fn.Pkg().Path()) {
				r, ok := policy.ApprovedRule(fn.Pkg().Path(), symbolName(fn), cfg.Module)
				switch {
				case isInterfaceMethod(fn):
					if ok && args == argsPassed {
						add(n.Pos(), fn, "", "", r)
					}
				case !ok:
					if reason, omit := policy.Omitted(pass.Pkg.Path(), fn.Pkg().Path(), symbolName(fn), cfg.Deps); omit {
						omitted = append(omitted, Omission{Reason: reason, Pos: pass.Fset.PositionFor(n.Pos(), false)})
					} else {
						add(n.Pos(), fn, "", "", policy.UnassessedRule())
					}
				case args == argsNotPassed:
					add(n.Pos(), fn, "", "", policy.UnassessedRule())
				default:
					add(n.Pos(), fn, "", "", r)
				}
			}
			// A call whose arguments a check read shows where they came from.
			if call, ok := callAt(c); ok && args != argsUnchecked {
				recv, arg := k.operands(c, n, call.Node().(*ast.CallExpr))
				traces := k.traces(fn, recv, arg)
				for i := before; i < len(uses); i++ {
					uses[i].Traces = traces
				}
			}
		}
	}
	var groups []alternative
	// forwarding is the declaration of a golang.org/x/crypto function that
	// forwards to the standard library at this version, while the walk is
	// in it. Each file has its own range of positions, but the files'
	// ranges needn't be in the walk's order, so only containment counts.
	var forwarding *ast.FuncDecl
	for c := range in.Root().Preorder((*ast.FuncDecl)(nil), (*ast.SelectorExpr)(nil), (*ast.Ident)(nil)) {
		if forwarding != nil && forwarding.Pos() <= c.Node().Pos() && c.Node().End() <= forwarding.End() {
			continue
		}
		forwarding = nil
		n, ok := c.Node().(*ast.FuncDecl)
		if !ok {
			before := len(uses)
			reference(c)
			if !k.open {
				continue
			}
			// Again with the programs' settings. The reference has
			// alternatives only when they give other uses.
			mid := len(uses)
			k.open = false
			reference(c)
			k.open = true
			if !reflect.DeepEqual(uses[before:mid], uses[mid:]) {
				groups = append(groups, alternative{
					open:     side{uses: slices.Clone(uses[before:mid]), diags: slices.Clone(diags[before:mid])},
					programs: side{uses: slices.Clone(uses[mid:]), diags: slices.Clone(diags[mid:])},
				})
				mid = before
			}
			uses, diags = uses[:mid], diags[:mid]
			continue
		}
		if fn, ok := pass.TypesInfo.Defs[n.Name].(*types.Func); ok && policy.Forwards(pass.Pkg.Path(), symbolName(fn), cfg.Deps) {
			forwarding = n
			continue
		}
		fn, r, ok := implementation(pass, n)
		if std || !ok {
			continue
		}
		before := len(uses)
		add(n.Name.Pos(), fn, "", "", r)
		// The method is the use's own code, which fipsy scan's
		// reachability names as reach.FuncID does.
		if len(uses) > before {
			uses[before].Caller = fn.FullName()
		}
	}

	var sides []*side
	for i := range groups {
		sides = append(sides, &groups[i].open, &groups[i].programs)
	}
	var waivers []waiverFinding
	if !cfg.IgnoreComments {
		// A comment waives the uses on a line, so it waives an
		// alternative's uses either way.
		all, allDiags := slices.Clone(uses), slices.Clone(diags)
		side := slices.Repeat([]int{-1}, len(uses))
		for i, s := range sides {
			all, allDiags = append(all, s.uses...), append(allDiags, s.diags...)
			side = append(side, slices.Repeat([]int{i}, len(s.uses))...)
		}
		var bySide map[int][]waiverFinding
		waivers, bySide = applyWaivers(pass, files, all, allDiags, side)
		uses, all = all[:len(uses)], all[len(uses):]
		for i, s := range sides {
			s.uses, all = all[:len(s.uses)], all[len(s.uses):]
			s.waivers = bySide[i]
		}
	}
	expired, matched := applyBlocks(pass, cfg, uses, diags)
	waivers = append(waivers, expired...)
	for _, s := range sides {
		var expired []waiverFinding
		expired, s.matched = applyBlocks(pass, cfg, s.uses, s.diags)
		s.waivers = append(s.waivers, expired...)
	}
	failOn := cfg.FailOn
	if failOn == nil {
		failOn = policy.DefaultFailOn
	}
	report := func(uses []policy.Use, diags []analysis.Diagnostic, waivers []waiverFinding) {
		for i, u := range uses {
			if u.Waived == nil && slices.Contains(failOn, u.Class) {
				pass.Report(diags[i])
			}
		}
		for _, w := range waivers {
			pass.Report(analysis.Diagnostic{Pos: w.pos, Category: w.Rule, Message: w.Message, URL: waiverDoc})
		}
	}
	report(uses, diags, waivers)
	r := Result{Uses: uses, Waivers: findings(waivers), Matched: matched, Omitted: omitted}
	for _, g := range groups {
		// The open uses are the ones that hold for any program.
		report(g.open.uses, g.open.diags, g.open.waivers)
		r.Alternatives = append(r.Alternatives, Alternative{Open: g.open.outcome(), Programs: g.programs.outcome()})
	}
	return r
}

const (
	waiverDoc      = "https://yakdriver.github.io/fipsy/waivers.html#waiver-problems"
	waiveDirective = "//fipsy:waive"
)

type waiverFinding struct {
	policy.WaiverFinding
	pos token.Pos
}

// applyWaivers marks the uses that //fipsy:waive comments in files waive,
// and returns the problems with those comments, in source order. A comment
// on its own line waives the uses on the next line, and one after code
// waives the uses on its line. diags holds each use's position. Lines are
// compared without //line adjustments, so a directive can't move a waiver
// onto another line.
//
// side gives each use's outcome: -1 for a use with one, and otherwise an
// index into the alternatives' sides, 2g for alternative g's open outcome
// and 2g+1 for its programs'. A comment whose line has only alternatives'
// uses, and no use in one kind of outcome, open or programs', is unused
// when that kind is chosen. So that problem is returned with that kind's
// outcome of each alternative on the line, for the caller to report if it
// chooses one. A line's uses are nearly always in one function, whose
// alternatives get one choice. If two get different ones, as function
// literals on one line can, it can be reported though the other's outcome
// uses the comment.
func applyWaivers(pass *analysis.Pass, files []*ast.File, uses []policy.Use, diags []analysis.Diagnostic, side []int) ([]waiverFinding, map[int][]waiverFinding) {
	type line struct {
		file string
		n    int
	}
	at := map[line][]int{}
	for i, d := range diags {
		p := pass.Fset.PositionFor(d.Pos, false)
		at[line{p.Filename, p.Line}] = append(at[line{p.Filename, p.Line}], i)
	}
	var out []waiverFinding
	bySide := map[int][]waiverFinding{}
	finding := func(c *ast.Comment, rule, msg string) waiverFinding {
		p := pass.Fset.Position(c.Pos())
		return waiverFinding{
			Rule: rule, Message: msg, Package: pass.Pkg.Path(), File: p.Filename, Line: p.Line, Column: p.Column,
			pos: c.Pos(),
		}
	}
	const unused = "The waiver matches no use: a waiver on its own line applies to the next line, and one after code to its line."
	for _, f := range files {
		for _, cg := range f.Comments {
			for _, c := range cg.List {
				category, reason, ok, invalid := parseWaiver(c.Text)
				if !ok {
					continue
				}
				if invalid != "" {
					out = append(out, finding(c, policy.RuleWaiverInvalid, invalid))
					continue
				}
				p := pass.Fset.PositionFor(c.Pos(), false)
				target := line{p.Filename, p.Line}
				if ownLine(pass, c) {
					target.n++
				}
				matched := at[target]
				if len(matched) == 0 {
					out = append(out, finding(c, policy.RuleWaiverUnused, unused))
					continue
				}
				if !slices.ContainsFunc(matched, func(i int) bool { return side[i] < 0 }) {
					for kind := range 2 {
						if slices.ContainsFunc(matched, func(i int) bool { return side[i]%2 == kind }) {
							continue
						}
						for _, i := range matched {
							s := side[i] - side[i]%2 + kind
							if !slices.ContainsFunc(bySide[s], func(w waiverFinding) bool { return w.pos == c.Pos() }) {
								bySide[s] = append(bySide[s], finding(c, policy.RuleWaiverUnused, unused))
							}
						}
					}
				}
				wp := pass.Fset.Position(c.Pos())
				var rejected []string
				for _, i := range matched {
					if category == policy.CategoryVerified && !policy.Verifiable(uses[i].Class) {
						rejected = append(rejected, uses[i].Class+" "+uses[i].Function)
						continue
					}
					uses[i].Waived = &policy.Waived{Category: category, Reason: reason, File: wp.Filename, Line: wp.Line}
				}
				if len(rejected) > 0 {
					slices.Sort(rejected)
					out = append(out, finding(c, policy.RuleWaiverInvalid, policy.Unverifiable(slices.Compact(rejected))))
				}
			}
		}
	}
	return out, bySide
}

// applyBlocks waives, with cfg's waiver blocks, the uses that no comment
// waived, and returns the names of the blocks that match a use. A comment is
// closer to the code, so it wins. When several blocks match a use, the first
// waives it. An expired block doesn't waive, and each use it matches is a
// finding. diags holds each use's position.
func applyBlocks(pass *analysis.Pass, cfg Config, uses []policy.Use, diags []analysis.Diagnostic) ([]waiverFinding, []string) {
	var out []waiverFinding
	var matched []string
	for _, b := range cfg.Waivers {
		for i := range uses {
			u := &uses[i]
			if !b.Matches(*u) {
				continue
			}
			if !slices.Contains(matched, b.Name) {
				matched = append(matched, b.Name)
			}
			if b.Expired(cfg.Date) {
				p := pass.Fset.Position(diags[i].Pos)
				out = append(out, waiverFinding{
					Rule:    policy.RuleWaiverExpired,
					Message: fmt.Sprintf("Waiver %q expired on %s, so it doesn't waive %s.", b.Name, b.Expires, u.Function),
					Package: pass.Pkg.Path(), File: p.Filename, Line: p.Line, Column: p.Column,
					WaiverFile: b.File, WaiverLine: b.Line,
					pos: diags[i].Pos,
				})
				continue
			}
			// Whatever else waives the use, a verified block that matches
			// one it can't waive is a finding.
			if b.Category == policy.CategoryVerified && !policy.Verifiable(u.Class) {
				p := pass.Fset.Position(diags[i].Pos)
				out = append(out, waiverFinding{
					Rule:    policy.RuleWaiverInvalid,
					Message: fmt.Sprintf("Waiver %q is verified, so it doesn't waive %s. %s", b.Name, u.Function, policy.Unverifiable([]string{u.Class + " " + u.Function})),
					Package: pass.Pkg.Path(), File: p.Filename, Line: p.Line, Column: p.Column,
					WaiverFile: b.File, WaiverLine: b.Line,
					pos: diags[i].Pos,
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

// parseWaiver parses comment text as //fipsy:waive <category> <reason>. ok
// is false for any other comment. invalid says what's wrong with a waiver
// fipsy can't use.
func parseWaiver(text string) (category, reason string, ok bool, invalid string) {
	rest, ok := strings.CutPrefix(text, waiveDirective)
	if !ok || rest != "" && rest[0] != ' ' && rest[0] != '\t' {
		return "", "", false, ""
	}
	rest = strings.TrimSpace(rest)
	category, reason = rest, ""
	if i := strings.IndexAny(rest, " \t"); i >= 0 {
		category, reason = rest[:i], strings.TrimSpace(rest[i:])
	}
	switch {
	case category == "" || reason == "":
		return category, reason, true, "A waiver needs a category and a reason: //fipsy:waive <category> <reason>."
	case !slices.Contains(policy.WaiverCategories, category):
		return category, reason, true, fmt.Sprintf("%q isn't a waiver category: use %s.", category, strings.Join(policy.WaiverCategories, ", "))
	}
	return category, reason, true, ""
}

// ownLine reports whether comment c is the first thing on its line.
func ownLine(pass *analysis.Pass, c *ast.Comment) bool {
	tf := pass.Fset.File(c.Pos())
	src, err := pass.ReadFile(tf.Name())
	if err != nil {
		return false
	}
	start := tf.Offset(tf.LineStart(tf.PositionFor(c.Pos(), false).Line))
	return strings.TrimSpace(string(src[start:tf.Offset(c.Pos())])) == ""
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

type cryptoInterface struct {
	name string
	// methods are the methods that compute, in order. The first that a
	// type declares itself, rather than gets from an embedded field, is
	// the use.
	methods []string
	iface   *types.Interface
}

// cryptoInterfaces are the interfaces that a hash, MAC, cipher, or mode
// implements, by full name. No method that computes is in two of them.
// They're built here, so a package needn't import hash or crypto/cipher for
// its types to be checked.
var cryptoInterfaces = func() []cryptoInterface {
	bytes, integer := types.NewSlice(types.Typ[types.Byte]), types.Typ[types.Int]
	errType := types.Universe.Lookup("error").Type()
	m := func(name string, params []types.Type, results ...types.Type) *types.Func {
		vars := func(ts []types.Type) *types.Tuple {
			var vs []*types.Var
			for _, t := range ts {
				vs = append(vs, types.NewParam(token.NoPos, nil, "", t))
			}
			return types.NewTuple(vs...)
		}
		return types.NewFunc(token.NoPos, nil, name, types.NewSignatureType(nil, nil, nil, vars(params), vars(results), false))
	}
	iface := func(methods ...*types.Func) *types.Interface {
		return types.NewInterfaceType(methods, nil).Complete()
	}
	blockSize := func() *types.Func { return m("BlockSize", nil, integer) }
	dstSrc := []types.Type{bytes, bytes}
	four := []types.Type{bytes, bytes, bytes, bytes}
	return []cryptoInterface{
		// A Write of its own only feeds data to a hash: an embedded hash's
		// Sum still computes the digest.
		{"hash.Hash", []string{"Sum"}, iface(
			m("Write", []types.Type{bytes}, integer, errType), m("Sum", []types.Type{bytes}, bytes),
			m("Reset", nil), m("Size", nil, integer), blockSize())},
		{"crypto/cipher.Block", []string{"Encrypt", "Decrypt"}, iface(blockSize(), m("Encrypt", dstSrc), m("Decrypt", dstSrc))},
		{"crypto/cipher.Stream", []string{"XORKeyStream"}, iface(m("XORKeyStream", dstSrc))},
		{"crypto/cipher.BlockMode", []string{"CryptBlocks"}, iface(blockSize(), m("CryptBlocks", dstSrc))},
		{"crypto/cipher.AEAD", []string{"Seal", "Open"}, iface(
			m("NonceSize", nil, integer), m("Overhead", nil, integer),
			m("Seal", four, bytes), m("Open", four, bytes, errType))},
	}
}()

// implementation returns the method fd declares and its rule when fd is
// the use of a type that implements one of cryptoInterfaces, through *T if
// not T, in a package no RuleFor rule covers: the first method that
// computes, such as Sum or Seal, that the type declares itself. A wrapper
// whose methods that compute are all promoted from an embedded field gets
// no use of its own. The caller skips the standard library.
func implementation(pass *analysis.Pass, fd *ast.FuncDecl) (*types.Func, policy.Rule, bool) {
	i := slices.IndexFunc(cryptoInterfaces, func(c cryptoInterface) bool { return slices.Contains(c.methods, fd.Name.Name) })
	if fd.Recv == nil || i < 0 || policy.Classified(pass.Pkg.Path()) {
		return nil, policy.Rule{}, false
	}
	c := cryptoInterfaces[i]
	fn, ok := pass.TypesInfo.Defs[fd.Name].(*types.Func)
	if !ok {
		return nil, policy.Rule{}, false
	}
	recv := fn.Signature().Recv().Type()
	if p, ok := recv.(*types.Pointer); ok {
		recv = p.Elem()
	}
	named, ok := types.Unalias(recv).(*types.Named)
	if !ok || !implements(named, c.iface) || firstDeclared(named, c.methods) != fd.Name.Name {
		return nil, policy.Rule{}, false
	}
	r, ok := policy.InterfaceRule(c.name, named.Obj().Pkg().Path()+"."+named.Obj().Name())
	return fn, r, ok
}

// firstDeclared returns the first of methods that *named declares itself
// rather than gets from an embedded field, or "".
func firstDeclared(named *types.Named, methods []string) string {
	ms := types.NewMethodSet(types.NewPointer(named))
	for _, m := range methods {
		if sel := ms.Lookup(nil, m); sel != nil && len(sel.Index()) == 1 {
			return m
		}
	}
	return ""
}

// implements reports whether *named implements iface. A generic type's
// methods can match only once it's instantiated, as XORKeyStream(dst, src
// B) does with B = []byte, so for one it's enough that *named has a method
// of each name.
func implements(named *types.Named, iface *types.Interface) bool {
	ptr := types.NewPointer(named)
	if named.TypeParams().Len() == 0 {
		return types.Implements(ptr, iface)
	}
	ms := types.NewMethodSet(ptr)
	for m := range iface.Methods() {
		if ms.Lookup(nil, m.Name()) == nil {
			return false
		}
	}
	return true
}
