package reach_test

import (
	"go/types"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/YakDriver/fipsy/internal/policy"
	"github.com/YakDriver/fipsy/internal/reach"
	"golang.org/x/tools/go/packages"
)

// load summarizes the fixture module r, with test files, and returns the
// owners of its references.
func load(t *testing.T) (*reach.Graph, reach.Owners) {
	t.Helper()

	return loadFold(t, false)
}

// loadFold is load, with FoldFIPS set to fold.
func loadFold(t *testing.T, fold bool) (*reach.Graph, reach.Owners) {
	t.Helper()

	g, owners, _ := loadPackages(t, fold)
	return g, owners
}

// loadPackages is loadFold, and returns the packages too.
func loadPackages(t *testing.T, fold bool) (*reach.Graph, reach.Owners, []*packages.Package) {
	t.Helper()

	cfg := &packages.Config{
		Mode:  packages.NeedName | packages.NeedFiles | packages.NeedImports | packages.NeedTypes | packages.NeedSyntax | packages.NeedTypesInfo,
		Dir:   filepath.Join("testdata", "r"),
		Tests: true,
	}
	pkgs, err := packages.Load(cfg, "./...")
	if err != nil {
		t.Fatal(err)
	}
	// Steps name files relative to the test module.
	dir, err := filepath.Abs(cfg.Dir)
	if err != nil {
		t.Fatal(err)
	}
	g := reach.Graph{FoldFIPS: fold, FileName: func(_ *packages.Package, file string) string {
		rel, err := filepath.Rel(dir, file)
		if err != nil {
			return ""
		}
		return filepath.ToSlash(rel)
	}}
	for _, p := range pkgs {
		if len(p.Errors) > 0 {
			t.Fatalf("loading %s: %v", p.ID, p.Errors[0])
		}
	}
	owners, err := g.AddAll(pkgs)
	if err != nil {
		t.Fatal(err)
	}
	return &g, owners, pkgs
}

func TestReach(t *testing.T) {
	t.Parallel()

	g, _ := load(t)
	res := g.Reach([]string{"r.main", reach.InitID("r"), reach.InitID("r/lib")})
	tests := []struct {
		fn   string
		want string
	}{
		{fn: "r/lib.Called", want: policy.ReachYes},
		{fn: "r/lib.Uncalled", want: policy.ReachNo},
		// A field's type's methods: fmt can reach them through reflection.
		{fn: "(r/lib.inner).String", want: policy.ReachYes},
		// []Ptr makes *Ptr's methods reachable too: encoding/json checks the
		// pointer type.
		{fn: "(*r/lib.Ptr).MarshalJSON", want: policy.ReachYes},
		// A table of functions in a package variable is reachable when
		// reachable code reads the variable, and a call in an initializer
		// runs during initialization.
		{fn: "r/lib.unread", want: policy.ReachNo},
		{fn: "r/lib.inTable", want: policy.ReachYes},
		{fn: "r/lib.fromBuild", want: policy.ReachYes},
		// A store into an element of an unexported variable whose
		// storage only it holds is the variable's, which nothing reads.
		{fn: "r/lib.inStore", want: policy.ReachNo},
		{fn: "r/lib.inUnreadElems", want: policy.ReachNo},
		{fn: "r/lib.inReadElems", want: policy.ReachYes},
		{fn: "r/lib.inSlots", want: policy.ReachNo},
		{fn: "r/lib.inArray", want: policy.ReachNo},
		// A call in a stored value runs where the store is made, and
		// the rest is the variable's.
		{fn: "r/lib.fromCount", want: policy.ReachYes},
		{fn: "r/lib.fromSideEffect", want: policy.ReachYes},
		{fn: "r/lib.inSplitVar", want: policy.ReachNo},
		{fn: "r/lib.inSplitElems", want: policy.ReachNo},
		{fn: "r/lib.inSplitStored", want: policy.ReachNo},
		{fn: "r/lib.inChained", want: policy.ReachYes},
		{fn: "r/lib.inLitWithCalls", want: policy.ReachNo},
		// Testing whether an element is there gets none.
		{fn: "r/lib.inChecked", want: policy.ReachNo},
		// A store into an element of a variable that can share its
		// storage counts where it's made.
		{fn: "r/lib.fromAlias", want: policy.ReachYes},
		{fn: "r/lib.inExported", want: policy.ReachYes},
		{fn: "r/lib.inReassigned", want: policy.ReachYes},
		{fn: "r/lib.inAddressed", want: policy.ReachYes},
		{fn: "r/lib.inRanged", want: policy.ReachYes},
		{fn: "r/lib.inMulti", want: policy.ReachYes},
		{fn: "r/lib.inInitMulti", want: policy.ReachYes},
		{fn: "r/lib.inNested", want: policy.ReachYes},
		// Getting an element isn't a test for whether it's there.
		{fn: "r/lib.inGotten", want: policy.ReachYes},
		{fn: "r/lib.inMethods", want: policy.ReachYes},
		{fn: "r/lib.inReturned", want: policy.ReachYes},
		{fn: "r/lib.inLinked", want: policy.ReachYes},
		{fn: "r/lib.inWithCall", want: policy.ReachYes},
		{fn: "r/lib.inAsmElems", want: policy.ReachYes},
		// Through r/pull's linkname, code fipsy can't follow can replace
		// the variable.
		{fn: "r/lib.inPulledElems", want: policy.ReachUnproven},
		// A test file of the package makes it share.
		{fn: "r/lib.inTestShared", want: policy.ReachYes},
		// Replacing a variable that nothing reads.
		{fn: "r/lib.inReplaced", want: policy.ReachNo},
		// A function literal is a node of its own.
		{fn: "r/lib.inClosure", want: policy.ReachNo},
		{fn: "r/lib.inCalledLit", want: policy.ReachYes},
		// Assembly can call what it names.
		{fn: "r/lib.fromAsm", want: policy.ReachYes},
		// copy in an initializer runs.
		{fn: "r/lib.fromCopy", want: policy.ReachYes},
		// A store into another package's variable counts where it's made.
		{fn: "r/lib.fromRoundTrip", want: policy.ReachYes},
		// A variable's linkname.
		{fn: "r/lib.fromVarLinkname", want: policy.ReachUnproven},
		{fn: "r/lib.unreadRef", want: policy.ReachNo},
		{fn: "r/lib.inUnreadRef", want: policy.ReachNo},
		// A local type with a package-level type's name has its own node.
		{fn: "r/lib.fromField", want: policy.ReachYes},
		// A type argument is used like a value of its type.
		{fn: "(r/lib.Generic).Method", want: policy.ReachYes},
		// Reflection can call Made.Make and use its result.
		{fn: "(r/lib.Result).Method", want: policy.ReachYes},
		{fn: "(r/lib.Dead).Method", want: policy.ReachNo},
		// Only a linkname reaches it.
		{fn: "r/lib.fromPushed", want: policy.ReachUnproven},
		{fn: "r/lib.fromPushedStd", want: policy.ReachUnproven},
		// The roots don't include test functions.
		{fn: "r/lib.fromTest", want: policy.ReachNo},
		// No summary.
		{fn: "example.com/other.F", want: policy.ReachUnproven},
	}
	for _, tt := range tests {
		t.Run(tt.fn, func(t *testing.T) {
			t.Parallel()

			if got := res.State(tt.fn); got != tt.want {
				t.Errorf("State(%q) = %q, want %q", tt.fn, got, tt.want)
			}
		})
	}
}

func TestReach_testRoots(t *testing.T) {
	t.Parallel()

	g, _ := load(t)
	roots := g.TestRoots()
	if want := []string{"r/lib.TestCalled", "r/lib.ExampleUncalled", "r/lib.TestShare"}; !slices.Equal(roots, want) {
		t.Fatalf("TestRoots() = %q, want %q", roots, want)
	}
	if got := g.Reach(roots).State("r/lib.fromTest"); got != policy.ReachYes {
		t.Errorf("State(fromTest) = %q, want %q", got, policy.ReachYes)
	}
}

// TestReach_owners checks that a reference's owner is the node that holds
// it: an unread variable's initializer is the variable's, not init's.
func TestReach_owners(t *testing.T) {
	t.Parallel()

	g, owners := load(t)
	got := map[string]bool{}
	for _, o := range owners {
		got[o] = true
	}
	for _, want := range []string{"r/lib.unreadRef", "r/lib.replaced", "r/lib.init", "r.main"} {
		if !got[want] {
			t.Errorf("no reference owned by %s", want)
		}
	}
	res := g.Reach([]string{"r.main", reach.InitID("r"), reach.InitID("r/lib")})
	for pos, o := range owners {
		if o == "r/lib.unreadRef" && res.State(o) != policy.ReachNo {
			t.Errorf("reference at %+v: state %s, want unreachable", pos, res.State(o))
		}
	}
	// A test file shares testShared, so in the package as in its test
	// variant, the store into its element is init's.
	src, err := os.ReadFile(filepath.Join("testdata", "r", "lib", "elems.go"))
	if err != nil {
		t.Fatal(err)
	}
	line := slices.Index(strings.Split(string(src), "\n"), "\ttestShared[\"a\"] = inTestShared") + 1
	n := 0
	for pos, o := range owners {
		if filepath.Base(pos.File) == "elems.go" && pos.Line == line {
			n++
			if o != reach.InitID("r/lib") {
				t.Errorf("owner at %+v = %q, want r/lib.init", pos, o)
			}
		}
	}
	if n != 1 {
		t.Errorf("%d references at elems.go:%d, want 1", n, line)
	}
}

// TestReach_ownersLine checks that references //line directives put at one
// position have no owner, so a use there is unproven rather than taking
// either function's state.
func TestReach_ownersLine(t *testing.T) {
	t.Parallel()

	_, owners := load(t)
	n := 0
	for pos, o := range owners {
		if filepath.Base(pos.File) == "x.go" && pos.Line == 1 {
			n++
			if o != "" {
				t.Errorf("owner at %+v = %q, want none", pos, o)
			}
		}
	}
	if n != 1 {
		t.Errorf("%d positions at x.go:1, want 1", n)
	}
}

// TestReach_fold checks fips140.Enabled() guards, folded in FIPS 140-3 mode
// and followed both ways otherwise.
func TestReach_fold(t *testing.T) {
	t.Parallel()

	roots := []string{"r.main", reach.InitID("r"), reach.InitID("r/lib")}
	tests := []struct {
		fn         string
		fold, keep string
	}{
		{fn: "r/lib.approvedMode", fold: policy.ReachYes, keep: policy.ReachYes},
		// After a taken branch that returns.
		{fn: "r/lib.legacyMode", fold: policy.ReachGuarded, keep: policy.ReachYes},
		{fn: "r/lib.inNotFIPS", fold: policy.ReachGuarded, keep: policy.ReachYes},
		{fn: "r/lib.inFIPS", fold: policy.ReachYes, keep: policy.ReachYes},
		// on && cond() depends on cond().
		{fn: "r/lib.inOnAnd", fold: policy.ReachYes, keep: policy.ReachYes},
		// A variable set once from fips140.Enabled().
		{fn: "r/lib.inNotOn", fold: policy.ReachGuarded, keep: policy.ReachYes},
		{fn: "r/lib.inReset", fold: policy.ReachYes, keep: policy.ReachYes},
		// A shadowed panic returns.
		{fn: "r/lib.inAfterShadow", fold: policy.ReachYes, keep: policy.ReachYes},
		// A goto can reach a label after the guard's return.
		{fn: "r/lib.inBeforeLabel", fold: policy.ReachGuarded, keep: policy.ReachYes},
		{fn: "r/lib.inAfterLabel", fold: policy.ReachYes, keep: policy.ReachYes},
		// && and || skip their right operand.
		{fn: "r/lib.legacyCheck", fold: policy.ReachGuarded, keep: policy.ReachYes},
		{fn: "r/lib.inShort", fold: policy.ReachGuarded, keep: policy.ReachYes},
		{fn: "r/lib.legacyCheck2", fold: policy.ReachGuarded, keep: policy.ReachYes},
		{fn: "r/lib.inShortTaken", fold: policy.ReachYes, keep: policy.ReachYes},
		// else if.
		{fn: "r/lib.inIfTaken", fold: policy.ReachYes, keep: policy.ReachYes},
		{fn: "r/lib.inElseIf", fold: policy.ReachGuarded, keep: policy.ReachYes},
		// A package-level literal's guard variable.
		{fn: "r/lib.inLitGuard", fold: policy.ReachGuarded, keep: policy.ReachYes},
		// A store that a guard skips.
		{fn: "r/lib.inStoredGuarded", fold: policy.ReachGuarded, keep: policy.ReachYes},
	}
	folded, _ := loadFold(t, true)
	kept, _ := loadFold(t, false)
	fres, kres := folded.Reach(roots), kept.Reach(roots)
	for _, tt := range tests {
		t.Run(tt.fn, func(t *testing.T) {
			t.Parallel()

			if got := fres.State(tt.fn); got != tt.fold {
				t.Errorf("folded State(%q) = %q, want %q", tt.fn, got, tt.fold)
			}
			if got := kres.State(tt.fn); got != tt.keep {
				t.Errorf("unfolded State(%q) = %q, want %q", tt.fn, got, tt.keep)
			}
		})
	}
	want := []policy.Step{
		{Name: "r/lib.init", Kind: reach.KindFunction, Edge: reach.EdgeRoot},
		{Name: "r/lib.fips140.Enabled@guard.go:11:5", Kind: reach.KindBranch, Edge: reach.EdgeGuarded, File: "lib/guard.go", Line: 11, Column: 5},
		{Name: "r/lib.legacyMode", Kind: reach.KindFunction, Edge: reach.EdgeRefers, File: "lib/guard.go", Line: 19, Column: 6},
	}
	if got := fres.Path("r/lib.legacyMode"); !slices.Equal(got, want) {
		t.Errorf("Path(legacyMode) = %+v\nwant %+v", got, want)
	}
}

// TestReach_tables checks golang.org/x/crypto/ssh's algorithm tables:
// parsing a key reaches none of the algorithms, and a connection reaches
// those init stores, past the guard only outside FIPS 140-3 mode.
func TestReach_tables(t *testing.T) {
	t.Parallel()

	tests := []struct {
		fn               string
		parse, dial      string
		parseKeep, dialK string
	}{
		{fn: "(*r/ssh.mlkem).Client", parse: policy.ReachNo, dial: policy.ReachYes, parseKeep: policy.ReachNo, dialK: policy.ReachYes},
		{fn: "r/ssh.x25519", parse: policy.ReachNo, dial: policy.ReachYes, parseKeep: policy.ReachNo, dialK: policy.ReachYes},
		{fn: "r/ssh.ecHash", parse: policy.ReachNo, dial: policy.ReachYes, parseKeep: policy.ReachNo, dialK: policy.ReachYes},
		{fn: "r/ssh.p256", parse: policy.ReachYes, dial: policy.ReachYes, parseKeep: policy.ReachYes, dialK: policy.ReachYes},
		// A store that a guard skips counts where it's made, whether or
		// not code reads the map.
		{fn: "r/ssh.dhSHA1", parse: policy.ReachGuarded, dial: policy.ReachGuarded, parseKeep: policy.ReachNo, dialK: policy.ReachYes},
		{fn: "r/ssh.hmacSHA256", parse: policy.ReachNo, dial: policy.ReachYes, parseKeep: policy.ReachNo, dialK: policy.ReachYes},
		{fn: "r/ssh.newGCMCipher", parse: policy.ReachNo, dial: policy.ReachYes, parseKeep: policy.ReachNo, dialK: policy.ReachYes},
		// init calls it, but only a connection calls what it returns.
		{fn: "r/ssh.streamCipherMode", parse: policy.ReachYes, dial: policy.ReachYes, parseKeep: policy.ReachYes, dialK: policy.ReachYes},
		{fn: "(r/ssh.rsaPublicKey).Type", parse: policy.ReachYes, dial: policy.ReachNo, parseKeep: policy.ReachYes, dialK: policy.ReachNo},
	}
	folded, _ := loadFold(t, true)
	kept, _ := loadFold(t, false)
	parse := []string{reach.InitID("r/ssh"), "r/ssh.ParseAuthorizedKey"}
	dial := []string{reach.InitID("r/ssh"), "r/ssh.Dial"}
	results := []struct {
		name string
		res  reach.Result
		want func(parse, dial, parseKeep, dialKeep string) string
	}{
		{"folded parse", folded.Reach(parse), func(p, _, _, _ string) string { return p }},
		{"folded dial", folded.Reach(dial), func(_, d, _, _ string) string { return d }},
		{"unfolded parse", kept.Reach(parse), func(_, _, p, _ string) string { return p }},
		{"unfolded dial", kept.Reach(dial), func(_, _, _, d string) string { return d }},
	}
	for _, tt := range tests {
		for _, r := range results {
			if got, want := r.res.State(tt.fn), r.want(tt.parse, tt.dial, tt.parseKeep, tt.dialK); got != want {
				t.Errorf("%s: State(%q) = %q, want %q", r.name, tt.fn, got, want)
			}
		}
	}
	want := []policy.Step{
		{Name: "r/ssh.Dial", Kind: reach.KindFunction, Edge: reach.EdgeRoot, File: "ssh/ssh.go", Line: 108, Column: 6},
		{Name: "r/ssh.kexAlgoMap", Kind: reach.KindVariable, Edge: reach.EdgeRefers, File: "ssh/ssh.go", Line: 53, Column: 2},
		{Name: "r/ssh.mlkem", Kind: reach.KindType, Edge: reach.EdgeUsesType},
		{Name: "(*r/ssh.mlkem).Client", Kind: reach.KindFunction, Edge: reach.EdgeMethod, File: "ssh/ssh.go", Line: 15, Column: 15},
	}
	if got := results[1].res.Path("(*r/ssh.mlkem).Client"); !slices.Equal(got, want) {
		t.Errorf("Path(Client) = %+v\nwant %+v", got, want)
	}
}

// TestReach_pathPositions checks that a path's steps give where each
// function, function literal, and package-level variable is declared, and
// that the initialization of a package, which has no one declaration,
// gives none.
func TestReach_pathPositions(t *testing.T) {
	t.Parallel()

	g, _ := load(t)
	res := g.Reach([]string{"r.main", reach.InitID("r"), reach.InitID("r/lib")})
	tests := map[string][]policy.Step{
		"r/lib.inTable": {
			{Name: "r.main", Kind: reach.KindFunction, Edge: reach.EdgeRoot, File: "main.go", Line: 10, Column: 6},
			{Name: "r/lib.Lookup", Kind: reach.KindFunction, Edge: reach.EdgeCalls, File: "lib/lib.go", Line: 33, Column: 6},
			{Name: "r/lib.table", Kind: reach.KindVariable, Edge: reach.EdgeRefers, File: "lib/lib.go", Line: 28, Column: 5},
			{Name: "r/lib.inTable", Kind: reach.KindFunction, Edge: reach.EdgeRefers, File: "lib/lib.go", Line: 30, Column: 6},
		},
		"r/lib.inCalledLit": {
			{Name: "r.main", Kind: reach.KindFunction, Edge: reach.EdgeRoot, File: "main.go", Line: 10, Column: 6},
			{Name: "r/lib.Run", Kind: reach.KindFunction, Edge: reach.EdgeCalls, File: "lib/lib.go", Line: 81, Column: 6},
			{Name: "r/lib.func@lib.go:81:14", Kind: reach.KindFunction, Edge: reach.EdgeCalls, File: "lib/lib.go", Line: 81, Column: 14},
			{Name: "r/lib.inCalledLit", Kind: reach.KindFunction, Edge: reach.EdgeCalls, File: "lib/lib.go", Line: 83, Column: 6},
		},
	}
	// A //line directive doesn't move a declaration out of its file.
	tests["r/lib.inLineA"] = []policy.Step{
		{Name: "r.main", Kind: reach.KindFunction, Edge: reach.EdgeRoot, File: "main.go", Line: 10, Column: 6},
		{Name: "r/lib.LineA", Kind: reach.KindFunction, Edge: reach.EdgeCalls, File: "lib/line.go", Line: 14, Column: 6},
		{Name: "r/lib.lineA", Kind: reach.KindFunction, Edge: reach.EdgeCalls, File: "lib/line.go", Line: 4, Column: 6},
		{Name: "r/lib.inLineA", Kind: reach.KindFunction, Edge: reach.EdgeCalls, File: "lib/line.go", Line: 9, Column: 6},
	}
	// A variable whose initializer calls something, or that has none.
	for name, line := range map[string]int{"r/lib.called": 5, "r/lib.uninitialized": 7} {
		tests[name] = []policy.Step{
			{Name: "r.main", Kind: reach.KindFunction, Edge: reach.EdgeRoot, File: "main.go", Line: 10, Column: 6},
			{Name: "r/lib.Declared", Kind: reach.KindFunction, Edge: reach.EdgeCalls, File: "lib/decl.go", Line: 10, Column: 6},
			{Name: name, Kind: reach.KindVariable, Edge: reach.EdgeRefers, File: "lib/decl.go", Line: line, Column: 5},
		}
	}
	// An unproven path starts at code fipsy can't follow, with the edge an
	// entry point has: report schema 1 gives both "entry point", whatever
	// EdgeRoot is.
	tests["r/lib.fromPushed"] = []policy.Step{
		{Name: "r/lib.pushed", Kind: reach.KindFunction, Edge: "entry point", File: "lib/lib.go", Line: 64, Column: 6},
		{Name: "r/lib.fromPushed", Kind: reach.KindFunction, Edge: reach.EdgeCalls, File: "lib/lib.go", Line: 66, Column: 6},
	}
	for fn, want := range tests {
		if got := res.Path(fn); !slices.Equal(got, want) {
			t.Errorf("Path(%s) = %+v\nwant %+v", fn, got, want)
		}
	}
	init := g.Reach([]string{reach.InitID("r/lib")}).Path(reach.InitID("r/lib"))
	if len(init) != 1 || init[0].File != "" || init[0].Line != 0 {
		t.Errorf("Path(init) = %+v, want one step without a position", init)
	}
}

func TestReach_path(t *testing.T) {
	t.Parallel()

	g, _ := load(t)
	res := g.Reach([]string{"r.main"})
	got := res.Path("(r/lib.inner).String")
	want := []policy.Step{
		{Name: "r.main", Kind: reach.KindFunction, Edge: reach.EdgeRoot, File: "main.go", Line: 10, Column: 6},
		{Name: "r/lib.Outer", Kind: reach.KindType, Edge: reach.EdgeUsesType},
		{Name: "r/lib.inner", Kind: reach.KindType, Edge: reach.EdgeContains},
		{Name: "(r/lib.inner).String", Kind: reach.KindFunction, Edge: reach.EdgeMethod, File: "lib/lib.go", Line: 14, Column: 14},
	}
	if !slices.Equal(got, want) {
		t.Errorf("Path = %+v\nwant %+v", got, want)
	}
	if got := res.Path("r/lib.Uncalled"); got != nil {
		t.Errorf("Path(Uncalled) = %+v, want nil", got)
	}
}

func TestFuncID(t *testing.T) {
	t.Parallel()

	pkg := types.NewPackage("example.com/p", "p")
	sig := types.NewSignatureType(nil, nil, nil, nil, nil, false)
	if got := reach.FuncID(types.NewFunc(0, pkg, "F", sig)); got != "example.com/p.F" {
		t.Errorf("FuncID = %q", got)
	}
	if got := reach.InitID("example.com/p"); got != "example.com/p.init" {
		t.Errorf("InitID = %q", got)
	}
}

// TestExported checks a package's exported API as roots, which follow a
// fips140.Enabled() guard's skipped code even when the graph folds guards.
func TestExported(t *testing.T) {
	t.Parallel()

	g, _, pkgs := loadPackages(t, true)
	i := slices.IndexFunc(pkgs, func(p *packages.Package) bool { return p.ID == "r/lib" })
	if i < 0 {
		t.Fatal("no r/lib")
	}
	roots := g.Exported(pkgs[i])
	for _, want := range []string{"r/lib.APIFunc", "r/lib.APIType", "r/lib.APIVar", "r/lib.apiAliased", "r/lib.APIGuarded"} {
		if !slices.Contains(roots, want) {
			t.Errorf("Exported lacks %s: %q", want, roots)
		}
	}
	for _, notWant := range []string{"r/lib.APIIface", "r/lib.notAPI", "r/lib.apiHelper", "(r/lib.APIType).Method"} {
		if slices.Contains(roots, notWant) {
			t.Errorf("Exported has %s", notWant)
		}
	}

	open, folded := g.ReachOpen(roots), g.Reach(roots)
	for fn, want := range map[string]string{
		"r/lib.apiHelper":                              policy.ReachYes,
		"(r/lib.APIType).method":                       policy.ReachYes,
		"(r/lib.apiField).String":                      policy.ReachYes,
		"r/lib.apiStored":                              policy.ReachYes,
		"(r/lib.apiAliased).Aliased":                   policy.ReachYes,
		"r/lib.apiSkipped":                             policy.ReachYes,
		"(r/lib.apiReturned).Returned":                 policy.ReachYes,
		"(r/lib.apiDeclared).Declared":                 policy.ReachYes,
		"(*r/lib.apiPointed).Pointed":                  policy.ReachYes,
		"(r/lib.apiNexted).Nexted":                     policy.ReachYes,
		"(r/lib.apiAnoned).Anoned":                     policy.ReachYes,
		"(r/lib.apiConst).Consted":                     policy.ReachYes,
		"(r/lib.apiHeld).Held":                         policy.ReachYes,
		"(r/lib.apiMadeT).MadeT":                       policy.ReachYes,
		"(r/lib.apiConstrained).Constrained":           policy.ReachYes,
		"(r/lib.apiBoxed).Boxed":                       policy.ReachYes,
		"(r/lib.apiAliasConstrained).AliasConstrained": policy.ReachYes,
		"r/lib.notAPI":                                 policy.ReachNo,
	} {
		if got := open.State(fn); got != want {
			t.Errorf("ReachOpen: %s = %s, want %s", fn, got, want)
		}
	}
	if got := folded.State("r/lib.apiSkipped"); got != policy.ReachGuarded {
		t.Errorf("Reach: r/lib.apiSkipped = %s, want guarded", got)
	}
	want := []policy.Step{
		{Name: "r/lib.APIType", Kind: reach.KindType, Edge: reach.EdgeRoot},
		{Name: "(r/lib.APIType).method", Kind: reach.KindFunction, Edge: reach.EdgeMethod, File: "lib/api.go", Line: 17, Column: 16},
	}
	if got := open.Path("(r/lib.APIType).method"); !slices.Equal(got, want) {
		t.Errorf("path = %+v, want %+v", got, want)
	}
}

// TestWithout checks that a search without some code reaches only what
// other code does, and leaves the graph's own searches as they were.
func TestWithout(t *testing.T) {
	t.Parallel()

	g, _ := loadFold(t, true)
	roots := []string{"r.main", reach.InitID("r"), reach.InitID("r/lib")}
	without := g.Without("r/lib.Lookup", "r/lib.fips140.Enabled@guard.go:11:5").Reach(roots)
	for fn, want := range map[string]string{
		// Only Lookup reads table.
		"r/lib.Lookup":  policy.ReachNo,
		"r/lib.inTable": policy.ReachNo,
		"r/lib.Called":  policy.ReachYes,
		// Only the left-out guard's branch reaches it.
		"r/lib.legacyMode": policy.ReachNo,
		"r/lib.inNotFIPS":  policy.ReachGuarded,
	} {
		if got := without.State(fn); got != want {
			t.Errorf("without: %s = %s, want %s", fn, got, want)
		}
	}
	if got := without.Path("r/lib.inTable"); got != nil {
		t.Errorf("without: Path(inTable) = %+v, want nil", got)
	}
	res := g.Reach(roots)
	for fn, want := range map[string]string{"r/lib.inTable": policy.ReachYes, "r/lib.legacyMode": policy.ReachGuarded} {
		if got := res.State(fn); got != want {
			t.Errorf("graph: %s = %s, want %s", fn, got, want)
		}
	}
	// A method's name starts with its receiver's parentheses, and main
	// calls this one.
	if got := g.Without("r/lib.").Reach([]string{"r.main"}).State("(*r/lib.Ptr).MarshalJSON"); got != policy.ReachNo {
		t.Errorf("without r/lib: MarshalJSON = %s, want unreachable", got)
	}
}

func TestUnder(t *testing.T) {
	t.Parallel()

	prefixes := []string{"example.com/p.", "example.com/tree/"}
	for name, want := range map[string]bool{
		"example.com/p.F":             true,
		"(*example.com/p.T).M":        true,
		"example.com/p.func@p.go:1:2": true,
		"example.com/p.v2/q.F":        false,
		"example.com/pp.F":            false,
		"example.com/tree/a.F":        true,
		"example.com/tree/a/b.F":      true,
		"example.com/treehouse.F":     false,
	} {
		if got := reach.Under(name, prefixes); got != want {
			t.Errorf("Under(%q) = %v, want %v", name, got, want)
		}
	}
}

// TestMerge checks that a merged result takes, for each function, the
// best state, and the path of the result it came from.
func TestMerge(t *testing.T) {
	t.Parallel()

	g, _ := loadFold(t, true)
	folded := g.Reach([]string{"r/lib.APIGuarded"})
	open := g.ReachOpen([]string{"r/lib.APIGuarded"})
	other := g.Reach([]string{"r/lib.APIFunc"})
	m := reach.Merge(folded, other, open)
	for fn, want := range map[string]string{
		"r/lib.apiSkipped": policy.ReachYes,
		"r/lib.apiHelper":  policy.ReachYes,
		"r/lib.notAPI":     policy.ReachNo,
	} {
		if got := m.State(fn); got != want {
			t.Errorf("%s = %s, want %s", fn, got, want)
		}
	}
	if got, want := m.Path("r/lib.apiSkipped"), open.Path("r/lib.apiSkipped"); !slices.Equal(got, want) {
		t.Errorf("path = %+v, want ReachOpen's %+v", got, want)
	}
	if got, want := m.Path("r/lib.apiHelper"), other.Path("r/lib.apiHelper"); !slices.Equal(got, want) || m.Depth("r/lib.apiHelper") != 1 {
		t.Errorf("path = %+v, depth %d, want %+v", got, m.Depth("r/lib.apiHelper"), want)
	}
	// Guarded only where the folded result reaches it.
	if got := reach.Merge(folded).State("r/lib.apiSkipped"); got != policy.ReachGuarded {
		t.Errorf("merged folded = %s, want guarded", got)
	}
}

// TestReach_returned checks that a function literal a function returns is
// reachable from what gets the result: its caller, the variable a store puts
// it in, and whatever gets the function some other way, such as a function
// or method value, a root, or code fipsy can't follow.
func TestReach_returned(t *testing.T) {
	t.Parallel()

	g, _ := load(t)
	init := reach.InitID("r/lib")
	tests := []struct {
		roots []string
		fn    string
		want  string
	}{
		{roots: []string{init}, fn: "r/lib.returnsStored", want: policy.ReachYes},
		{roots: []string{init}, fn: "r/lib.leafStored", want: policy.ReachNo},
		{roots: []string{init}, fn: "r/lib.leafRead", want: policy.ReachNo},
		{roots: []string{init, "r/lib.ReadReturned"}, fn: "r/lib.leafRead", want: policy.ReachYes},
		// Code that gets the result some other way than a store keeps it.
		{roots: []string{init}, fn: "r/lib.leafArg", want: policy.ReachYes},
		{roots: []string{init}, fn: "r/lib.leafKept", want: policy.ReachYes},
		{roots: []string{init}, fn: "r/lib.leafNested", want: policy.ReachNo},
		{roots: []string{init}, fn: "r/lib.leafGeneric", want: policy.ReachNo},
		{roots: []string{init}, fn: "r/lib.leafGeneric2", want: policy.ReachNo},
		{roots: []string{init}, fn: "r/lib.leafNamed", want: policy.ReachYes},
		// Another package's function, added after the code that calls it.
		{roots: []string{init}, fn: "r/ret2.Leaf", want: policy.ReachNo},
		{roots: []string{init, "r/lib.ReadReturned"}, fn: "r/ret2.Leaf", want: policy.ReachNo},
		{roots: []string{"r/lib.CallRet2"}, fn: "r/ret2.CalledLeaf", want: policy.ReachYes},
		// var a, b = F() holds both results in a.
		{roots: []string{init}, fn: "r/lib.leafPairB", want: policy.ReachNo},
		{roots: []string{init, "r/lib.ReadPairB"}, fn: "r/lib.leafPairA", want: policy.ReachYes},
		{roots: []string{init, "r/lib.ReadPairB"}, fn: "r/lib.leafPairB", want: policy.ReachYes},
		{roots: []string{init}, fn: "r/lib.leafCaller", want: policy.ReachNo},
		{roots: []string{"r/lib.ReturnCaller"}, fn: "r/lib.leafCaller", want: policy.ReachYes},
		{roots: []string{"r/lib.ReturnValue"}, fn: "r/lib.leafValue", want: policy.ReachYes},
		{roots: []string{"r/lib.ReturnMethod"}, fn: "r/lib.leafMethod", want: policy.ReachYes},
		{roots: []string{init}, fn: "r/lib.leafLinked", want: policy.ReachUnproven},
		{roots: []string{"r/lib.ReturnsExported"}, fn: "r/lib.leafExported", want: policy.ReachYes},
	}
	for _, tt := range tests {
		if got := g.Reach(tt.roots).State(tt.fn); got != tt.want {
			t.Errorf("Reach(%q).State(%q) = %q, want %q", tt.roots, tt.fn, got, tt.want)
		}
	}

	want := []policy.Step{
		{Name: "r/lib.ReadReturned", Kind: reach.KindFunction, Edge: reach.EdgeRoot, File: "lib/returns.go", Line: 111, Column: 6},
		{Name: "r/lib.retRead", Kind: reach.KindVariable, Edge: reach.EdgeRefers, File: "lib/returns.go", Line: 31, Column: 2},
		{Name: "r/lib.returnsRead@result", Kind: reach.KindFunction, Edge: reach.EdgeHolds, File: "lib/returns.go", Line: 37, Column: 6},
		{Name: "r/lib.func@returns.go:37:36", Kind: reach.KindFunction, Edge: reach.EdgeRefers, File: "lib/returns.go", Line: 37, Column: 36},
		{Name: "r/lib.leafRead", Kind: reach.KindFunction, Edge: reach.EdgeCalls, File: "lib/returns.go", Line: 12, Column: 6},
	}
	if got := g.Reach([]string{init, "r/lib.ReadReturned"}).Path("r/lib.leafRead"); !slices.Equal(got, want) {
		t.Errorf("Path(leafRead) = %+v\nwant %+v", got, want)
	}

	// A literal returned in code a guard skips stays the branch's, though
	// code reads the variable that holds the result. A store in the taken
	// branch is the variable's, and one in the skipped branch counts where
	// it's made.
	folded, _ := loadFold(t, true)
	for _, tt := range []struct {
		roots    []string
		fn, want string
	}{
		{roots: []string{init, "r/lib.ReadReturned"}, fn: "r/lib.leafGuarded", want: policy.ReachGuarded},
		{roots: []string{init}, fn: "r/lib.leafTaken", want: policy.ReachNo},
		{roots: []string{init, "r/lib.ReadReturned"}, fn: "r/lib.leafTaken", want: policy.ReachYes},
		{roots: []string{init}, fn: "r/lib.leafSkipped", want: policy.ReachGuarded},
	} {
		if got := folded.Reach(tt.roots).State(tt.fn); got != tt.want {
			t.Errorf("folded: Reach(%q).State(%q) = %q, want %q", tt.roots, tt.fn, got, tt.want)
		}
	}

	// A path from a root, or through a call, names the function before
	// its result.
	for _, tt := range []struct {
		roots []string
		fn    string
		want  []string
	}{
		{roots: []string{"r/lib.ReturnsExported"}, fn: "r/lib.leafExported", want: []string{
			reach.EdgeRoot + " r/lib.ReturnsExported", reach.EdgeReturns + " r/lib.ReturnsExported@result",
		}},
		{roots: []string{"r/lib.CallRet2"}, fn: "r/ret2.CalledLeaf", want: []string{
			reach.EdgeRoot + " r/lib.CallRet2", reach.EdgeCalls + " r/ret2.ReturnsCalled", reach.EdgeReturns + " r/ret2.ReturnsCalled@result",
		}},
		{roots: []string{init}, fn: "r/lib.leafLinked", want: []string{
			reach.EdgeRoot + " r/lib.returnsLinked", reach.EdgeReturns + " r/lib.returnsLinked@result",
		}},
		// A result node is a step past its function, so the shorter path
		// wins.
		{roots: []string{"r/lib.ReturnsShared", "r/lib.CallsShared"}, fn: "r/lib.leafShared", want: []string{
			reach.EdgeRoot + " r/lib.CallsShared", reach.EdgeCalls + " r/lib.sharedHelper", reach.EdgeCalls + " r/lib.leafShared",
		}},
	} {
		var got []string
		for _, st := range g.Reach(tt.roots).Path(tt.fn) {
			got = append(got, st.Edge+" "+st.Name)
		}
		if len(got) < len(tt.want) || !slices.Equal(got[:len(tt.want)], tt.want) {
			t.Errorf("Path(%s) = %q, want it to start %q", tt.fn, got, tt.want)
		}
	}
}
