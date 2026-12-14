package reach_test

import (
	"go/types"
	"path/filepath"
	"slices"
	"testing"

	"github.com/YakDriver/fipsy/internal/policy"
	"github.com/YakDriver/fipsy/internal/reach"
	"golang.org/x/tools/go/packages"
)

// load summarizes the fixture module r, with test files.
func load(t *testing.T) *reach.Graph {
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
	var g reach.Graph
	for _, p := range pkgs {
		if len(p.Errors) > 0 {
			t.Fatalf("loading %s: %v", p.ID, p.Errors[0])
		}
		g.Add(p)
	}
	return &g
}

func TestReach(t *testing.T) {
	t.Parallel()

	g := load(t)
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
		// A store into a package variable that nothing reads.
		{fn: "r/lib.inStore", want: policy.ReachNo},
		// A function literal is a node of its own.
		{fn: "r/lib.inClosure", want: policy.ReachNo},
		{fn: "r/lib.inCalledLit", want: policy.ReachYes},
		// A type argument is used like a value of its type.
		{fn: "(r/lib.Generic).Method", want: policy.ReachYes},
		// Reflection can call Made.Make and use its result.
		{fn: "(r/lib.Result).Method", want: policy.ReachYes},
		{fn: "(r/lib.Dead).Method", want: policy.ReachNo},
		// Only a linkname reaches it.
		{fn: "r/lib.fromPushed", want: policy.ReachUnproven},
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

	g := load(t)
	roots := g.TestRoots()
	if !slices.Equal(roots, []string{"r/lib.TestCalled"}) {
		t.Fatalf("TestRoots() = %q, want [r/lib.TestCalled]", roots)
	}
	if got := g.Reach(roots).State("r/lib.fromTest"); got != policy.ReachYes {
		t.Errorf("State(fromTest) = %q, want %q", got, policy.ReachYes)
	}
}

func TestReach_path(t *testing.T) {
	t.Parallel()

	g := load(t)
	res := g.Reach([]string{"r.main"})
	got := res.Path("(r/lib.inner).String")
	want := []policy.Step{
		{Name: "r.main", Kind: reach.KindFunction, Edge: reach.EdgeRoot},
		{Name: "r/lib.Outer", Kind: reach.KindType, Edge: reach.EdgeUsesType},
		{Name: "r/lib.inner", Kind: reach.KindType, Edge: reach.EdgeContains},
		{Name: "(r/lib.inner).String", Kind: reach.KindFunction, Edge: reach.EdgeMethod},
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
