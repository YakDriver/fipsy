package reach

import "testing"

func TestLinknameID(t *testing.T) {
	t.Parallel()

	tests := []struct {
		sym  string
		want string
	}{
		{sym: "example.com/p.F", want: "example.com/p.F"},
		{sym: "example.com/p.(*T).M", want: "(*example.com/p.T).M"},
		{sym: "example.com/p.T.M", want: "(example.com/p.T).M"},
		{sym: "runtime.nanotime", want: "runtime.nanotime"},
		{sym: "noDot", want: "noDot"},
		// The linker escapes a dot after the last slash.
		{sym: "example.com/p%2ev1.F", want: "example.com/p.v1.F"},
		{sym: "example.com/p%2ev1.(*T).M", want: "(*example.com/p.v1.T).M"},
	}
	for _, tt := range tests {
		t.Run(tt.sym, func(t *testing.T) {
			t.Parallel()

			if got := linknameID(tt.sym); got != tt.want {
				t.Errorf("linknameID(%q) = %q, want %q", tt.sym, got, tt.want)
			}
		})
	}
}

// TestReach_guardedShortest checks that guarded seeds at different depths
// give shortest paths, whatever their order in the graph.
func TestReach_guardedShortest(t *testing.T) {
	t.Parallel()

	var g Graph
	ids := map[string]int{}
	for _, name := range []string{"x2", "g", "t", "r", "x1", "h", "m"} {
		ids[name] = g.node(name, KindFunction)
		g.body[ids[name]] = true
	}
	for _, e := range []struct {
		from, to string
		kind     edgeKind
	}{
		{"r", "x1", calls}, {"x1", "x2", calls}, {"x2", "g", guarded}, {"g", "t", calls},
		{"r", "h", guarded}, {"h", "m", calls}, {"m", "t", calls},
	} {
		g.link(ids[e.from], ids[e.to], e.kind)
	}
	res := g.Reach([]string{"r"})
	if d := res.Depth("t"); d != 3 {
		t.Errorf("Depth(t) = %d, want 3, through h", d)
	}
	if p := res.Path("t"); len(p) != 4 || p[1].Name != "h" {
		t.Errorf("Path(t) = %+v, want r, h, m, t", p)
	}
}
