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
