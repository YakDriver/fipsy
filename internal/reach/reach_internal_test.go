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
