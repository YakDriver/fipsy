package analyzer_test

import (
	"bufio"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/YakDriver/fipsy/internal/analyzer"
	"github.com/YakDriver/fipsy/internal/policy"
	"golang.org/x/tools/go/analysis/analysistest"
)

// TestTraces checks the trace of each case's deciding argument in
// testdata/src/traces: hmac.New's key, rsa.GenerateKey's random source, and
// (crypto.Hash).New's receiver. A trace is its steps' expressions and why
// it stopped.
func TestTraces(t *testing.T) {
	t.Parallel()

	want := map[string]struct {
		arg     string
		steps   []string
		stopped string
	}{
		"atCall":          {"key", []string{"make([]byte, 32)"}, ""},
		"twoVariables":    {"key", []string{"k2", "k1", "make([]byte, 32)"}, ""},
		"parameter":       {"key", []string{"param"}, "a parameter"},
		"field":           {"key", []string{"c.key"}, "a field, which fipsy doesn't follow"},
		"element":         {"key", []string{"keys[0]"}, "an element of a slice, array, or map, which fipsy doesn't follow"},
		"packageVariable": {"key", []string{"packageKey"}, "a package-level variable, which code anywhere in the package can change"},
		"assignedTwice":   {"key", []string{"twice"}, "assigned 2 times"},
		"noValue":         {"key", []string{"empty"}, "declared without a value"},
		"firstResult":     {"key", []string{"a", "two()"}, ""},
		"secondResult":    {"key", []string{"b"}, "a result of a call with several results"},
		"addressTaken":    {"key", []string{"addr"}, "assigned 2 times, and its address is taken, so code can change it"},
		"rangeVariable":   {"key", []string{"r"}, "a range variable"},
		"otherPackage":    {"random", []string{"rand.Reader"}, ""},
		"hashVariable":    {"receiver", []string{"h"}, "a variable: fipsy reads this value only from a constant at the call"},
		"hashConstant":    {"receiver", []string{"crypto.SHA256"}, ""},
		"namedResult":     {"key", []string{"r"}, "a named result"},
		"tooDeep":         {"key", []string{"v9", "v8", "v7", "v6", "v5", "v4", "v3", "v2", "v1"}, "fipsy follows at most 8 steps"},
		"publicKeyField":  {"pub", []string{"&priv.PublicKey", "priv.PublicKey", "priv", "rsa.GenerateKey(rand.Reader, 3072)"}, ""},
		"sumSlice":        {"hash", []string{"sum[:]", "sum", "sha256.Sum256(msg)"}, ""},
		"hashSum":         {"hash", []string{"d", "h.Sum(nil)", "h", "sha256.New()"}, ""},
		"originAtLimit":   {"bits", []string{"b8", "b7", "b6", "b5", "b4", "b3", "b2", "b1", "3072"}, ""},
		"packageSum":      {"hash", []string{"d", "tracesums.Sum(nil)"}, ""},
		"keyCopies":       {"priv", []string{"k7", "k6", "k5", "k4", "k3", "k2"}, "a use of the variable could change the key, so fipsy doesn't follow it"},
		"changedKey":      {"priv", []string{"written"}, "a use of the variable could change the key, so fipsy doesn't follow it"},
	}

	src := filepath.Join(analysistest.TestData(), "src", "traces", "traces.go")
	lines := caseLines(t, src)
	results := analysistest.Run(silent{}, analysistest.TestData(), analyzer.New(analyzer.Config{Module: "v1.26.0"}), "traces")
	if len(results) != 1 || results[0].Err != nil {
		t.Fatalf("analyzing: %+v", results)
	}
	got := map[string]policy.Trace{}
	for _, u := range results[0].Result.(analyzer.Result).Uses {
		name, ok := lines[u.Line]
		if !ok {
			continue
		}
		for _, tr := range u.Traces {
			if tr.Argument == want[name].arg {
				got[name] = tr
			}
		}
	}
	for name, w := range want {
		tr, ok := got[name]
		if !ok {
			t.Errorf("%s: no trace of %s", name, w.arg)
			continue
		}
		var steps []string
		for _, st := range tr.Steps {
			steps = append(steps, st.Expr)
			if st.File != src || st.Line == 0 || st.Column == 0 {
				t.Errorf("%s: step %s at %s:%d:%d, want a position in %s", name, st.Expr, st.File, st.Line, st.Column, src)
			}
		}
		if !reflect.DeepEqual(steps, w.steps) || tr.Stopped != w.stopped {
			t.Errorf("%s: steps %q, stopped %q; want %q, %q", name, steps, tr.Stopped, w.steps, w.stopped)
		}
	}
	for line, name := range lines {
		if _, ok := want[name]; !ok {
			t.Errorf("line %d: case %s has no want", line, name)
		}
	}
}

// caseLines maps the lines in src that end in a "// name" comment to the
// name.
func caseLines(t *testing.T, src string) map[int]string {
	t.Helper()

	f, err := os.Open(src) //nolint:gosec // G304: a fixture in testdata.
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := f.Close(); err != nil {
			t.Error(err)
		}
	}()
	caseComment := regexp.MustCompile(`\S.*// (\w+)$`)
	lines := map[int]string{}
	s := bufio.NewScanner(f)
	for n := 1; s.Scan(); n++ {
		if m := caseComment.FindStringSubmatch(s.Text()); m != nil && !strings.HasPrefix(strings.TrimSpace(s.Text()), "//") {
			lines[n] = m[1]
		}
	}
	if err := s.Err(); err != nil {
		t.Fatal(err)
	}
	return lines
}
