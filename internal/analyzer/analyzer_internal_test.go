package analyzer

import (
	"go/importer"
	"go/token"
	"go/types"
	"strings"
	"testing"
)

// TestCryptoInterfaces checks that the interfaces the analyzer builds have
// the standard library's method sets.
func TestCryptoInterfaces(t *testing.T) {
	t.Parallel()

	imp := importer.ForCompiler(token.NewFileSet(), "source", nil)
	for _, c := range cryptoInterfaces {
		i := strings.LastIndex(c.name, ".")
		path, name := c.name[:i], c.name[i+1:]
		pkg, err := imp.Import(path)
		if err != nil {
			t.Fatal(err)
		}
		want := pkg.Scope().Lookup(name).Type().Underlying()
		if !types.Identical(c.iface, want) {
			t.Errorf("%s = %v, want %v", c.name, c.iface, want)
		}
		for _, m := range c.methods {
			if !hasMethod(c.iface, m) {
				t.Errorf("%s has no method %s", c.name, m)
			}
		}
	}
}

func hasMethod(i *types.Interface, name string) bool {
	for m := range i.Methods() {
		if m.Name() == name {
			return true
		}
	}
	return false
}
