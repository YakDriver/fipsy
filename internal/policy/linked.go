package policy

import (
	"maps"
	"slices"
	"strconv"
	"strings"
)

// EvidenceLinked is the evidence kind for functions in a program's binary
// (docs/design/initial.md, Evidence). Linked isn't executed.
const EvidenceLinked = "linked"

// Linked is a package with functions linked into a program that implement
// cryptography outside the Go Cryptographic Module.
type Linked struct {
	Package string `json:"package"`
	// Module is the module path and version, "std" for the standard library,
	// or empty for C symbols.
	Module string `json:"module"`
	// Rule is the rule ID, or "c-crypto" for C symbols.
	Rule      string   `json:"rule"`
	Reason    string   `json:"reason"`
	Source    string   `json:"source"`
	Functions []string `json:"functions"`
	Evidence  []string `json:"evidence"`
}

// cPrefixes are C symbol prefixes of OpenSSL and BoringSSL.
var cPrefixes = []string{"EVP_", "OPENSSL_", "CRYPTO_", "BN_", "SSL_"}

// ClassifyLinked returns the packages among funcs, Go function names from a
// binary, that implement cryptography outside the module, plus any C crypto
// symbols among cSymbols. deps maps module paths to versions, from build info.
// The result is sorted by package and is the same for the same input.
func ClassifyLinked(funcs, cSymbols []string, deps map[string]string) []Linked {
	byPkg := map[string]*Linked{}
	for _, name := range funcs {
		pkg, fn, ok := splitFunc(name)
		if !ok {
			continue
		}
		r, ok := RuleFor(pkg, fn, deps)
		if !ok {
			continue
		}
		l := byPkg[pkg]
		if l == nil {
			l = &Linked{Package: pkg, Module: moduleOf(pkg, deps), Rule: r.ID, Reason: r.Reason, Source: r.Source, Evidence: []string{EvidenceLinked}}
			byPkg[pkg] = l
		}
		l.Functions = append(l.Functions, fn)
	}
	for _, s := range cSymbols {
		s = strings.TrimPrefix(s, "_") // Mach-O prefixes C symbols with an underscore.
		s, _, _ = strings.Cut(s, "@")  // ELF versioned symbols, such as EVP_DigestInit@OPENSSL_3.0.0.
		s, _, _ = strings.Cut(s, ":")  // PE imports are name:library.
		if !slices.ContainsFunc(cPrefixes, func(p string) bool { return strings.HasPrefix(s, p) }) {
			continue
		}
		l := byPkg["C"]
		if l == nil {
			l = &Linked{Package: "C", Rule: "c-crypto", Reason: "OpenSSL or BoringSSL symbols: a C library, not the Go Cryptographic Module", Source: goDoc, Evidence: []string{EvidenceLinked}}
			byPkg["C"] = l
		}
		l.Functions = append(l.Functions, s)
	}

	var out []Linked
	for _, pkg := range slices.Sorted(maps.Keys(byPkg)) {
		l := byPkg[pkg]
		slices.Sort(l.Functions)
		l.Functions = slices.Compact(l.Functions)
		out = append(out, *l)
	}
	return out
}

// splitFunc splits a Go function name, such as "crypto/md5.(*digest).Write",
// into its package and the rest. Compiler-generated names that don't start
// with a package path, such as "type:.eq.crypto/md5.digest", aren't split.
// Type arguments, as in "p/q.F[p/r.T]", can hold slashes, so the package
// ends at the last slash before the first bracket, as in debug/gosym.
func splitFunc(name string) (pkg, fn string, ok bool) {
	if strings.HasPrefix(name, "type:") || strings.HasPrefix(name, "go:") {
		return "", "", false
	}
	head, _, _ := strings.Cut(name, "[")
	slash := strings.LastIndex(head, "/")
	dot := strings.Index(name[slash+1:], ".")
	if dot < 0 {
		return "", "", false
	}
	i := slash + 1 + dot
	return name[:i], name[i+1:], true
}

// moduleOf returns "path@version" for the module in deps that holds pkg, or
// "std" for the standard library, including packages it vendors.
func moduleOf(pkg string, deps map[string]string) string {
	first, _, _ := strings.Cut(pkg, "/")
	if !strings.Contains(first, ".") {
		return "std"
	}
	var best string
	for mod := range deps {
		if (pkg == mod || strings.HasPrefix(pkg, mod+"/")) && len(mod) > len(best) {
			best = mod
		}
	}
	if best == "" {
		return ""
	}
	if v := deps[best]; strings.HasPrefix(v, "=> ") {
		return best + " " + v
	}
	return best + "@" + deps[best]
}

// versionBefore reports whether module version v is older than want. Both
// are "vMAJOR.MINOR.PATCH", and v may have a prerelease or pseudo-version
// suffix, which sorts before its release. A missing or unparsable v counts as
// older, so an unknown version never hides an implementation.
func versionBefore(v, want string) bool {
	a, pre, ok := parseVersion(v)
	if !ok {
		return true
	}
	b, _, _ := parseVersion(want)
	if c := slices.Compare(a, b); c != 0 {
		return c < 0
	}
	return pre
}

// parseVersion returns the numbers of a "vMAJOR.MINOR.PATCH" version and
// whether it has a prerelease suffix.
func parseVersion(v string) (nums []int, prerelease bool, ok bool) {
	v, ok = strings.CutPrefix(v, "v")
	if !ok {
		return nil, false, false
	}
	v, _, _ = strings.Cut(v, "+")
	core, pre, hasPre := strings.Cut(v, "-")
	for p := range strings.SplitSeq(core, ".") {
		n, err := strconv.Atoi(p)
		if err != nil {
			return nil, false, false
		}
		nums = append(nums, n)
	}
	if len(nums) != 3 {
		return nil, false, false
	}
	return nums, hasPre && pre != "", true
}
