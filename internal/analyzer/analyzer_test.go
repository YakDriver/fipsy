package analyzer_test

import (
	"maps"
	"slices"
	"testing"

	"github.com/YakDriver/fipsy/internal/analyzer"
	"github.com/YakDriver/fipsy/internal/policy"
	"golang.org/x/tools/go/analysis/analysistest"
)

// fixtures are GOPATH-style packages under testdata/src. x/crypto and the
// third-party modules are stubs, so the tests stay offline.
var fixtures = []struct {
	name string
	pkg  string
	cfg  analyzer.Config
}{
	{name: "standard library", pkg: "stdlib", cfg: analyzer.Config{CustomRand: map[string]bool{"stdlib": false}}},
	{name: "x/crypto and third-party modules", pkg: "xcrypto", cfg: analyzer.Config{Deps: map[string]string{"golang.org/x/crypto": "v0.59.0"}}},
	{name: "x/crypto that forwards", pkg: "forwards", cfg: analyzer.Config{Deps: map[string]string{"golang.org/x/crypto": "v0.59.0"}}},
	{name: "x/crypto at an unknown version", pkg: "noforwards"},
	// A forwarding function's body is the call it forwards, with its
	// caller's arguments: the caller's call is the use. Every class fails,
	// so any use in it would be a diagnostic.
	{name: "x/crypto/hkdf that forwards", pkg: "golang.org/x/crypto/hkdf", cfg: analyzer.Config{Module: "v1.26.0", Deps: map[string]string{"golang.org/x/crypto": "v0.59.0"}, FailOn: policy.Classes}},
	{name: "x/crypto/pbkdf2 that forwards", pkg: "golang.org/x/crypto/pbkdf2", cfg: analyzer.Config{Module: "v1.26.0", Deps: map[string]string{"golang.org/x/crypto": "v0.59.0"}, FailOn: policy.Classes}},
	{name: "x/crypto/sha3 that forwards", pkg: "golang.org/x/crypto/sha3", cfg: analyzer.Config{Module: "v1.26.0", Deps: map[string]string{"golang.org/x/crypto": "v0.59.0"}, FailOn: policy.Classes}},
	{name: "x/crypto/ed25519 that forwards", pkg: "golang.org/x/crypto/ed25519", cfg: analyzer.Config{Module: "v1.26.0", Deps: map[string]string{"golang.org/x/crypto": "v0.59.0"}, FailOn: policy.Classes, CustomRand: map[string]bool{"golang.org/x/crypto/ed25519": false}}},
	{name: "crypto.Hash", pkg: "hashes", cfg: analyzer.Config{Deps: map[string]string{"golang.org/x/crypto": "v0.59.0"}}},
	{
		name: "crypto.Hash with an old x/crypto/sha3 in the build", pkg: "sha3registered",
		cfg: analyzer.Config{
			Deps:     map[string]string{"golang.org/x/crypto": "v0.43.0"},
			Packages: map[string]bool{"golang.org/x/crypto/sha3": true},
		},
	},
	{name: "test files in scope", pkg: "tests", cfg: analyzer.Config{IncludeTests: true}},
	{name: "test files out of scope", pkg: "skiptests"},
	{name: "a //line directive naming a test file", pkg: "linedirective"},
	// The approved fixture is in a program with cryptocustomrand off, so Go
	// ignores the caller's random source.
	{name: "approved services of v1.26.0", pkg: "approved", cfg: analyzer.Config{Module: "v1.26.0", FailOn: policy.Classes, CustomRand: map[string]bool{"approved": false}}},
	{name: "approved services of v1.0.0", pkg: "approved", cfg: analyzer.Config{Module: "v1.0.0", FailOn: policy.Classes, CustomRand: map[string]bool{"approved": false}}},
	{
		name: "key generation with cryptocustomrand=1", pkg: "approvedcustomrand",
		cfg: analyzer.Config{Module: "v1.26.0", FailOn: policy.Classes, CustomRand: map[string]bool{"approvedcustomrand": true}},
	},
	{
		name: "services that rely on the DRBG in a package that imports testing/cryptotest", pkg: "approvedtestrandom",
		cfg: analyzer.Config{Module: "v1.26.0", FailOn: policy.Classes, CustomRand: map[string]bool{"approvedtestrandom": false}},
	},
	{
		name: "crypto/rand.Reader in programs that keep it", pkg: "approvedreader",
		cfg: analyzer.Config{
			Module: "v1.26.0", FailOn: policy.Classes,
			CustomRand: map[string]bool{"approvedreader": false}, ReaderKept: map[string]bool{"approvedreader": true},
		},
	},
	{
		name: "crypto/rand.Reader in programs that keep it, with cryptocustomrand=1", pkg: "approvedreadercustom",
		cfg: analyzer.Config{
			Module: "v1.26.0", FailOn: policy.Classes,
			CustomRand: map[string]bool{"approvedreadercustom": true}, ReaderKept: map[string]bool{"approvedreadercustom": true},
			HashKept: map[string]map[string]bool{"approvedreadercustom": {"SHA256": true}},
		},
	},
	{
		name: "(crypto.Hash).New in programs that keep some hashes", pkg: "approvedhash",
		cfg: analyzer.Config{
			Deps: map[string]string{"golang.org/x/crypto": "v0.59.0"}, Module: "v1.26.0", FailOn: policy.Classes, CustomRand: map[string]bool{"approvedhash": false},
			ReaderKept: map[string]bool{"approvedhash": true},
			HashKept:   map[string]map[string]bool{"approvedhash": {"SHA256": true, "SHA3_256": true, "SHA512": true}},
		},
	},
	{
		name: "(crypto.Hash).New in programs that keep some hashes, with v1.0.0", pkg: "approvedhash",
		cfg: analyzer.Config{
			Deps: map[string]string{"golang.org/x/crypto": "v0.59.0"}, Module: "v1.0.0", FailOn: policy.Classes, CustomRand: map[string]bool{"approvedhash": false},
			ReaderKept: map[string]bool{"approvedhash": true},
			HashKept:   map[string]map[string]bool{"approvedhash": {"SHA256": true, "SHA3_256": true, "SHA512": true}},
		},
	},
	{
		name: "testing/cryptotest with module v1.0.0", pkg: "approvedtestrandomv100",
		cfg: analyzer.Config{Module: "v1.0.0", FailOn: policy.Classes, CustomRand: map[string]bool{"approvedtestrandomv100": false}},
	},
	{
		name: "services that rely on the DRBG in a program that links testing/cryptotest", pkg: "approvedtestlinked",
		cfg: analyzer.Config{
			Module: "v1.26.0", FailOn: policy.Classes,
			CustomRand: map[string]bool{"approvedtestlinked": false}, TestRandom: map[string]bool{"approvedtestlinked": true},
		},
	},
	{name: "approved services of v1.26.0 only", pkg: "approvedv126", cfg: analyzer.Config{Module: "v1.26.0", FailOn: policy.Classes}},
	{name: "PBKDF2's minimums for approval with v1.0.0", pkg: "approvedv100", cfg: analyzer.Config{Module: "v1.0.0", FailOn: policy.Classes}},
	{
		name: "forwarding x/crypto with v1.26.0", pkg: "approvedforwards",
		cfg: analyzer.Config{Module: "v1.26.0", Deps: map[string]string{"golang.org/x/crypto": "v0.59.0"}, FailOn: policy.Classes, CustomRand: map[string]bool{"approvedforwards": false}},
	},
	{
		name: "forwarding x/crypto with v1.0.0", pkg: "approvedforwards",
		cfg: analyzer.Config{Module: "v1.0.0", Deps: map[string]string{"golang.org/x/crypto": "v0.59.0"}, FailOn: policy.Classes, CustomRand: map[string]bool{"approvedforwards": false}},
	},
	{name: "implementations of cryptography interfaces", pkg: "implementations"},
	{name: "an exempt implementation", pkg: "github.com/cespare/xxhash/v2"},
	{
		name: "an implementation in the standard library", pkg: "stdimpl",
		cfg: analyzer.Config{Standard: func(pkg string) bool { return pkg == "stdimpl" }},
	},
	{name: "an implementation in a package a rule covers", pkg: "golang.org/x/crypto/blake2b"},
	{name: "a golang.org/x/crypto package's own helpers", pkg: "golang.org/x/crypto/ssh", cfg: analyzer.Config{FailOn: policy.Classes}},
	{name: "x/crypto/sha3's own approved services, with the module unknown", pkg: "golang.org/x/crypto/sha3", cfg: analyzer.Config{Deps: map[string]string{"golang.org/x/crypto": "v0.59.0"}, FailOn: policy.Classes}},
	{
		name: "unassessed uses in fail_on", pkg: "unassessed",
		cfg: analyzer.Config{Deps: map[string]string{"golang.org/x/crypto": "v0.59.0"}, Module: "v1.26.0", FailOn: policy.Classes},
	},
}

func TestAnalyzer(t *testing.T) {
	t.Parallel()

	for _, tt := range fixtures {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			analysistest.Run(t, analysistest.TestData(), analyzer.New(tt.cfg), tt.pkg)
		})
	}
}

// TestAnalyzer_result checks the uses the analyzer returns, which scan
// reports, for one fixture.
func TestAnalyzer_result(t *testing.T) {
	t.Parallel()

	results := analysistest.Run(t, analysistest.TestData(), analyzer.New(analyzer.Config{Deps: map[string]string{"golang.org/x/crypto": "v0.59.0"}}), "hashes")
	uses := results[0].Result.(analyzer.Result).Uses
	if len(uses) == 0 {
		t.Fatal("no uses")
	}
	// The first use is crypto.SHA256.New, which no rule covers.
	if u := uses[0]; u.Class != policy.ClassUnassessed || u.Argument != "crypto.SHA256" {
		t.Errorf("uses[0] = %+v, want unassessed with crypto.SHA256", u)
	}
	i := slices.IndexFunc(uses, func(u policy.Use) bool { return u.Class != policy.ClassUnassessed })
	if i < 0 {
		t.Fatal("no use a rule covers")
	}
	u := uses[i]
	want := policy.Use{
		Rule: "md5", Class: policy.ClassOutsideModule, Function: "(crypto.Hash).New", Argument: "crypto.MD5",
		Package: "hashes", File: u.File, Line: 21, Column: 13,
		Message: u.Message, Source: u.Source, Evidence: []string{policy.EvidenceReferenced},
	}
	if !slices.Equal(u.Evidence, want.Evidence) || u.Rule != want.Rule || u.Class != want.Class ||
		u.Function != want.Function || u.Argument != want.Argument || u.Package != want.Package ||
		u.Line != want.Line || u.Column != want.Column || u.Message == "" || u.Source == "" {
		t.Errorf("uses[%d] = %+v, want %+v", i, u, want)
	}
	for i := 1; i < len(uses); i++ {
		if a, b := uses[i-1], uses[i]; a.Line > b.Line || a.Line == b.Line && a.Column >= b.Column {
			t.Errorf("uses out of source order at %d: %d:%d then %d:%d", i, a.Line, a.Column, b.Line, b.Column)
		}
	}
}

// TestAnalyzer_blocks checks waiver blocks: the first block that matches a
// use waives it, a comment wins over a block, an expired block doesn't waive
// and is a finding at each use it matches, and Matched names the blocks that
// match a use, expired or not.
func TestAnalyzer_blocks(t *testing.T) {
	t.Parallel()

	block := func(name, pkg, use, expires string) policy.WaiverBlock {
		w := policy.WaiverBlock{Name: name, Package: pkg, Category: "legacy", Reason: "r " + name, Owner: "@o", Expires: expires, File: "fipsy.hcl", Line: 1}
		if use != "" {
			w.Uses = []string{use}
		}
		return w
	}
	cfg := analyzer.Config{Date: "2026-12-14", Waivers: []policy.WaiverBlock{
		block("md5-sum", "", "crypto/md5.Sum", "2027-01-01"),
		block("pkg-md5", "blocks", "crypto/md5.Sum", ""),
		block("sha1-old", "", "crypto/sha1.Sum", "2026-01-01"),
		block("md5-new", "blocks", "crypto/md5.New", ""),
		block("elsewhere", "other", "", ""),
	}}
	res := analysistest.Run(t, analysistest.TestData(), analyzer.New(cfg), "blocks")[0].Result.(analyzer.Result)
	waivedBy := map[string]string{}
	for _, u := range res.Uses {
		switch w := u.Waived; {
		case w == nil:
			waivedBy[u.Function] = ""
		case w.Name == "":
			waivedBy[u.Function] = "comment"
		default:
			waivedBy[u.Function] = w.Name
			if w.Owner != "@o" || w.Reason != "r "+w.Name {
				t.Errorf("%s: waived = %+v, want the block's owner and reason", u.Function, w)
			}
		}
	}
	want := map[string]string{"crypto/md5.Sum": "md5-sum", "crypto/sha1.Sum": "", "crypto/md5.New": "comment"}
	if !maps.Equal(waivedBy, want) {
		t.Errorf("waived by %v, want %v", waivedBy, want)
	}
	if want := []string{"md5-sum", "pkg-md5", "sha1-old", "md5-new"}; !slices.Equal(res.Matched, want) {
		t.Errorf("matched = %q, want %q", res.Matched, want)
	}
	if len(res.Waivers) != 1 || res.Waivers[0].Rule != policy.RuleWaiverExpired || res.Waivers[0].Line != 13 {
		t.Errorf("waiver findings = %+v, want one waiver-expired at line 13", res.Waivers)
	}
}

// TestAnalyzer_approvedNeedsModule checks that with the target's module
// unknown, each use that module v1.26.0 approves is unassessed instead, and
// every other use is the same.
func TestAnalyzer_approvedNeedsModule(t *testing.T) {
	t.Parallel()

	run := func(module string) []policy.Use {
		results := analysistest.Run(silent{}, analysistest.TestData(), analyzer.New(analyzer.Config{Module: module}), "approved")
		return results[0].Result.(analyzer.Result).Uses
	}
	known, unknown := run("v1.26.0"), run("")
	if len(known) != len(unknown) {
		t.Fatalf("%d uses with v1.26.0, %d with no module", len(known), len(unknown))
	}
	approved := 0
	for i, k := range known {
		u := unknown[i]
		want := k.Class
		if k.Class == policy.ClassApproved {
			want = policy.ClassUnassessed
			approved++
		}
		if u.Line != k.Line || u.Column != k.Column || u.Function != k.Function || u.Class != want {
			t.Errorf("with no module, %s at %d:%d is %s; with v1.26.0, %s at %d:%d is %s, so want %s",
				u.Function, u.Line, u.Column, u.Class, k.Function, k.Line, k.Column, k.Class, want)
		}
	}
	if approved == 0 {
		t.Error("no use is approved with v1.26.0")
	}
}

// linkedOnly are rules for packages that source outside their module can't
// import: the standard library's vendored x/crypto and x/crypto's internal
// packages. Only fipsy binary sees them.
var linkedOnly = []string{"tls-chacha20poly1305", "tls-chacha20", "tls-poly1305", "x-poly1305-internal", "c-crypto"}

// TestAnalyzer_coversRules checks that the fixtures trigger every rule the
// analyzer can report.
func TestAnalyzer_coversRules(t *testing.T) {
	t.Parallel()

	seen := map[string]bool{}
	for _, tt := range slices.Concat(fixtures, callFixtures) {
		for _, r := range analysistest.Run(t, analysistest.TestData(), analyzer.New(tt.cfg), tt.pkg) {
			for _, d := range r.Diagnostics {
				seen[d.Category] = true
			}
		}
	}
	for _, r := range policy.Rules() {
		if !seen[r.ID] && !slices.Contains(linkedOnly, r.ID) {
			t.Errorf("no fixture triggers rule %s", r.ID)
		}
	}
}

// TestAnalyzer_implementationCaller checks that an implementation's use
// names its method as the caller, for reachability.
func TestAnalyzer_implementationCaller(t *testing.T) {
	t.Parallel()

	results := analysistest.Run(t, analysistest.TestData(), analyzer.New(analyzer.Config{}), "implementations")
	uses := results[0].Result.(analyzer.Result).Uses
	if len(uses) != 9 {
		t.Fatalf("uses = %+v, want 9", uses)
	}
	for _, u := range uses {
		if u.Caller != u.Function {
			t.Errorf("use %s: caller %q, want the method", u.Function, u.Caller)
		}
	}
	if u := uses[0]; u.Function != "(*implementations.digest).Sum" || u.Rule != "hash-implementation" || u.Line != 14 {
		t.Errorf("uses[0] = %+v, want hash-implementation at (*implementations.digest).Sum, line 14", u)
	}
}
