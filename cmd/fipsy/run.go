package main

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/YakDriver/fipsy/internal/analyzer"
	"github.com/YakDriver/fipsy/internal/policy"
	"github.com/YakDriver/fipsy/internal/reach"
)

// runResult is what fipsy run saw in a run of tests under
// GODEBUG=fips140=only.
type runResult struct {
	// Mode is "command" when fipsy ran Command, or "from" when it read a
	// saved go test -json stream, From.
	Mode    string   `json:"mode"`
	Command []string `json:"command,omitempty"`
	From    string   `json:"from,omitempty"`
	// StreamSHA256 is the SHA-256 of the go test -json stream.
	StreamSHA256 string `json:"stream_sha256"`
	// Coverprofile is the coverage profile fipsy read, or empty.
	Coverprofile       string `json:"coverprofile"`
	CoverprofileSHA256 string `json:"coverprofile_sha256,omitempty"`
	// GODEBUG is what fipsy set for the command. Verified is false for a
	// saved stream, which doesn't record its environment.
	GODEBUG  string `json:"GODEBUG"`
	Verified bool   `json:"godebug_verified"`
	// GOOS and GOARCH are the platform fipsy ran the command on, which can
	// differ from the target's.
	GOOS     string       `json:"GOOS,omitempty"`
	GOARCH   string       `json:"GOARCH,omitempty"`
	Packages []runPackage `json:"packages"`
	Failures []runFailure `json:"failures"`
	// OtherFailures counts the failing tests with no fips140=only failure,
	// which fipsy can't attribute. Under fips140=only, crypto/tls refuses
	// what isn't approved with errors that carry no marker.
	OtherFailures int `json:"other_failures"`
}

// Results of a package in a run.
const (
	runPass      = "pass"
	runFail      = "fail"
	runPanic     = "panic"
	runBuildFail = "build-fail"
	runSkip      = "skip"
)

// runPackage is a tested package's result: runPass, runFail, runSkip,
// runPanic when its test binary ended in a panic, so its later tests and
// its coverage are missing, or runBuildFail.
type runPackage struct {
	Package string `json:"package"`
	Result  string `json:"result"`
}

// Kinds of failure.
const (
	failurePanic = "panic"
	failureError = "error"
)

// runFailure is a failure under fips140=only: a panic, whose stack has its
// call site, or an error, which has no stack.
type runFailure struct {
	Package string   `json:"package"`
	Tests   []string `json:"tests"`
	Kind    string   `json:"kind"`
	Message string   `json:"message"`
	// File and Line are a panic's call site, the first frame outside the
	// standard library, or the test log line that printed an error. They're
	// empty when the output has neither.
	File string `json:"file"`
	Line int    `json:"line"`
	// InBuild is false for a panic whose call site is in test code or
	// outside the scanned build, and for an error that only a test file's
	// uses can explain. Neither counts against a use.
	InBuild bool `json:"in_build"`
	// Use is the use at a panic's call site, or nil. Uses has every rule's
	// use of that call, Use first, when there's more than one.
	Use  *useRef  `json:"use,omitempty"`
	Uses []useRef `json:"uses,omitempty"`
	// Candidates are, when there's no Use, the uses that could have
	// failed: those of the failing package, or with an argument that names
	// its algorithm, in the failing code's package or its dependencies,
	// except those the coverage shows didn't run.
	Candidates []useRef `json:"candidates"`
	// Expected are the rules whose Only field explains the failure: one
	// the Security Policy allows and fips140=only rejects.
	Expected []string `json:"expected,omitempty"`
	// Findings are the run checks the failure fails.
	Findings []string `json:"findings"`

	// pkgs are the packages whose uses can explain the failure, and tests
	// is whether it came from the tested package's test binary.
	pkgs  []string
	tests bool
}

// useRef points at a use in the report's uses.
type useRef struct {
	File   string `json:"file"`
	Line   int    `json:"line"`
	Column int    `json:"column"`
	Rule   string `json:"rule"`
	Class  string `json:"class"`
}

// observedCount is how many uses of a class had each result in a run.
type observedCount struct {
	Class      string `json:"class"`
	Failed     int    `json:"failed"`
	Reached    int    `json:"reached"`
	NotReached int    `json:"not_reached"`
	Unknown    int    `json:"unknown"`
}

func cmdRun(args []string, stdout, stderr io.Writer) error {
	// The command is everything after the first "--", so its own flags
	// and "--" stay its own.
	var command []string
	if i := slices.Index(args, "--"); i >= 0 {
		args, command = args[:i], args[i+1:]
	}
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fl := addScanFlags(fs, formatMarkdown)
	from := fs.String("from", "", "read a saved go test -json `file` instead of running a command")
	coverprofile := fs.String("coverprofile", "", "read the coverage profile `file` that the tests write, or wrote, with -coverprofile")
	save := fs.String("save", "", "save the command's go test -json output to `file`")
	if help, err := parse(fs, args, stderr); help || err != nil {
		return err
	}
	switch {
	case *from == "" && len(command) == 0:
		return fmt.Errorf("%w: run needs a command after -- or --from", errUsage)
	case *from != "" && len(command) > 0:
		return fmt.Errorf("%w: run takes a command or --from, not both", errUsage)
	case *save != "" && len(command) == 0:
		return fmt.Errorf("%w: --save needs a command", errUsage)
	}

	s, err := scan(fl, flagsSet(fs), fs.Args())
	if err != nil {
		return err
	}
	// The report names files relative to the scanned directory, so its
	// command repeats there.
	inRoot := func(file string) (string, error) {
		if file == "" {
			return "", nil
		}
		abs, err := filepath.Abs(file)
		if err != nil {
			return "", err
		}
		return rootPath(s.root, abs), nil
	}
	res := runResult{Mode: "from"}
	if res.From, err = inRoot(*from); err != nil {
		return err
	}
	if res.Coverprofile, err = inRoot(*coverprofile); err != nil {
		return err
	}
	var stream []byte
	if *from != "" {
		if stream, err = os.ReadFile(*from); err != nil {
			return err
		}
	} else {
		// GOFLAGS can come from the go env file, which the variable
		// replaces, so the scan's tags go after the effective value.
		goflags, err := goCommand(*fl.dir, s.env, "env", "GOFLAGS")
		if err != nil {
			return err
		}
		env, godebug := runEnv(os.Environ(), s.env["GOFIPS140"], strings.TrimSpace(string(goflags)), s.buildFlags)
		res.Mode, res.Command, res.GODEBUG, res.Verified = "command", command, godebug, true
		if res.GOOS, res.GOARCH, err = hostPlatform(*fl.dir); err != nil {
			return err
		}
		// Build constraints can give the same line other arguments on
		// another platform.
		if t := s.report.Target; res.GOOS != t.GOOS || res.GOARCH != t.GOARCH {
			return fmt.Errorf("%w: the tests would run on %s/%s, and the scan's target is %s/%s: run on the target, or read the target's run with --from", errUsage, res.GOOS, res.GOARCH, t.GOOS, t.GOARCH)
		}
		// A profile the command doesn't write is from an earlier run.
		before, statErr := os.Stat(*coverprofile)
		if stream, err = runCommand(*fl.dir, command, env, stderr); err != nil {
			return err
		}
		if after, err := os.Stat(*coverprofile); *coverprofile != "" && statErr == nil && err == nil && os.SameFile(before, after) && after.ModTime().Equal(before.ModTime()) && after.Size() == before.Size() {
			return fmt.Errorf("the command didn't write --coverprofile %s: give the same file to go test -coverprofile", *coverprofile)
		}
		if *save != "" {
			if err := os.WriteFile(*save, stream, 0o600); err != nil { //nolint:gosec // G703: --save names the file to write.
				return err
			}
		}
	}
	res.StreamSHA256 = sha256Hex(stream)
	pkgs, err := readStream(stream)
	if err != nil {
		return err
	}
	var profile []byte
	if *coverprofile != "" {
		if profile, err = os.ReadFile(*coverprofile); err != nil {
			return err
		}
		res.CoverprofileSHA256 = sha256Hex(profile)
	}
	goroot, err := goCommand(*fl.dir, s.env, "env", "GOROOT")
	if err != nil {
		return err
	}
	a := newAttributor(s, strings.TrimSpace(string(goroot)))
	if err := a.attribute(&res, pkgs, *fl.dir, profile); err != nil {
		return err
	}

	r := s.report
	r.Run = &res
	r.Criteria.Run = slices.Clone(policy.RunRules)
	r.ObservedSummary = summarizeObserved(r.Uses)
	r.Notes = append(r.Notes, runNotes(r)...)
	if err := emit(stdout, *fl.format, r, r.text, r.markdown); err != nil {
		return err
	}
	if r.failed() {
		return errFindings
	}
	return nil
}

// runEnv returns environ with fips140=only last in GODEBUG, where the last
// setting wins, GOFIPS140 replaced by gofips140 when it isn't empty, and
// GOFLAGS set to goflags, the effective go env GOFLAGS, with buildFlags,
// the scan's -tags, last, so the tests build what the scan assessed. It
// returns GODEBUG too.
func runEnv(environ []string, gofips140, goflags string, buildFlags []string) (env []string, godebug string) {
	godebug = "fips140=only"
	if len(buildFlags) == 0 {
		goflags = ""
	} else {
		goflags = strings.TrimSpace(goflags + " " + strings.Join(buildFlags, " "))
	}
	for _, kv := range environ {
		k, v, _ := strings.Cut(kv, "=")
		switch {
		case k == "GODEBUG":
			if v != "" {
				godebug = v + "," + godebug
			}
			continue
		case k == "GOFIPS140" && gofips140 != "":
			continue
		case k == "GOFLAGS" && goflags != "":
			continue
		}
		env = append(env, kv)
	}
	env = append(env, "GODEBUG="+godebug)
	if gofips140 != "" {
		env = append(env, "GOFIPS140="+gofips140)
	}
	if goflags != "" {
		env = append(env, "GOFLAGS="+goflags)
	}
	return env, godebug
}

// hostPlatform returns the GOOS and GOARCH that a command run in dir
// builds for, which go env reports without fipsy's target overrides.
func hostPlatform(dir string) (goos, goarch string, err error) {
	out, err := goCommand(dir, nil, "env", "GOOS", "GOARCH")
	if err != nil {
		return "", "", err
	}
	goos, goarch, _ = strings.Cut(strings.TrimSpace(string(out)), "\n")
	return goos, goarch, nil
}

// runCommand runs command in dir with env, passing its stderr through, and
// returns its stdout. Tests fail under fips140=only by design, so a
// non-zero exit isn't an error.
func runCommand(dir string, command, env []string, stderr io.Writer) ([]byte, error) {
	cmd := exec.Command(command[0], command[1:]...) //nolint:gosec // G204: fipsy run runs the user's command.
	cmd.Dir, cmd.Env, cmd.Stderr = dir, env, stderr
	out, err := cmd.Output()
	if exit := (*exec.ExitError)(nil); err != nil && !errors.As(err, &exit) {
		return nil, fmt.Errorf("running %s: %w", command[0], err)
	}
	return out, nil
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// testEvent is a go test -json event (go doc test2json).
type testEvent struct {
	Action      string
	Package     string
	Test        string
	Output      string
	FailedBuild string
}

// testLine is a line of a package's test output, with the test that
// printed it, or "" for the package.
type testLine struct {
	test, text string
}

// testPackage is a package's events in a go test -json stream.
type testPackage struct {
	result string
	lines  []testLine
	// failed are the tests that failed.
	failed []string
	// pending is output not yet ended by a newline.
	pending testLine
	// covered is whether the test binary wrote its coverage, as its
	// "coverage:" line says, and coverpkg whether that covers the packages
	// -coverpkg gives, as "coverage: ... of statements in" says. tested is
	// whether the package has a test.
	covered, coverpkg, tested bool
}

// finished reports whether p's test binary wrote its coverage. A binary
// that panics or exits early, as log.Fatal does, doesn't.
func finished(p *testPackage) bool {
	return p.covered && p.result != runPanic && p.result != runBuildFail
}

// readStream reads a go test -json stream into its packages. Lines that
// aren't JSON, such as a build tool's own output, are skipped. A stream with
// no test events is an error, because there'd be nothing to report, and so
// is a package with no result, because the stream was cut short.
func readStream(b []byte) (map[string]*testPackage, error) {
	pkgs := map[string]*testPackage{}
	for line := range bytes.Lines(b) {
		var e testEvent
		if json.Unmarshal(line, &e) != nil || e.Package == "" {
			continue
		}
		p := pkgs[e.Package]
		if p == nil {
			p = &testPackage{}
			pkgs[e.Package] = p
		}
		p.tested = p.tested || e.Test != ""
		switch e.Action {
		case "output":
			p.pending.test = e.Test
			p.pending.text += e.Output
			for {
				text, rest, ok := strings.Cut(p.pending.text, "\n")
				if !ok {
					break
				}
				p.lines = append(p.lines, testLine{test: p.pending.test, text: text})
				p.pending.text = rest
			}
		case "pass", "fail", "skip":
			if e.Test != "" {
				if e.Action == "fail" {
					p.failed = append(p.failed, e.Test)
				}
				continue
			}
			p.result = e.Action
			if e.FailedBuild != "" {
				p.result = runBuildFail
			}
		}
	}
	if len(pkgs) == 0 {
		return nil, errors.New("the run has no go test -json events: run go test with -json")
	}
	for _, name := range slices.Sorted(maps.Keys(pkgs)) {
		p := pkgs[name]
		if p.result == "" {
			return nil, fmt.Errorf("the run has no result for package %s: the stream is incomplete", name)
		}
		if p.pending.text != "" {
			p.lines = append(p.lines, p.pending)
		}
		// A panic or fatal error ends the test binary.
		if p.result == runFail && slices.ContainsFunc(p.lines, func(l testLine) bool {
			return strings.HasPrefix(l.text, "panic: ") || strings.HasPrefix(l.text, "fatal error: ")
		}) {
			p.result = runPanic
		}
		for _, l := range p.lines {
			if i := strings.Index(l.text, "coverage: "); l.test == "" && i >= 0 {
				p.covered = true
				p.coverpkg = p.coverpkg || strings.Contains(l.text[i:], " of statements in ")
			}
		}
	}
	return pkgs, nil
}

// messagePrefix matches a package's prefix of an error message, such as
// "crypto/sha1: ".
var messagePrefix = regexp.MustCompile(`((?:[a-z0-9]+/)*[a-z0-9]+): `)

// testLogLine matches a line that testing's t.Log or t.Error printed, with
// its file and line.
var testLogLine = regexp.MustCompile(`^\s+([^\s:/]+\.go):(\d+): `)

// messagePackages are the packages whose fips140=only messages don't start
// with their import path.
var messagePackages = map[string]string{
	"mldsa":            "crypto/mldsa",
	"chacha20poly1305": "golang.org/x/crypto/chacha20poly1305",
}

// failureMessage returns the fips140=only failure in line, from the
// prefix of the package that rejected it, and that package's import path.
// The prefix is the last before the marker, since a wrapping error or a
// panic adds its own before it. msg is "" when line has no failure.
func failureMessage(line string) (msg, pkg string) {
	i := strings.Index(line, policy.OnlyMarker)
	if i < 0 {
		i = strings.Index(line, policy.UnavailableMarker)
	}
	if i < 0 {
		return "", ""
	}
	msg = line
	if m := messagePrefix.FindAllStringSubmatchIndex(line[:i], -1); m != nil {
		last := m[len(m)-1]
		msg, pkg = line[last[0]:], line[last[2]:last[3]]
	}
	// A panic that testing recovers and panics again says so.
	if j := strings.Index(msg, " [recovered"); j >= 0 {
		msg = msg[:j]
	}
	return strings.TrimSpace(msg), cmp.Or(messagePackages[pkg], pkg)
}

// frame is a function call in a goroutine's stack. fn is as the stack
// names it, with each dot in the package path's last element as %2e.
type frame struct {
	fn   string
	file string
	line int
}

// stackFrames parses the first goroutine's stack in lines, which start
// after a panic's message, and returns its frames, innermost first.
func stackFrames(lines []testLine) []frame {
	start := slices.IndexFunc(lines, func(l testLine) bool { return strings.HasPrefix(l.text, "goroutine ") })
	if start < 0 {
		return nil
	}
	var frames []frame
	for i := start + 1; i+1 < len(lines); i += 2 {
		fn, loc := lines[i].text, lines[i+1].text
		if fn == "" || strings.HasPrefix(fn, "created by ") || !strings.HasPrefix(loc, "\t") {
			break
		}
		if j := strings.LastIndex(fn, "("); j > 0 {
			fn = fn[:j]
		}
		loc = strings.TrimPrefix(loc, "\t")
		if j := strings.Index(loc, " +0x"); j >= 0 {
			loc = loc[:j]
		}
		file, n, ok := strings.CutLast(loc, ":")
		if !ok || file == "" {
			break
		}
		line, err := strconv.Atoi(n)
		if err != nil {
			break
		}
		frames = append(frames, frame{fn: fn, file: file, line: line})
	}
	return frames
}

// funcPackage returns the package path of fn, a function as a stack trace
// or types.Func.FullName names it, such as "crypto/sha1.(*digest).Sum" or
// "(*crypto/sha1.digest).Sum". A stack trace escapes a dot in the last
// element of the path, as in "gopkg.in/yaml%2ev3.Marshal", and FullName
// doesn't, so for FullName such a path is cut at its dot. No package that a
// fips140=only failure names has one.
func funcPackage(fn string) string {
	fn = strings.TrimLeft(fn, "(*")
	if i := strings.Index(fn, "["); i >= 0 {
		fn = fn[:i]
	}
	slash := strings.LastIndex(fn, "/")
	if dot := strings.Index(fn[slash+1:], "."); dot >= 0 {
		fn = fn[:slash+1+dot]
	}
	return strings.ReplaceAll(fn, "%2e", ".")
}

// frameName returns fn, a types.Func.FullName, as a stack trace names it:
// "(*crypto/sha1.digest).Sum" as "crypto/sha1.(*digest).Sum".
func frameName(fn string) string {
	recv, method, ok := strings.Cut(strings.TrimPrefix(fn, "("), ").")
	if !strings.HasPrefix(fn, "(") || !ok {
		return fn
	}
	typ, ptr := strings.CutPrefix(recv, "*")
	pkg, name, ok := strings.CutLast(typ, ".")
	if !ok {
		return fn
	}
	if ptr {
		name = "(*" + name + ")"
	}
	return pkg + "." + name + "." + method
}

// attributor maps a run's failures and coverage to a scan's uses.
type attributor struct {
	s      scanResult
	goroot string
	byPath map[string]listedPackage
	// closures memoizes each package's dependencies, itself included.
	closures map[string]map[string]bool
	// testUses are uses in the tested packages' test files, for errors,
	// which tests may cause themselves. Scans with tests have them already.
	testUses []policy.Use
	// cover is each use's result from the coverage profile.
	cover []string
	// scanned are the scanned packages, whose files the report names
	// relative to the scanned directory.
	scanned map[string]bool
	// testBinaries has, for each tested package, the paths of the packages
	// its test binary links, test variants and test-only packages included.
	testBinaries map[string]map[string]bool
}

func newAttributor(s scanResult, goroot string) *attributor {
	a := &attributor{s: s, goroot: goroot, byPath: map[string]listedPackage{}, closures: map[string]map[string]bool{}, scanned: map[string]bool{}, testBinaries: map[string]map[string]bool{}}
	for _, p := range s.report.Scope.Packages {
		a.scanned[p] = true
	}
	for _, p := range s.listing {
		a.byPath[p.ImportPath] = p
	}
	return a
}

// attribute fills res from the tested packages and the coverage profile,
// and sets each use's Observed.
func (a *attributor) attribute(res *runResult, pkgs map[string]*testPackage, dir string, profile []byte) error {
	r := &a.s.report
	res.Packages = []runPackage{}
	unfinished, coverpkg, ownOnly := false, false, false
	for _, name := range slices.Sorted(maps.Keys(pkgs)) {
		p := pkgs[name]
		res.Packages = append(res.Packages, runPackage{Package: name, Result: p.result})
		unfinished = unfinished || !finished(p)
		coverpkg = coverpkg || p.coverpkg
		// A package with no tests says "of statements" even with -coverpkg.
		ownOnly = ownOnly || p.tested && p.covered && !p.coverpkg
	}
	// A test binary that didn't finish wrote no coverage. Without
	// -coverpkg, only a package's own binary counts its blocks, and with
	// it, any binary can, so a zero is reliable only when every binary
	// finished, or when a finished binary with tests shows there's no
	// -coverpkg and the package's own binary finished.
	reliable := func(pkg string) bool {
		p, ok := pkgs[pkg]
		switch {
		case !unfinished:
			// With -coverpkg, a package can have blocks and no tests.
			return true
		case coverpkg || !ownOnly:
			return false
		}
		return ok && finished(p)
	}

	blocks, err := a.readProfile(profile)
	if err != nil {
		return err
	}
	a.cover = make([]string, len(r.Uses))
	for i, u := range r.Uses {
		a.cover[i] = coverResult(blocks[u.File], u.Line, u.Column, reliable(u.Package))
	}

	type key struct {
		pkg, kind, msg, file string
		line                 int
	}
	byKey := map[key]*runFailure{}
	var order []key
	for _, name := range slices.Sorted(maps.Keys(pkgs)) {
		p := pkgs[name]
		explained := map[string]bool{}
		for i := 0; i < len(p.lines); i++ {
			l := p.lines[i]
			msg, msgPkg := failureMessage(l.text)
			if msg == "" {
				continue
			}
			f := runFailure{Package: name, Kind: failureError, Message: msg, Tests: []string{}, Candidates: []useRef{}, Findings: []string{}}
			var frames []frame
			if strings.HasPrefix(strings.TrimLeft(l.text, "\t"), "panic: ") {
				f.Kind = failurePanic
				rest := p.lines[i+1:]
				frames = stackFrames(rest)
				// Skip the stack, and any repeated message before it.
				if j := slices.IndexFunc(rest, func(l testLine) bool { return strings.HasPrefix(l.text, "goroutine ") }); j >= 0 {
					i += j + 1 + 2*len(frames)
				}
			}
			a.locate(&f, frames, msgPkg, l.text)
			if l.test != "" {
				explained[l.test] = true
				for _, ref := range f.Uses {
					if u := a.use(ref); !slices.Contains(u.Observed.Tests, name+"."+l.test) {
						u.Observed.Tests = append(u.Observed.Tests, name+"."+l.test)
					}
				}
			}
			k := key{f.Package, f.Kind, f.Message, f.File, f.Line}
			prev, ok := byKey[k]
			if !ok {
				prev = &f
				byKey[k] = prev
				order = append(order, k)
			}
			if l.test != "" && !slices.Contains(prev.Tests, l.test) {
				prev.Tests = append(prev.Tests, l.test)
			}
		}
		for _, t := range p.failed {
			// A test fails when one of its subtests does.
			if !slices.ContainsFunc(slices.Collect(maps.Keys(explained)), func(e string) bool {
				return e == t || strings.HasPrefix(e, t+"/")
			}) {
				res.OtherFailures++
			}
		}
	}

	// An error's candidates come from its test binary, which links the
	// tests' imports, and they can be outside the scanned build.
	var tested []string
	for _, k := range order {
		if f := byKey[k]; f.tests && !slices.Contains(tested, f.Package) {
			tested = append(tested, f.Package)
		}
	}
	if len(tested) > 0 {
		listing, err := goList(dir, a.s.env, tested, a.s.buildFlags, true)
		if err != nil {
			return err
		}
		a.testBinaries = testBinaries(listing, tested)
	}
	for _, k := range order {
		if f := byKey[k]; f.tests {
			a.candidates(f, f.Package)
		}
	}

	// A test may cause an error itself, so the uses in the tested
	// package's test files can explain one. A scan with tests has them
	// among its uses already.
	var testPkgs []string
	for _, k := range order {
		if f := byKey[k]; f.Kind == failureError && !a.explained(f) && !r.Inputs.IncludeTests && !slices.Contains(testPkgs, f.Package) {
			if _, ok := a.byPath[f.Package]; ok {
				testPkgs = append(testPkgs, f.Package)
			}
		}
	}
	if len(testPkgs) > 0 {
		cfg := a.s.cfg
		cfg.IncludeTests = true
		src, err := sourceUses(dir, a.s.env, testPkgs, a.s.buildFlags, cfg, &reach.Graph{}, nil, nil)
		if err != nil {
			return err
		}
		// Only a test binary runs a test file, so the programs' settings
		// hold for its uses.
		var programs []analyzer.Outcome
		for _, alt := range src.alts {
			programs = append(programs, alt.Programs)
		}
		src.add(programs)
		for _, u := range src.uses {
			if strings.HasSuffix(u.File, "_test.go") {
				u.File = relPath(a.s.root, u.File)
				a.testUses = append(a.testUses, u)
			}
		}
	}

	res.Failures = []runFailure{}
	for _, k := range order {
		f := byKey[k]
		a.judge(f)
		res.Failures = append(res.Failures, *f)
	}

	for i := range r.Uses {
		if u := &r.Uses[i]; u.Observed == nil {
			u.Observed = &policy.Observed{Result: a.cover[i]}
		}
	}
	return nil
}

// locate sets where f happened and what it matches. A panic's call site is
// the first frame outside the standard library, and the use there, called
// for the function in the frame inside it, is the match when it's the only
// one. An error, or a panic with no single use at its call site, has
// candidates instead: the uses of msgPkg, the package that the message
// names, or of the package of the frame inside the call site.
func (a *attributor) locate(f *runFailure, frames []frame, msgPkg, text string) {
	r := &a.s.report
	// A failure in a package the scan doesn't cover counts against no use,
	// unless its stack shows a call from the build.
	_, f.InBuild = a.byPath[f.Package]
	f.pkgs = []string{msgPkg}
	from := f.Package
	var matches []int
	if call := slices.IndexFunc(frames, func(fr frame) bool { return !a.standard(fr) }); call >= 0 {
		// A golang.org/x/crypto function that forwards to the standard
		// library isn't a use's caller: the call of it is the use.
		for call+1 < len(frames) {
			pkg, fn := funcPackage(frames[call].fn), frames[call].fn
			if !policy.Forwards(pkg, strings.TrimPrefix(strings.ReplaceAll(fn, "%2e", "."), pkg+"."), a.s.cfg.Deps) {
				break
			}
			call++
		}
		fr := frames[call]
		path, p, known := a.framePackage(fr.fn)
		from = p.ImportPath
		f.File, f.Line = a.reportFile(path, p, fr.file), fr.line
		f.InBuild = known && (!strings.HasSuffix(fr.file, "_test.go") || r.Inputs.IncludeTests)
		if !f.InBuild {
			return
		}
		inner := ""
		if inside := frames[:call]; len(inside) > 0 {
			inner = inside[len(inside)-1].fn
			f.pkgs = append(f.pkgs, funcPackage(inner))
		}
		cols := map[int]bool{}
		for i, u := range r.Uses {
			if u.File == f.File && u.Line == f.Line && frameName(u.Function) == strings.ReplaceAll(inner, "%2e", ".") {
				matches = append(matches, i)
				cols[u.Column] = true
			}
		}
		// A stack has no column, so two calls of the function on the line
		// are both candidates. One call can have more than one rule's use.
		if len(cols) == 1 {
			for _, i := range matches {
				u := &r.Uses[i]
				if u.Observed == nil {
					u.Observed = &policy.Observed{Result: policy.ObservedFailed, Message: f.Message}
					u.Evidence = append(u.Evidence, policy.EvidenceObserved)
				}
				ref := refOf(*u)
				f.Uses = append(f.Uses, ref)
			}
			f.Use = &f.Uses[0]
			return
		}
	} else if m := testLogLine.FindStringSubmatch(text); m != nil && f.Kind == failureError {
		if p, ok := a.byPath[f.Package]; ok {
			f.File = a.reportFile(f.Package, p, filepath.Join(p.Dir, m[1]))
		} else {
			f.File = m[1]
		}
		f.Line, _ = strconv.Atoi(m[2])
	}
	if len(matches) > 1 {
		for _, i := range matches {
			f.Candidates = append(f.Candidates, refOf(r.Uses[i]))
		}
		return
	}
	_, expected := policy.ExpectedRejection(moduleVersion(r.Module), f.Message)
	for _, fn := range expected {
		f.pkgs = append(f.pkgs, funcPackage(fn))
	}
	// An error comes from the tested package's test binary, whose graph
	// attribute loads before it finds the candidates.
	if f.Kind == failureError && from == f.Package && f.InBuild {
		f.tests = true
		return
	}
	a.candidates(f, from)
}

// candidates sets f's candidates: the related uses in from or its
// dependencies, or for an error, in the tested package's test binary.
// A use the coverage shows didn't run can't have failed, and a test file's
// use counts only in its own package's test binary.
func (a *attributor) candidates(f *runFailure, from string) {
	for i, u := range a.s.report.Uses {
		test := strings.HasSuffix(u.File, "_test.go")
		if a.cover[i] == policy.ObservedNotReached || !a.related(u, f.pkgs) || test && (!f.tests || a.testedPackage(u) != from) {
			continue
		}
		if a.dependsOn(from, a.testedPackage(u), f.tests) {
			f.Candidates = append(f.Candidates, refOf(u))
		}
	}
}

// expectedBy reports whether c is a use of a function that can cause the
// rejection of f that the Security Policy allows.
func (a *attributor) expectedBy(f *runFailure, c useRef) bool {
	_, fns := policy.ExpectedRejection(moduleVersion(a.s.report.Module), f.Message)
	return slices.Contains(fns, a.use(c).Function)
}

// explained reports whether a failure without a use at its call site is
// explained: a candidate isn't approved, or can cause a rejection the
// Security Policy allows.
func (a *attributor) explained(f *runFailure) bool {
	return slices.ContainsFunc(f.Candidates, func(c useRef) bool { return c.Class != policy.ClassApproved || a.expectedBy(f, c) })
}

// judge sets the rules that explain f and the run checks it fails.
func (a *attributor) judge(f *runFailure) {
	rules, _ := policy.ExpectedRejection(moduleVersion(a.s.report.Module), f.Message)
	matched := f.Candidates
	if f.Use != nil {
		matched = f.Uses
	}
	if slices.ContainsFunc(matched, func(c useRef) bool { return a.expectedBy(f, c) }) {
		f.Expected = rules
	}
	switch {
	case !f.InBuild:
	case f.Use != nil:
		if !slices.ContainsFunc(f.Uses, func(c useRef) bool { return c.Class != policy.ClassApproved }) && f.Expected == nil {
			f.Findings = append(f.Findings, policy.RuleObservedApproved)
		}
	case a.explained(f):
	case f.Kind == failureError && slices.ContainsFunc(a.testUses, func(u policy.Use) bool {
		return a.testedPackage(u) == f.Package && a.related(u, f.pkgs)
	}):
		f.InBuild = false
	default:
		f.Findings = append(f.Findings, policy.RuleObservedUnexplained)
	}
}

// testBinaries returns, for each of the tested packages with a test
// binary in listing, from go list -deps -test, the paths of the packages
// the binary links. A test variant's ID, such as "p [q.test]", names the
// binary it's built for, so each binary's graph stays its own.
func testBinaries(listing []listedPackage, tested []string) map[string]map[string]bool {
	byID := map[string]listedPackage{}
	for _, p := range listing {
		byID[p.ImportPath] = p
	}
	out := map[string]map[string]bool{}
	for _, pkg := range tested {
		main := pkg + ".test"
		if _, ok := byID[main]; !ok {
			continue
		}
		linked := map[string]bool{}
		for _, id := range linkedIDs(byID, main) {
			path, _, _ := strings.Cut(id, " ")
			linked[path] = true
		}
		out[pkg] = linked
	}
	return out
}

// testedPackage returns the package that go test reports u's failures
// under: the package under test for a use in an external test package,
// whose path ends in _test, and otherwise u's own. A package in the build
// whose path ends in _test is its own: external test packages aren't in
// the build.
func (a *attributor) testedPackage(u policy.Use) string {
	if _, ok := a.byPath[u.Package]; ok || !strings.HasSuffix(u.File, "_test.go") {
		return u.Package
	}
	return strings.TrimSuffix(u.Package, "_test")
}

// framePackage returns the package of fn, a stack frame's function, and
// its listing, trying the package under test for an external test
// package's frame. ok is false when neither is in the scanned build.
func (a *attributor) framePackage(fn string) (path string, p listedPackage, ok bool) {
	path = funcPackage(fn)
	if p, ok = a.byPath[path]; ok {
		return path, p, true
	}
	if under, ext := strings.CutSuffix(path, "_test"); ext {
		if p, ok = a.byPath[under]; ok {
			return path, p, true
		}
	}
	return path, listedPackage{ImportPath: path}, false
}

// use returns the report's use that ref points at.
func (a *attributor) use(ref useRef) *policy.Use {
	r := &a.s.report
	i := slices.IndexFunc(r.Uses, func(u policy.Use) bool { return refOf(u) == ref })
	return &r.Uses[i]
}

// related reports whether u could fail with a message from one of pkgs:
// it calls one of the package's functions, or an argument names the
// package's algorithm, as "crypto.SHA1" names crypto/sha1's.
func (a *attributor) related(u policy.Use, pkgs []string) bool {
	return slices.ContainsFunc(pkgs, func(pkg string) bool {
		return pkg != "" && (funcPackage(u.Function) == pkg || strings.Contains(strings.ToLower(u.Argument), path.Base(pkg)))
	})
}

// dependsOn reports whether package from, or a package it imports, is
// pkg. With tests, the graph is from's test binary's, when go list gave
// one. A package outside the scanned build could import anything.
func (a *attributor) dependsOn(from, pkg string, tests bool) bool {
	if _, ok := a.byPath[from]; !ok {
		return true
	}
	if linked, ok := a.testBinaries[from]; tests && ok {
		return linked[pkg]
	}
	deps, ok := a.closures[from]
	if !ok {
		deps = map[string]bool{}
		for _, id := range linkedIDs(a.byPath, from) {
			deps[id] = true
		}
		a.closures[from] = deps
	}
	return deps[pkg]
}

// standard reports whether fr is in the standard library: by its package
// in the build, else by its file, under GOROOT or not, else, for a
// -trimpath file, by a first path element without a dot.
func (a *attributor) standard(fr frame) bool {
	if _, p, ok := a.framePackage(fr.fn); ok {
		return p.Standard
	}
	if filepath.IsAbs(fr.file) {
		return a.goroot != "" && strings.HasPrefix(fr.file, a.goroot+string(filepath.Separator))
	}
	first, _, _ := strings.Cut(funcPackage(fr.fn), "/")
	return !strings.Contains(first, ".")
}

// reportFile names file, of package p at path, as the report names a use's
// file: relative to the scanned directory for a scanned package, or for
// another of the owner's packages inside it, and otherwise within its Go
// module, as path@version/file, or path/file for a
// main module. A -trimpath stack names a file within its module already.
func (a *attributor) reportFile(path string, p listedPackage, file string) string {
	m := p.Module
	if m == nil {
		return relPath(a.s.root, file)
	}
	if !filepath.IsAbs(file) {
		rel, ok := strings.CutPrefix(file, strings.TrimSuffix(m.Path+"@"+m.Version, "@")+"/")
		if !ok || m.Dir == "" {
			return file
		}
		file = filepath.Join(m.Dir, filepath.FromSlash(rel))
	}
	if a.scanned[path] || a.scanned[strings.TrimSuffix(path, "_test")] {
		return relPath(a.s.root, file)
	}
	if a.s.owned[path] {
		if rel := relPath(a.s.root, file); rel != file {
			return rel
		}
	}
	rel, err := filepath.Rel(m.Dir, file)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return file
	}
	return strings.TrimSuffix(m.Path+"@"+m.Version, "@") + "/" + filepath.ToSlash(rel)
}

func refOf(u policy.Use) useRef {
	return useRef{File: u.File, Line: u.Line, Column: u.Column, Rule: u.Rule, Class: u.Class}
}

// coverBlock is a block of a coverage profile: from line.column to
// line.column, inclusive, and how many times it ran.
type coverBlock struct {
	startLine, startCol, endLine, endCol, count int
}

// readProfile reads a coverage profile's blocks, by the report's name of
// each file. A file of a package outside the scanned build is skipped,
// because no use is in it.
func (a *attributor) readProfile(profile []byte) (map[string][]coverBlock, error) {
	blocks := map[string][]coverBlock{}
	for i, line := range strings.Split(string(profile), "\n") {
		if line == "" || i == 0 && strings.HasPrefix(line, "mode: ") {
			continue
		}
		// Each line is name.go:line.column,line.column statements count.
		var b coverBlock
		var stmts int
		name, pos, ok := strings.CutLast(line, ":")
		if !ok {
			return nil, fmt.Errorf("coverage profile line %d: %q isn't a block", i+1, line)
		}
		if _, err := fmt.Sscanf(pos, "%d.%d,%d.%d %d %d", &b.startLine, &b.startCol, &b.endLine, &b.endCol, &stmts, &b.count); err != nil {
			return nil, fmt.Errorf("coverage profile line %d: %w", i+1, err)
		}
		p, ok := a.byPath[path.Dir(name)]
		if !ok {
			continue
		}
		file := a.reportFile(p.ImportPath, p, filepath.Join(p.Dir, path.Base(name)))
		blocks[file] = append(blocks[file], b)
	}
	return blocks, nil
}

// coverResult returns the result of a use at line and col in a file with
// blocks: reached if a block that holds it ran, not reached if one didn't
// and the profile is reliable, and otherwise unknown.
func coverResult(blocks []coverBlock, line, col int, reliable bool) string {
	in := false
	for _, b := range blocks {
		if cmp.Compare(line, b.startLine)*2+cmp.Compare(col, b.startCol) < 0 || cmp.Compare(line, b.endLine)*2+cmp.Compare(col, b.endCol) > 0 {
			continue
		}
		if b.count > 0 {
			return policy.ObservedReached
		}
		in = true
	}
	if in && reliable {
		return policy.ObservedNotReached
	}
	return policy.ObservedUnknown
}

// summarizeObserved counts each class's uses by their result in the run.
// Every class is listed.
func summarizeObserved(uses []policy.Use) []observedCount {
	out := make([]observedCount, len(policy.Classes))
	for i, c := range policy.Classes {
		out[i].Class = c
		for _, u := range uses {
			if u.Class != c || u.Observed == nil {
				continue
			}
			switch u.Observed.Result {
			case policy.ObservedFailed:
				out[i].Failed++
			case policy.ObservedReached:
				out[i].Reached++
			case policy.ObservedNotReached:
				out[i].NotReached++
			default:
				out[i].Unknown++
			}
		}
	}
	return out
}

// runNotes are what a run can't show, for the report's notes.
func runNotes(r scanReport) []string {
	notes := []string{
		"fips140=only rejects some operations with an error, which has no stack, so fipsy can't tell which use failed: it lists candidates, and only a panic's call site gives a use observed evidence.",
		"A run underapproximates: it shows only what its tests execute, a panic ends its test binary, and code can swallow an error.",
	}
	if !r.Run.Verified {
		notes = append(notes, "The run was read from a saved go test -json stream, which doesn't record its environment, so fipsy assumes it ran under GODEBUG=fips140=only. A run without it has no fips140=only failures.")
	}
	if r.Run.Coverprofile == "" {
		notes = append(notes, "No coverage profile was given, so a use is failed or unknown.")
	} else if slices.ContainsFunc(r.Run.Packages, func(p runPackage) bool { return p.Result == runPanic || p.Result == runBuildFail }) {
		notes = append(notes, "A test binary that panicked or didn't build wrote no coverage. A use in a block that no binary counted is unknown, not not-reached, when it's in that binary's package, or in any package when the tests ran with -coverpkg.")
	}
	// A finding that ran without a failure is a hint, not a disagreement:
	// an error can be swallowed, and some rules differ from fips140=only.
	reached, only := map[string]int{}, map[string]string{}
	for _, u := range r.Uses {
		if u.Class == policy.ClassApproved || u.Class == policy.ClassUnassessed || u.Observed == nil || u.Observed.Result != policy.ObservedReached {
			continue
		}
		if rule, ok := policy.RuleByID(u.Rule); ok && rule.Only != "" {
			only[rule.ID] = rule.Only
			continue
		}
		reached[u.Rule]++
	}
	if len(reached) > 0 {
		var parts []string
		for _, id := range slices.Sorted(maps.Keys(reached)) {
			parts = append(parts, fmt.Sprintf("%s (%d)", id, reached[id]))
		}
		notes = append(notes, "Uses with findings that ran without a matched failure, which doesn't show they passed, since code can swallow an error: "+strings.Join(parts, ", ")+".")
	}
	for _, id := range slices.Sorted(maps.Keys(only)) {
		notes = append(notes, "Uses of "+id+" ran without a matched failure, which fips140=only can allow: "+only[id])
	}
	return notes
}

// runFails reports whether a run check fails.
func (r scanReport) runFails() bool {
	return r.Run != nil && slices.ContainsFunc(r.Run.Failures, func(f runFailure) bool { return len(f.Findings) > 0 })
}

// runText writes the run section of a text report.
func (r scanReport) runText(b *strings.Builder) {
	res := r.Run
	switch res.Mode {
	case "command":
		fmt.Fprintf(b, "Run (evidence: %s): %s, with GODEBUG=%s, on %s/%s\n", policy.EvidenceObserved, strings.Join(res.Command, " "), res.GODEBUG, res.GOOS, res.GOARCH)
	default:
		fmt.Fprintf(b, "Run (evidence: %s): read from %s, GODEBUG=fips140=only assumed, not verified\n", policy.EvidenceObserved, res.From)
	}
	fmt.Fprintf(b, "  Stream sha256:%s", res.StreamSHA256)
	if res.Coverprofile != "" {
		fmt.Fprintf(b, ", coverage %s sha256:%s", res.Coverprofile, res.CoverprofileSHA256)
	}
	b.WriteString("\n")
	results := map[string][]string{}
	for _, p := range res.Packages {
		results[p.Result] = append(results[p.Result], p.Package)
	}
	var parts []string
	for _, k := range []string{runPass, runFail, runPanic, runBuildFail, runSkip} {
		if n := len(results[k]); n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, k))
		}
	}
	fmt.Fprintf(b, "  Packages: %s\n", strings.Join(parts, ", "))
	for _, k := range []string{runPanic, runBuildFail} {
		for _, p := range results[k] {
			fmt.Fprintf(b, "    %s: %s, so its later tests and its coverage are missing\n", p, k)
		}
	}
	b.WriteString("  Uses by class and result in the run:\n")
	for _, c := range r.ObservedSummary {
		if c.Failed+c.Reached+c.NotReached+c.Unknown > 0 {
			fmt.Fprintf(b, "    %s: %d failed, %d reached, %d not reached, %d unknown\n", c.Class, c.Failed, c.Reached, c.NotReached, c.Unknown)
		}
	}
	if len(res.Failures) == 0 {
		b.WriteString("  No fips140=only failures.\n")
	}
	for _, f := range res.Failures {
		at := "no location"
		if f.File != "" {
			at = fmt.Sprintf("%s:%d", f.File, f.Line)
		}
		level := ""
		if len(f.Findings) > 0 {
			level = "FAIL " + strings.Join(f.Findings, ", ") + ": "
		}
		fmt.Fprintf(b, "  %s%s in %s at %s, %s: %s\n", level, f.Kind, f.Package, at, cmp.Or(strings.Join(f.Tests, ", "), "no test"), f.Message)
		switch {
		case !f.InBuild:
			b.WriteString("    In test code or outside the scanned build, so it counts against no use.\n")
		case f.Use != nil:
			fmt.Fprintf(b, "    Use: %s:%d:%d %s (%s)\n", f.Use.File, f.Use.Line, f.Use.Column, f.Use.Rule, f.Use.Class)
		default:
			fmt.Fprintf(b, "    %s\n", candidatesText(f.Candidates))
		}
		if len(f.Expected) > 0 {
			fmt.Fprintf(b, "    Expected: fips140=only rejects this even where the Security Policy allows it (%s).\n", strings.Join(f.Expected, ", "))
		}
	}
	if res.OtherFailures > 0 {
		fmt.Fprintf(b, "  %s failed without a fips140=only message, which fipsy can't attribute.\n", count(res.OtherFailures, "test"))
	}
}

// candidatesText lists up to five candidates, with the number of others.
func candidatesText(cs []useRef) string {
	if len(cs) == 0 {
		return "Candidates: none."
	}
	var parts []string
	for _, c := range cs[:min(len(cs), 5)] {
		parts = append(parts, fmt.Sprintf("%s:%d:%d %s (%s)", c.File, c.Line, c.Column, c.Rule, c.Class))
	}
	s := "Candidates: " + strings.Join(parts, ", ")
	if n := len(cs) - 5; n > 0 {
		s += fmt.Sprintf(", and %d more in the JSON report", n)
	}
	return s + "."
}

// runMarkdown writes the run section of a Markdown report.
func (r scanReport) runMarkdown(b *strings.Builder) {
	res := r.Run
	b.WriteString("### Run under fips140=only\n\n")
	switch res.Mode {
	case "command":
		fmt.Fprintf(b, "fipsy ran %s with %s on %s. Evidence: %s.\n\n", mdCode(strings.Join(res.Command, " ")), mdCode("GODEBUG="+res.GODEBUG), mdCode(res.GOOS+"/"+res.GOARCH), policy.EvidenceObserved)
	default:
		fmt.Fprintf(b, "fipsy read a saved run from %s. **The stream doesn't record its environment, so GODEBUG=fips140=only is assumed, not verified.** Evidence: %s.\n\n", mdCode(res.From), policy.EvidenceObserved)
	}
	var rows [][]string
	for _, p := range res.Packages {
		note := ""
		if p.Result == runPanic || p.Result == runBuildFail {
			note = "Its later tests and its coverage are missing."
		}
		rows = append(rows, []string{mdCode(p.Package), md(p.Result), note})
	}
	mdTable(b, []string{"Package", "Result", "Note"}, rows)
	rows = nil
	for _, c := range r.ObservedSummary {
		rows = append(rows, []string{mdCode(c.Class), strconv.Itoa(c.Failed), strconv.Itoa(c.Reached), strconv.Itoa(c.NotReached), strconv.Itoa(c.Unknown)})
	}
	b.WriteString("Uses by class and what the run showed of them. A failed use is a panic's call site. A reached use ran, and no failure matched it, which doesn't show it passed: an error has no stack, so it matches no use.\n\n")
	mdTable(b, []string{"Class", "Failed", "Reached", "Not reached", "Unknown"}, rows)
	if len(res.Failures) == 0 {
		b.WriteString("No fips140=only failures.\n\n")
	} else {
		rows = nil
		for _, f := range res.Failures {
			at := "none"
			if f.File != "" {
				at = mdCode(fmt.Sprintf("%s:%d", f.File, f.Line))
			}
			var match string
			switch {
			case !f.InBuild:
				match = "In test code or outside the scanned build."
			case f.Use != nil:
				match = mdCode(fmt.Sprintf("%s:%d:%d", f.Use.File, f.Use.Line, f.Use.Column)) + " " + mdCode(f.Use.Rule) + " (" + md(f.Use.Class) + ")"
			default:
				match = md(candidatesText(f.Candidates))
			}
			if len(f.Expected) > 0 {
				match += " Expected: fips140=only rejects this even where the Security Policy allows it (" + md(strings.Join(f.Expected, ", ")) + ")."
			}
			findings := "none"
			if len(f.Findings) > 0 {
				findings = "**fail** " + mdCode(strings.Join(f.Findings, ", "))
			}
			rows = append(rows, []string{md(f.Kind), mdCode(f.Package), md(strings.Join(f.Tests, ", ")), at, md(f.Message), match, findings})
		}
		mdTable(b, []string{"Kind", "Package", "Tests", "At", "Message", "Use or candidates", "Run check"}, rows)
	}
	if res.OtherFailures > 0 {
		fmt.Fprintf(b, "%s failed without a fips140=only message, which fipsy can't attribute.\n\n", count(res.OtherFailures, "test"))
	}
}
