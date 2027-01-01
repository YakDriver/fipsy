// Command fipsy gathers evidence about how a Go program uses cryptography and
// compares it with a FIPS 140-3 policy.
package main

import (
	"cmp"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"

	"github.com/YakDriver/fipsy/internal/policy"
)

const usage = `fipsy gathers evidence about how a Go program uses cryptography and compares
it with a FIPS 140-3 policy.

Usage:
  fipsy binary [flags] <file>    Check a built program's build settings.
  fipsy scan [flags] [packages]  Check declared build settings and crypto uses in source.
  fipsy run [flags] [packages] -- go test -json [flags] [packages]
                                 Scan, and run tests under GODEBUG=fips140=only to see
                                 which uses fail. --from reads a saved go test -json run.
  fipsy rules [flags]            List the rules, with their module versions and sources.
  fipsy explain [flags] <rule>   Explain one rule: its checks, how to fix, and how to waive.
  fipsy version [flags]          Show fipsy's version.
  fipsy help                     Show this help.

Common flags:
  --format fmt    Output format: json or text, with json the default but for
                  explain, and for binary, scan, and run, markdown: an audit summary

Exit codes: 0 clean, 1 findings, 2 error.

Run "fipsy <command> -h" for command flags.
`

// errFindings means a command found something that fails the policy. The
// command has already reported it, so main exits 1 without printing more.
var errFindings = errors.New("findings")

// errUsage means the command line was wrong.
var errUsage = errors.New("usage error")

func main() {
	os.Exit(exitCode(run(os.Args[1:], os.Stdout, os.Stderr), os.Stderr))
}

// exitCode maps run's result to the exit codes in the design: 0 clean,
// 1 findings, 2 error. It prints errors other than errFindings to stderr.
//
// A write to a closed pipe on stdout or stderr ends the process with SIGPIPE
// before this runs. That's Go's default and what other Unix tools do, so
// "fipsy ... | head" stops quietly instead of reporting a broken pipe.
func exitCode(err error, stderr io.Writer) int {
	switch {
	case err == nil:
		return 0
	case errors.Is(err, errFindings):
		return 1
	}
	// The exit code reports the failure even if stderr can't take the message,
	// and there's nowhere left to report a failed write.
	_, _ = fmt.Fprintln(stderr, "fipsy:", err)
	return 2
}

func run(args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		return usageError(stderr, "no command")
	}
	switch args[0] {
	case "binary":
		return cmdBinary(args[1:], stdout, stderr)
	case "scan":
		return cmdScan(args[1:], stdout, stderr)
	case "run":
		return cmdRun(args[1:], stdout, stderr)
	case "rules":
		return cmdRules(args[1:], stdout, stderr)
	case "explain":
		return cmdExplain(args[1:], stdout, stderr)
	case "version":
		return cmdVersion(args[1:], stdout, stderr)
	case "help", "-h", "--help":
		_, err := fmt.Fprint(stdout, usage)
		return err
	}
	return usageError(stderr, fmt.Sprintf("unknown command %q", args[0]))
}

// usageError writes the usage to stderr and returns an errUsage with msg. A
// failed write is joined to the returned error.
func usageError(stderr io.Writer, msg string) error {
	err := fmt.Errorf("%w: %s", errUsage, msg)
	if _, werr := fmt.Fprint(stderr, usage); werr != nil {
		return errors.Join(err, werr)
	}
	return err
}

// parse parses a command's flags, writing flag messages to stderr. It reports
// help for -h, which the caller treats as success, and wraps other errors in
// errUsage. flag ignores errors writing its messages, so parse records them
// and returns them too.
func parse(fs *flag.FlagSet, args []string, stderr io.Writer) (help bool, err error) {
	w := &recordingWriter{w: stderr}
	fs.SetOutput(w)
	err = fs.Parse(args)
	switch {
	case errors.Is(err, flag.ErrHelp):
		help, err = true, nil
	case err != nil:
		err = fmt.Errorf("%w: %w", errUsage, err)
	}
	return help, errors.Join(err, w.err)
}

// recordingWriter keeps the first error from w.
type recordingWriter struct {
	w   io.Writer
	err error
}

func (r *recordingWriter) Write(p []byte) (int, error) {
	n, err := r.w.Write(p)
	if err != nil && r.err == nil {
		r.err = err
	}
	return n, err
}

// format is an output format.
type format string

const (
	formatJSON     format = "json"
	formatText     format = "text"
	formatMarkdown format = "markdown"
	formatSARIF    format = "sarif"
)

// formatFlag is the --format flag. Set rejects a format the command doesn't
// write, so a bad format fails before the command does any work.
type formatFlag struct {
	f       *format
	allowed []format
}

func (v formatFlag) String() string {
	if v.f == nil {
		return ""
	}
	return string(*v.f)
}

func (v formatFlag) Set(s string) error {
	if !slices.Contains(v.allowed, format(s)) {
		return fmt.Errorf("unknown format %q: want %s", s, formatList(v.allowed))
	}
	*v.f = format(s)
	return nil
}

func formatList(fs []format) string {
	s := make([]string, len(fs))
	for i, f := range fs {
		s[i] = string(f)
	}
	return strings.Join(s, ", ")
}

// addFormat registers --format on fs with JSON as the default. JSON and
// text are always allowed, and more lists the command's other formats.
func addFormat(fs *flag.FlagSet, more ...format) *format {
	f := formatJSON
	allowed := append([]format{formatJSON, formatText}, more...)
	fs.Var(formatFlag{f: &f, allowed: allowed}, "format", "output format: "+formatList(allowed))
	return &f
}

// emit writes v as indented JSON, or calls text or markdown for those
// formats. markdown is nil for a command without one, which addFormat
// doesn't allow.
func emit(w io.Writer, f format, v any, text, markdown func(io.Writer) error) error {
	switch f {
	case formatText:
		return text(w)
	case formatMarkdown:
		return markdown(w)
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// reportSchema is the version of the JSON report format. It changes when a
// field is removed or its meaning changes. 2 gives a guarded use in the
// scanned packages a reach state and a path, and counts it as guarded.
const reportSchema = 2

// scopeItem is something a report's checks cover or don't, and why.
type scopeItem struct {
	Item   string `json:"item"`
	Reason string `json:"reason"`
}

// buildLimits are what build settings can't show, for every report.
var buildLimits = []scopeItem{
	{Item: "Runtime GODEBUG", Reason: "A GODEBUG=fips140=off in the program's environment turns FIPS 140-3 mode off, and fips140ems=0 there, or set with os.Setenv, lets TLS 1.2 skip Extended Master Secret in FIPS 140-3 mode. Build info doesn't show either, and fipsy doesn't look for os.Setenv."},
	{Item: "Operating system versions and hardware", Reason: "fipsy checks GOOS and GOARCH only. The Security Policy also lists operating system versions and hardware."},
}

// writeScope writes what a report covers and doesn't, one item a line.
func writeScope(b *strings.Builder, in, out []scopeItem) {
	for _, s := range in {
		fmt.Fprintf(b, "  In: %s. %s\n", s.Item, s.Reason)
	}
	for _, s := range out {
		fmt.Fprintf(b, "  Out: %s. %s\n", s.Item, s.Reason)
	}
}

// criteria are the rules a report applied: the build checks, and the rules
// for uses in source or for linked functions.
type criteria struct {
	Build  []policy.BuildRule `json:"build"`
	Uses   []policy.Rule      `json:"uses,omitempty"`
	Linked []policy.Rule      `json:"linked,omitempty"`
	// Run are fipsy run's checks.
	Run []policy.BuildRule `json:"run,omitempty"`
}

// text lists the criteria by ID. Their checks and sources are in the JSON
// report.
func (c criteria) text(b *strings.Builder, module string) {
	target := "an unknown module"
	if module != "" {
		target = "module " + module
	}
	fmt.Fprintf(b, "Criteria for %s, with sources in the JSON report:\n", target)
	ids := func(n int, id func(int) string) string {
		s := make([]string, n)
		for i := range n {
			s[i] = id(i)
		}
		return strings.Join(s, ", ")
	}
	fmt.Fprintf(b, "  %s: %s\n", count(len(c.Build), "build check"), ids(len(c.Build), func(i int) string { return c.Build[i].ID }))
	if len(c.Uses) > 0 {
		fmt.Fprintf(b, "  %s: %s\n", count(len(c.Uses), "source rule"), ids(len(c.Uses), func(i int) string { return c.Uses[i].ID }))
	}
	if len(c.Linked) > 0 {
		fmt.Fprintf(b, "  %s: %s\n", count(len(c.Linked), "linked rule"), ids(len(c.Linked), func(i int) string { return c.Linked[i].ID }))
	}
	if len(c.Run) > 0 {
		fmt.Fprintf(b, "  %s: %s\n", count(len(c.Run), "run check"), ids(len(c.Run), func(i int) string { return c.Run[i].ID }))
	}
}

// fipsyInfo identifies the fipsy that produced a report, so a saved report
// can be traced and rerun. Everything comes from the binary's build info.
type fipsyInfo struct {
	// Version is the main module's version: a release such as v1.2.3 from
	// go install, a pseudo-version from go build in a checkout, or (devel).
	Version string `json:"version"`
	// Go is the Go version fipsy was built with.
	Go string `json:"go"`
	// PolicyChecked is when fipsy's module and rule data were last compared
	// with their sources.
	PolicyChecked string `json:"policy_checked"`
	// Revision, Time, and Modified are the commit fipsy was built from, its
	// time, and whether the tree had uncommitted changes. The go command
	// records them when it builds in a checkout with VCS stamping on.
	Revision string `json:"vcs_revision,omitempty"`
	Time     string `json:"vcs_time,omitempty"`
	Modified *bool  `json:"vcs_modified,omitempty"`
}

// thisFipsy describes the running fipsy.
func thisFipsy() fipsyInfo {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		info = nil
	}
	return fipsyFrom(info)
}

// fipsyFrom describes the fipsy that info, which may be nil, belongs to.
func fipsyFrom(info *debug.BuildInfo) fipsyInfo {
	f := fipsyInfo{Version: "(devel)", Go: runtime.Version(), PolicyChecked: policy.LastChecked}
	if info == nil {
		return f
	}
	f.Version = cmp.Or(info.Main.Version, f.Version)
	for _, s := range info.Settings {
		switch s.Key {
		case "vcs.revision":
			f.Revision = s.Value
		case "vcs.time":
			f.Time = s.Value
		case "vcs.modified":
			f.Modified = new(s.Value == "true")
		}
	}
	return f
}

// String is the one-line form that starts each text report.
func (f fipsyInfo) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, "fipsy %s %s, policy data checked %s", f.Version, f.Go, f.PolicyChecked)
	if f.Revision != "" {
		fmt.Fprintf(&b, ", revision %s", f.Revision)
		if f.Time != "" {
			fmt.Fprintf(&b, " at %s", f.Time)
		}
		if f.Modified != nil && *f.Modified {
			b.WriteString(", modified")
		}
	}
	return b.String()
}

func cmdVersion(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("version", flag.ContinueOnError)
	f := addFormat(fs)
	if help, err := parse(fs, args, stderr); help || err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("%w: version takes no arguments", errUsage)
	}

	v := thisFipsy()
	return emit(stdout, *f, v, func(w io.Writer) error {
		_, err := fmt.Fprintln(w, v)
		return err
	}, nil)
}

// rulesReport is the output of fipsy rules.
type rulesReport struct {
	Schema int `json:"schema"`
	// Module is the module version the rules are for, or empty for every
	// version.
	Module string `json:"module"`
	criteria
}

func cmdRules(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("rules", flag.ContinueOnError)
	f := addFormat(fs)
	module := fs.String("module", "", "list the rules for module `version`, such as v1.26.0 (default: every version)")
	if help, err := parse(fs, args, stderr); help || err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("%w: rules takes no arguments", errUsage)
	}

	r := rulesReport{Schema: reportSchema, Module: *module}
	switch *module {
	case "":
		r.Build = policy.AllBuildRules()
		// c-crypto is for C symbols in a binary, so it's only linked.
		r.Uses = slices.DeleteFunc(policy.Rules(), func(x policy.Rule) bool { return x.ID == "c-crypto" })
	default:
		m, ok := policy.ModuleByVersion(*module)
		if !ok {
			return fmt.Errorf("%w: --module %q isn't a module version fipsy knows: %s", errUsage, *module, strings.Join(policy.ModuleVersions(), ", "))
		}
		r.Build, r.Uses = policy.BuildRules(&m), policy.SourceRules(*module)
	}
	r.Linked, r.Run = policy.LinkedRules(), slices.Clone(policy.RunRules)
	return emit(stdout, *f, r, r.text, nil)
}

func (r rulesReport) text(w io.Writer) error {
	var b strings.Builder
	if r.Module != "" {
		fmt.Fprintf(&b, "Rules for module %s.\n", r.Module)
	}
	b.WriteString("Build checks (evidence: declared):\n")
	for _, c := range r.Build {
		fmt.Fprintf(&b, "  %s (%s): %s\n    Source: %s\n", c.ID, c.Level, c.Check, c.Source)
	}
	b.WriteString("Source rules (evidence: referenced):\n")
	for _, u := range r.Uses {
		fmt.Fprintf(&b, "  %s (%s, %s): %s\n    Source: %s\n", u.ID, u.Class, strings.Join(u.Modules, " "), u.Reason, u.Source)
		if len(u.Functions) > 0 {
			fmt.Fprintf(&b, "    Functions: %s %s\n", u.Package, strings.Join(u.Functions, ", "))
		}
		for _, e := range u.Exempt {
			fmt.Fprintf(&b, "    Exempt: %s: %s\n      Source: %s\n", e.Type, e.Reason, e.Source)
		}
	}
	// Linked rules are source rules but c-crypto, which only a binary has.
	var ids []string
	b.WriteString("Linked rules (evidence: linked):\n")
	for _, l := range r.Linked {
		if slices.ContainsFunc(r.Uses, func(u policy.Rule) bool { return u.ID == l.ID }) {
			ids = append(ids, l.ID)
			continue
		}
		fmt.Fprintf(&b, "  %s (%s, %s): %s\n    Source: %s\n", l.ID, l.Class, strings.Join(l.Modules, " "), l.Reason, l.Source)
	}
	if len(ids) > 0 {
		fmt.Fprintf(&b, "  And the source rules %s.\n", strings.Join(ids, ", "))
	}
	fmt.Fprintf(&b, "Run checks (evidence: %s):\n", policy.EvidenceObserved)
	for _, c := range r.Run {
		fmt.Fprintf(&b, "  %s (%s): %s\n    Source: %s\n", c.ID, c.Level, c.Check, c.Source)
	}
	_, err := io.WriteString(w, b.String())
	return err
}
