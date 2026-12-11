// Command fipsy gathers evidence about how a Go program uses cryptography and
// compares it with a FIPS 140-3 policy.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"
	"runtime/debug"
)

const usage = `fipsy gathers evidence about how a Go program uses cryptography and compares
it with a FIPS 140-3 policy.

Usage:
  fipsy binary [flags] <file>    Check a built program's build settings.
  fipsy scan [flags] [packages]  Check declared build settings and crypto uses in source.
  fipsy version [flags]          Show fipsy's version.
  fipsy help                     Show this help.

Common flags:
  --format fmt    Output format: json (default) or text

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

// format is the --format flag. Set rejects unknown values, so a bad format
// fails before a command does any work.
type format string

const (
	formatJSON format = "json"
	formatText format = "text"
)

func (f *format) String() string { return string(*f) }

func (f *format) Set(s string) error {
	switch format(s) {
	case formatJSON, formatText:
		*f = format(s)
		return nil
	}
	return fmt.Errorf("unknown format %q: want json or text", s)
}

// addFormat registers --format on fs with JSON as the default.
func addFormat(fs *flag.FlagSet) *format {
	f := formatJSON
	fs.Var(&f, "format", "output format: json or text")
	return &f
}

// emit writes v as indented JSON, or calls text for --format text.
func emit(w io.Writer, f format, v any, text func(io.Writer) error) error {
	if f == formatText {
		return text(w)
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

type versionInfo struct {
	Version string `json:"version"`
	Go      string `json:"go"`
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

	v := versionInfo{Version: "(devel)", Go: runtime.Version()}
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" {
		v.Version = info.Main.Version
	}
	return emit(stdout, *f, v, func(w io.Writer) error {
		_, err := fmt.Fprintf(w, "fipsy %s %s\n", v.Version, v.Go)
		return err
	})
}
