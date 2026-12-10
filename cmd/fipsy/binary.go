package main

import (
	"debug/buildinfo"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/YakDriver/fipsy/internal/policy"
)

// binaryReport is the output of fipsy binary.
type binaryReport struct {
	File string `json:"file"`
	// Main is the main module path and version from build info.
	Main string `json:"main"`
	policy.Build
}

func cmdBinary(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("binary", flag.ContinueOnError)
	f := addFormat(fs)
	if help, err := parse(fs, args, stderr); help || err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return fmt.Errorf("%w: binary takes one file", errUsage)
	}

	file := fs.Arg(0)
	info, err := buildinfo.ReadFile(file)
	if err != nil {
		return fmt.Errorf("reading build info: %w", err)
	}
	r := binaryReport{
		File:  file,
		Main:  strings.TrimSpace(info.Main.Path + " " + info.Main.Version),
		Build: policy.CheckBuild(policy.SettingsFromBuildInfo(info)),
	}
	if err := emit(stdout, *f, r, func(w io.Writer) error { return r.text(w) }); err != nil {
		return err
	}
	if r.Failed() {
		return errFindings
	}
	return nil
}

func (r binaryReport) text(w io.Writer) error {
	s := r.Settings
	var b strings.Builder
	fmt.Fprintf(&b, "%s: %s\n", r.File, r.Main)
	fmt.Fprintf(&b, "  %s %s/%s, CGO_ENABLED=%s", s.GoVersion, s.GOOS, s.GOARCH, s.CGOEnabled)
	if s.Tags != "" {
		fmt.Fprintf(&b, ", -tags=%s", s.Tags)
	}
	if s.GOEXPERIMENT != "" {
		fmt.Fprintf(&b, ", GOEXPERIMENT=%s", s.GOEXPERIMENT)
	}
	fmt.Fprintf(&b, "\n  GOFIPS140=%s, DefaultGODEBUG=%s\n", orUnset(s.GOFIPS140), orUnset(s.DefaultGODEBUG))
	if m := r.Module; m != nil {
		fmt.Fprintf(&b, "  Module %s: CMVP %s (%s, sunset %s), CAVP %s\n",
			m.Version, m.CMVP, m.Status, m.Sunset, strings.Join(m.CAVP, ", "))
	}
	for _, f := range r.Findings {
		fmt.Fprintf(&b, "%s %s (%s): %s\n  Source: %s\n",
			strings.ToUpper(f.Level), f.Rule, strings.Join(f.Evidence, ", "), f.Message, f.Source)
	}
	if len(r.Findings) == 0 {
		b.WriteString("No findings.\n")
	}
	for _, n := range r.Notes {
		fmt.Fprintf(&b, "Note: %s\n", n)
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func orUnset(v string) string {
	if v == "" {
		return "(unset)"
	}
	return v
}
