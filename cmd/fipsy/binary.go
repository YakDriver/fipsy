package main

import (
	"bytes"
	"debug/buildinfo"
	"debug/elf"
	"debug/gosym"
	"debug/macho"
	"debug/pe"
	"errors"
	"flag"
	"fmt"
	"io"
	"runtime/debug"
	"slices"
	"strings"

	"github.com/YakDriver/fipsy/internal/policy"
)

// binaryReport is the output of fipsy binary.
type binaryReport struct {
	// Fipsy is the fipsy that wrote the report.
	Fipsy fipsyInfo `json:"fipsy"`
	File  string    `json:"file"`
	// Main is the main module path and version from build info.
	Main string `json:"main"`
	policy.Build
	// Linked lists packages with functions linked into the binary that
	// implement cryptography outside the module. They don't change the exit
	// code: linked isn't executed.
	Linked []policy.Linked `json:"linked"`
}

// linkedNotes explain what linked evidence can and can't show.
var linkedNotes = []string{
	"Linked functions are in the binary, but that doesn't mean they run. A function behind a runtime condition is still linked.",
	"crypto/tls and crypto/x509 link several of these for protocols and certificates that FIPS 140-3 mode rejects. A call graph (milestone 3) separates the program's own uses.",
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
	funcs, cSyms, err := symbols(file)
	if err != nil {
		return fmt.Errorf("reading symbols: %w", err)
	}
	r := binaryReport{
		Fipsy:  thisFipsy(),
		File:   file,
		Main:   strings.TrimSpace(info.Main.Path + " " + info.Main.Version),
		Build:  policy.CheckBuild(policy.SettingsFromBuildInfo(info)),
		Linked: policy.ClassifyLinked(funcs, cSyms, moduleVersions(info)),
	}
	r.Notes = append(r.Notes, linkedNotes...)
	if err := emit(stdout, *f, r, func(w io.Writer) error { return r.text(w) }); err != nil {
		return err
	}
	if r.Failed() {
		return errFindings
	}
	return nil
}

// moduleVersions maps the main module and each dependency to the version
// that was built. A replacement with the same path and a version uses that
// version. Any other replacement, such as a local directory or a fork, gets
// "=> path [version]", which isn't a version of the original module, so
// version thresholds treat it as unknown.
func moduleVersions(info *debug.BuildInfo) map[string]string {
	m := map[string]string{info.Main.Path: info.Main.Version}
	for _, d := range info.Deps {
		switch r := d.Replace; {
		case r == nil:
			m[d.Path] = d.Version
		case r.Path == d.Path && r.Version != "":
			m[d.Path] = r.Version
		default:
			m[d.Path] = strings.TrimSpace("=> " + r.Path + " " + r.Version)
		}
	}
	return m
}

func (r binaryReport) text(w io.Writer) error {
	s := r.Settings
	var b strings.Builder
	fmt.Fprintf(&b, "%s\n%s: %s\n", r.Fipsy, r.File, r.Main)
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
	if len(r.Linked) > 0 {
		b.WriteString("Linked outside the module (evidence: linked):\n")
	}
	// Consecutive packages of one non-standard module with the same reason,
	// such as a third-party crypto module, print as one line.
	for i := 0; i < len(r.Linked); {
		l := r.Linked[i]
		j, funcs := i, 0
		for ; j < len(r.Linked) && r.Linked[j].Module == l.Module && r.Linked[j].Reason == l.Reason; j++ {
			funcs += len(r.Linked[j].Functions)
		}
		switch {
		case l.Module == "std" || l.Module == "" || j-i == 1:
			j = i + 1
			fmt.Fprintf(&b, "  %s%s, %d functions: %s\n", l.Package, inModule(l.Module), len(l.Functions), l.Reason)
		default:
			fmt.Fprintf(&b, "  %s, %d packages, %d functions: %s\n", l.Module, j-i, funcs, l.Reason)
		}
		i = j
	}
	for _, n := range r.Notes {
		fmt.Fprintf(&b, "Note: %s\n", n)
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// inModule names a module after a package, except the standard library.
func inModule(mod string) string {
	if mod == "" || mod == "std" {
		return ""
	}
	return " (" + mod + ")"
}

func orUnset(v string) string {
	if v == "" {
		return "(unset)"
	}
	return v
}

// symbols returns the Go function names from a binary's pclntab and its C
// symbols: dynamic imports and, when the binary isn't stripped, its symbol
// table. The pclntab survives -ldflags=-s, which removes the symbol table.
func symbols(file string) (funcs, cSyms []string, err error) {
	obj, err := readObject(file)
	if err != nil {
		return nil, nil, err
	}
	if obj.pclntab == nil {
		return nil, nil, errors.New("no pclntab")
	}
	tab, err := gosym.NewTable(nil, gosym.NewLineTable(obj.pclntab, obj.textStart))
	if err != nil {
		return nil, nil, fmt.Errorf("parsing pclntab: %w", err)
	}
	// gosym returns no error and no functions for a table it can't read. An
	// empty inventory would look like nothing is linked, so refuse it.
	if tab.LookupFunc("runtime.main") == nil {
		return nil, nil, errors.New("parsing pclntab: no runtime.main, so the table is unreadable")
	}
	for _, fn := range tab.Funcs {
		funcs = append(funcs, fn.Name)
	}
	return funcs, obj.cSyms, nil
}

// readObject reads what symbols needs from an ELF, Mach-O, or PE file. An
// error closing the file is returned too.
func readObject(file string) (o object, err error) {
	if f, ferr := elf.Open(file); ferr == nil {
		defer func() { err = errors.Join(err, f.Close()) }()
		return elfObject(f)
	}
	if f, ferr := macho.Open(file); ferr == nil {
		defer func() { err = errors.Join(err, f.Close()) }()
		return machoObject(f)
	}
	if f, ferr := pe.Open(file); ferr == nil {
		defer func() { err = errors.Join(err, f.Close()) }()
		return peObject(f)
	}
	return object{}, errors.New("unsupported format: want ELF, Mach-O, or PE")
}

// object is what symbols needs from one binary format.
type object struct {
	pclntab   []byte
	textStart uint64
	cSyms     []string
}

func elfObject(f *elf.File) (object, error) {
	var o object
	if s := f.Section(".text"); s != nil {
		o.textStart = s.Addr
	}
	// Static binaries have no dynamic symbols, and stripped ones have no
	// symbol table. Both are normal.
	imports, err := f.ImportedSymbols()
	if err != nil && !errors.Is(err, elf.ErrNoSymbols) {
		return o, err
	}
	for _, s := range imports {
		o.cSyms = append(o.cSyms, s.Name)
	}
	syms, err := f.Symbols()
	if err != nil && !errors.Is(err, elf.ErrNoSymbols) {
		return o, err
	}
	var start, end uint64
	for _, s := range syms {
		o.cSyms = append(o.cSyms, s.Name)
		switch s.Name {
		case "runtime.pclntab":
			start = s.Value
		case "runtime.epclntab":
			end = s.Value
		}
	}

	// The Go linker writes .gopclntab, or .data.rel.ro.gopclntab for PIE.
	// An external linker can merge it into .data.rel.ro. Then the runtime
	// symbols mark it, or, in a stripped binary, its header does.
	for _, name := range []string{".gopclntab", ".data.rel.ro.gopclntab"} {
		if s := f.Section(name); s != nil {
			o.pclntab, err = s.Data()
			return o, err
		}
	}
	for _, s := range f.Sections {
		if end <= start || start < s.Addr || end > s.Addr+s.Size {
			continue
		}
		data, err := s.Data()
		if err != nil {
			return o, err
		}
		o.pclntab = data[start-s.Addr : end-s.Addr]
		return o, nil
	}
	if s := f.Section(".data.rel.ro"); s != nil {
		data, err := s.Data()
		if err != nil {
			return o, err
		}
		o.pclntab = findPclntab(data)
	}
	return o, nil
}

func machoObject(f *macho.File) (object, error) {
	var o object
	if s := f.Section("__text"); s != nil {
		o.textStart = s.Addr
	}
	if s := f.Section("__gopclntab"); s != nil {
		data, err := s.Data()
		if err != nil {
			return o, err
		}
		o.pclntab = data
	}
	imports, err := f.ImportedSymbols()
	if err != nil {
		return o, err
	}
	o.cSyms = imports
	if f.Symtab != nil {
		for _, s := range f.Symtab.Syms {
			o.cSyms = append(o.cSyms, s.Name)
		}
	}
	return o, nil
}

func peObject(f *pe.File) (object, error) {
	var o object
	pclntab, err := pePclntab(f)
	if err != nil {
		return o, err
	}
	o.pclntab = pclntab
	imports, err := f.ImportedSymbols()
	if err != nil {
		return o, err
	}
	o.cSyms = imports
	// A statically linked C library leaves no imports, only COFF symbols in
	// an unstripped binary.
	for _, s := range f.Symbols {
		o.cSyms = append(o.cSyms, s.Name)
	}
	return o, nil
}

// pePclntab finds the pclntab in a PE file. Unstripped binaries mark it with
// runtime.pclntab and runtime.epclntab. Stripped ones have no symbols, so it
// searches .rdata for the pclntab header that Go 1.18 and later write.
func pePclntab(f *pe.File) ([]byte, error) {
	sect := f.Section(".rdata")
	if sect == nil {
		return nil, errors.New("no .rdata section")
	}
	data, err := sect.Data()
	if err != nil {
		return nil, err
	}
	var start, end uint32
	for _, s := range f.Symbols {
		if int(s.SectionNumber) < 1 || int(s.SectionNumber) > len(f.Sections) || f.Sections[s.SectionNumber-1] != sect {
			continue
		}
		switch s.Name {
		case "runtime.pclntab":
			start = s.Value
		case "runtime.epclntab":
			end = s.Value
		}
	}
	if end > start && int(end) <= len(data) {
		return data[start:end], nil
	}
	if p := findPclntab(data); p != nil {
		return p, nil
	}
	return nil, errors.New("no pclntab in .rdata")
}

// findPclntab searches data for the pclntab header that Go 1.18 and later
// write and returns data from there, or nil. A candidate counts only if it
// parses and holds runtime.main, so stray matching bytes are skipped.
func findPclntab(data []byte) []byte {
	// Magic numbers for Go 1.20 and later and Go 1.18-1.19, in the target's
	// byte order (big-endian for s390x, ppc64, mips, and mips64), then two
	// zero bytes, the instruction size quantum, and the pointer size.
	magics := [][]byte{
		{0xf1, 0xff, 0xff, 0xff, 0, 0},
		{0xff, 0xff, 0xff, 0xf1, 0, 0},
		{0xf0, 0xff, 0xff, 0xff, 0, 0},
		{0xff, 0xff, 0xff, 0xf0, 0, 0},
	}
	for _, magic := range magics {
		for off := 0; ; {
			i := bytes.Index(data[off:], magic)
			if i < 0 {
				break
			}
			cand := data[off+i:]
			off += i + 1
			if len(cand) <= 8 || !slices.Contains([]byte{1, 2, 4}, cand[6]) || !slices.Contains([]byte{4, 8}, cand[7]) {
				continue
			}
			tab, err := gosym.NewTable(nil, gosym.NewLineTable(cand, 0))
			if err == nil && tab.LookupFunc("runtime.main") != nil {
				return cand
			}
		}
	}
	return nil
}
