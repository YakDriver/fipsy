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
	"slices"
	"strings"

	"github.com/YakDriver/fipsy/internal/policy"
)

// binaryReport is the output of fipsy binary.
type binaryReport struct {
	File string `json:"file"`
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
	deps := map[string]string{}
	for _, d := range info.Deps {
		deps[d.Path] = d.Version
		if d.Replace != nil && d.Replace.Version != "" {
			deps[d.Path] = d.Replace.Version
		}
	}
	r := binaryReport{
		File:   file,
		Main:   strings.TrimSpace(info.Main.Path + " " + info.Main.Version),
		Build:  policy.CheckBuild(policy.SettingsFromBuildInfo(info)),
		Linked: policy.ClassifyLinked(funcs, cSyms, deps),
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
	s := f.Section(".gopclntab")
	if s == nil {
		s = f.Section(".data.rel.ro.gopclntab") // PIE binaries
	}
	if s != nil {
		data, err := s.Data()
		if err != nil {
			return o, err
		}
		o.pclntab = data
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
	for _, s := range syms {
		o.cSyms = append(o.cSyms, s.Name)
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
	// Magic numbers for Go 1.18-1.19 and 1.20 and later, little-endian,
	// followed by two zero bytes.
	for _, magic := range [][]byte{{0xf1, 0xff, 0xff, 0xff, 0, 0}, {0xf0, 0xff, 0xff, 0xff, 0, 0}} {
		for off := 0; ; {
			i := bytes.Index(data[off:], magic)
			if i < 0 {
				break
			}
			cand := data[off+i:]
			if len(cand) > 8 && slices.Contains([]byte{1, 2, 4}, cand[6]) && slices.Contains([]byte{4, 8}, cand[7]) {
				return cand, nil
			}
			off += i + 1
		}
	}
	return nil, errors.New("no pclntab in .rdata")
}
