package main

import (
	"bytes"
	"crypto/sha256"
	"debug/buildinfo"
	"debug/elf"
	"debug/gosym"
	"debug/macho"
	"debug/pe"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"

	"github.com/YakDriver/fipsy/internal/policy"
)

// binaryReport is the output of fipsy binary.
type binaryReport struct {
	Schema int `json:"schema"`
	// Fipsy is the fipsy that wrote the report.
	Fipsy  fipsyInfo    `json:"fipsy"`
	Inputs binaryInputs `json:"inputs"`
	// Main is the main module path and version from build info.
	Main string `json:"main"`
	policy.Build
	Scope    binaryScope `json:"scope"`
	Criteria criteria    `json:"criteria"`
	// Linked lists packages with functions linked into the binary that
	// implement cryptography outside the module. They don't change the exit
	// code: linked isn't executed.
	Linked []policy.Linked `json:"linked"`
	Notes  []string        `json:"notes"`
}

// binaryInputs identify the file the report is about.
type binaryInputs struct {
	File   string `json:"file"`
	SHA256 string `json:"sha256"`
}

// binaryScope is what the binary's checks covered and what they didn't.
type binaryScope struct {
	In  []scopeItem `json:"in"`
	Out []scopeItem `json:"out"`
}

// binaryScopeItems are what fipsy binary covers and doesn't.
var binaryScopeItems = binaryScope{
	In: []scopeItem{
		{Item: "Build info", Reason: "The Go version, GOFIPS140, DefaultGODEBUG, GOEXPERIMENT, CGO_ENABLED, tags, and platform that the go command recorded."},
		{Item: "Linked functions", Reason: "Go function names from the symbol table or pclntab, and C symbols."},
	},
	Out: slices.Concat([]scopeItem{
		{Item: "Whether linked functions run", Reason: "Linked functions are in the binary, but that doesn't mean they run. A function behind a runtime condition is still linked."},
		{Item: "How functions are called", Reason: "A binary doesn't show arguments, such as key sizes or nonces. fipsy scan checks them in source."},
	}, buildLimits),
}

// linkedNotes explain what linked evidence can show.
var linkedNotes = []string{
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
	info, err := readBuildInfo(file)
	if err != nil {
		return fmt.Errorf("reading build info: %w", err)
	}
	funcs, cSyms, err := symbols(file)
	if err != nil {
		return fmt.Errorf("reading symbols: %w", err)
	}
	sum, err := fileSHA256(file)
	if err != nil {
		return err
	}
	r := binaryReport{
		Schema: reportSchema,
		Fipsy:  thisFipsy(),
		Inputs: binaryInputs{File: file, SHA256: sum},
		Main:   strings.TrimSpace(info.Main.Path + " " + info.Main.Version),
		Build:  policy.CheckBuild(policy.SettingsFromBuildInfo(info)),
		Scope:  binaryScopeItems,
		Linked: policy.ClassifyLinked(funcs, cSyms, moduleVersions(info)),
		Notes:  slices.Clone(linkedNotes),
	}
	r.Criteria = criteria{Build: policy.BuildRules(r.Module), Linked: policy.LinkedRules()}
	if err := emit(stdout, *f, r, func(w io.Writer) error { return r.text(w) }); err != nil {
		return err
	}
	if r.Failed() {
		return errFindings
	}
	return nil
}

// readBuildInfo reads a binary's build info. debug/buildinfo can't read a Wasm
// module because the Go linker doesn't write the build info blob into one
// (go.dev/issue/73741), so a Wasm module's comes from readWasm.
func readBuildInfo(file string) (*debug.BuildInfo, error) {
	w, err := readWasm(file)
	if errors.Is(err, errNotWasm) {
		return buildinfo.ReadFile(file)
	}
	if err != nil {
		return nil, err
	}
	return w.buildInfo()
}

// fileSHA256 returns the hex SHA-256 of the file at path. A symlink is
// followed to its target, wherever that is, as the other readers follow it.
func fileSHA256(path string) (sum string, err error) {
	path, err = filepath.EvalSymlinks(path)
	if err != nil {
		return "", fmt.Errorf("hashing %s: %w", path, err)
	}
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return "", fmt.Errorf("hashing %s: %w", path, err)
	}
	defer func() { err = errors.Join(err, root.Close()) }()
	f, err := root.Open(filepath.Base(path))
	if err != nil {
		return "", fmt.Errorf("hashing %s: %w", path, err)
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", fmt.Errorf("hashing %s: %w", path, err)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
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
	fmt.Fprintf(&b, "%s\n%s: %s\n", r.Fipsy, r.Inputs.File, r.Main)
	fmt.Fprintf(&b, "  sha256:%s\n", r.Inputs.SHA256)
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
	b.WriteString("Scope:\n")
	writeScope(&b, r.Scope.In, r.Scope.Out)
	r.Criteria.text(&b, moduleVersion(r.Module))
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
	// A Wasm module has no C symbols: cgo doesn't support js/wasm or
	// wasip1/wasm.
	w, err := readWasm(file)
	if errors.Is(err, errNotWasm) {
		return object{}, errors.New("unsupported format: want ELF, Mach-O, PE, or Wasm")
	}
	if err != nil {
		return object{}, err
	}
	return object{pclntab: findPclntab(w.memory)}, nil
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

// errNotWasm reports a file that doesn't start with the Wasm magic number and
// version 1.
var errNotWasm = errors.New("not a Wasm module")

// maxWasmMemory bounds the memory readWasm assembles. Segment offsets are 32
// bits, so a damaged module could otherwise ask for 4 GiB.
const maxWasmMemory = 1 << 30

// Sentinels cmd/go puts around the module info string
// (cmd/go/internal/modload/build.go, infoStart and infoEnd). debug/buildinfo
// strips them by position.
var (
	modInfoStart = []byte("0w\xaf\f\x92t\b\x02A\xe1\xc1\a\xe6\xd6\x18\xe6")
	modInfoEnd   = []byte("\xf92C1\x86\x18 r\x00\x82B\x10A\x16\xd8\xf2")
)

// wasmModule is what fipsy reads from a Wasm module.
type wasmModule struct {
	// goVersion is the Go version in the producers section. The linker writes
	// the toolchain version there, without the " X:" suffix runtime.Version
	// adds for GOEXPERIMENT, which build info records as a setting anyway.
	goVersion string
	// memory is linear memory as the data section initializes it, from the
	// lowest segment offset. The Go linker leaves runs of zeros out of the
	// segments, so the pclntab only parses once they're put back.
	memory []byte
}

// buildInfo reads build info from the module info string in m's memory and
// the Go version from its producers section.
func (m *wasmModule) buildInfo() (*debug.BuildInfo, error) {
	if m.goVersion == "" {
		return nil, errors.New("reading Wasm module: no Go version in the producers section")
	}
	// A string is what follows the last start sentinel before an end
	// sentinel, and cmd/go ends it with a newline. A copy of a sentinel
	// alone, such as a tool's own constant, isn't framed that way. Splitting
	// at end sentinels reads memory once, however many unmatched start
	// sentinels it holds. More than one framed string, such as an embedded
	// Go binary's, would leave the program's own unknown.
	var mods [][]byte
	for rest := m.memory; ; {
		region, after, ok := bytes.Cut(rest, modInfoEnd)
		if !ok {
			break
		}
		rest = after
		if _, mod, ok := bytes.CutLast(region, modInfoStart); ok && bytes.HasSuffix(mod, []byte("\n")) {
			mods = append(mods, mod)
		}
	}
	if len(mods) != 1 {
		return nil, fmt.Errorf("reading Wasm module: found %d module info strings, want 1", len(mods))
	}
	mod := mods[0]
	info, err := debug.ParseBuildInfo(string(mod))
	if err != nil {
		return nil, fmt.Errorf("reading Wasm module: %w", err)
	}
	info.GoVersion = m.goVersion
	return info, nil
}

// readWasm reads a Wasm module, or returns errNotWasm.
func readWasm(file string) (_ *wasmModule, err error) {
	f, err := os.Open(file) //nolint:gosec // G304: reading the file the user names is the command's job.
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, f.Close()) }()

	header := make([]byte, 8)
	if _, err := io.ReadFull(f, header); errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, errNotWasm
	} else if err != nil {
		return nil, err
	}
	if string(header) != "\x00asm\x01\x00\x00\x00" {
		return nil, errNotWasm
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return nil, err
	}
	m, err := parseWasm(data)
	if err != nil {
		return nil, fmt.Errorf("reading Wasm module: %w", err)
	}
	return m, nil
}

// parseWasm reads the producers and data sections of a Wasm module after its
// header (https://webassembly.github.io/spec/core/binary/modules.html).
func parseWasm(data []byte) (*wasmModule, error) {
	var m wasmModule
	var segs []wasmSegment
	r := wasmReader{b: data}
	for len(r.b) > 0 {
		id := r.u8()
		sec := wasmReader{b: r.bytes(r.u32())}
		switch id {
		case 0: // custom
			if sec.name() == "producers" {
				m.goVersion = goProducer(&sec)
			}
		case 11: // data
			segs = dataSegments(&sec)
		}
		if err := errors.Join(r.err, sec.err); err != nil {
			return nil, err
		}
	}
	if len(segs) == 0 {
		return nil, errors.New("no data segments")
	}

	lo, hi := uint64(math.MaxUint64), uint64(0)
	for _, s := range segs {
		lo = min(lo, uint64(s.offset))
		hi = max(hi, uint64(s.offset)+uint64(len(s.data)))
	}
	if hi-lo > maxWasmMemory {
		return nil, fmt.Errorf("data segments span %d bytes, more than %d", hi-lo, maxWasmMemory)
	}
	m.memory = make([]byte, hi-lo)
	for _, s := range segs {
		copy(m.memory[uint64(s.offset)-lo:], s.data)
	}
	return &m, nil
}

// goProducer returns the Go version from a producers section's language
// field, or "" if it has none
// (https://github.com/WebAssembly/tool-conventions/blob/main/ProducersSection.md).
func goProducer(r *wasmReader) string {
	// Counts come from the file, so stop at the first error rather than
	// loop up to 2^32 times over an empty buffer.
	for range r.u32() {
		field := r.name()
		for range r.u32() {
			name, version := r.name(), r.name()
			if r.err != nil {
				return ""
			}
			if field == "language" && name == "Go" {
				return version
			}
		}
		if r.err != nil {
			return ""
		}
	}
	return ""
}

// wasmSegment is an active data segment for memory 0.
type wasmSegment struct {
	offset uint32
	data   []byte
}

// dataSegments reads a data section. The Go linker writes only active
// segments for memory 0 with an i32.const offset
// (cmd/link/internal/wasm/asm.go, writeDataSec). Other kinds, which a tool
// run after the linker can write, are an error, not a guess.
func dataSegments(r *wasmReader) []wasmSegment {
	var segs []wasmSegment
	for range r.u32() {
		if kind := r.u32(); kind != 0 {
			r.fail("data segment kind %d isn't one the Go linker writes", kind)
		}
		if op := r.u8(); op != 0x41 {
			r.fail("data segment offset starts with opcode %#x, not i32.const", op)
		}
		offset := r.i32()
		if op := r.u8(); op != 0x0b {
			r.fail("data segment offset ends with opcode %#x, not end", op)
		}
		data := r.bytes(r.u32())
		if r.err != nil {
			return nil
		}
		segs = append(segs, wasmSegment{offset: offset, data: data})
	}
	return segs
}

// wasmReader decodes the Wasm binary format. The first error sticks, and
// reads after it return zero values.
type wasmReader struct {
	b   []byte
	err error
}

func (r *wasmReader) fail(format string, args ...any) {
	if r.err == nil {
		r.err = fmt.Errorf(format, args...)
	}
	r.b = nil
}

func (r *wasmReader) u8() byte {
	if len(r.b) == 0 {
		r.fail("truncated")
		return 0
	}
	c := r.b[0]
	r.b = r.b[1:]
	return c
}

// u32 decodes an unsigned LEB128 u32.
func (r *wasmReader) u32() uint32 {
	v, n := binary.Uvarint(r.b)
	if n == 0 {
		r.fail("truncated")
		return 0
	}
	if n < 0 || n > 5 || v > math.MaxUint32 {
		r.fail("bad u32")
		return 0
	}
	r.b = r.b[n:]
	return uint32(v)
}

// i32 decodes a signed LEB128 i32 and returns its two's-complement bits,
// which is how Wasm reads a memory offset.
func (r *wasmReader) i32() uint32 {
	var v uint32
	for shift := 0; shift < 35; shift += 7 {
		c := r.u8()
		// The fifth byte holds bits 28 to 31. Bit 31 is the sign, and the
		// unused bits must repeat it, or the value doesn't fit in an i32.
		if shift == 28 && c&0x80 == 0 && c&0x78 != 0 && c&0x78 != 0x78 {
			break
		}
		v |= uint32(c&0x7f) << shift
		if c&0x80 == 0 {
			if c&0x40 != 0 && shift+7 < 32 {
				v |= ^uint32(0) << (shift + 7)
			}
			return v
		}
	}
	r.fail("bad i32")
	return 0
}

func (r *wasmReader) bytes(n uint32) []byte {
	if uint64(n) > uint64(len(r.b)) {
		r.fail("truncated")
		return nil
	}
	b := r.b[:n:n]
	r.b = r.b[n:]
	return b
}

func (r *wasmReader) name() string {
	return string(r.bytes(r.u32()))
}
