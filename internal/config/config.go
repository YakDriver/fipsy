// Package config loads fipsy.hcl, which holds a scan's target build, its
// policy, and waivers (docs/design/initial.md, Configuration). Every setting
// has a default, so a scan needs no file.
package config

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/YakDriver/fipsy/internal/policy"
	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/gohcl"
	"github.com/hashicorp/hcl/v2/hclsyntax"
)

// FileName is the config file's name at the module root.
const FileName = "fipsy.hcl"

// Config is a loaded fipsy.hcl, with defaults for what it doesn't set.
type Config struct {
	// File is the path the config came from, or empty for the defaults.
	File string
	// Sources are the files read, the config first and then its waiver
	// files, so a report can show exactly what it was given.
	Sources []Source
	Target  Target
	Policy  Policy
	Waivers []Waiver
}

// Source is a file a config was read from.
type Source struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

func source(path string, data []byte) Source {
	sum := sha256.Sum256(data)
	return Source{Path: path, SHA256: hex.EncodeToString(sum[:])}
}

// Target is the build a scan assumes. Empty fields leave the choice to the
// command line or the go environment.
type Target struct {
	// Packages are package patterns, as written. A relative directory
	// pattern, such as "./..." or "./cmd/x", is relative to the config
	// file's directory: see Config.Patterns.
	Packages []string
	// Exclude are package patterns, written as Packages are, for packages
	// to leave out of those the patterns match, such as test helpers that
	// don't ship.
	Exclude []string
	GOOS    string
	GOARCH  string
	// Tags are build tags. TagsSet is set when the file has tags, even an
	// empty list, which then replaces any -tags in GOFLAGS.
	Tags      []string
	TagsSet   bool
	GOFIPS140 string
}

// Policy decides what fails a scan.
type Policy struct {
	// Module is the module version the target has to use, such as
	// "v1.26.0", or empty for any.
	Module string
	// FailOn lists the classes of use that fail a scan.
	FailOn       []string
	IncludeTests bool
	// EntryPoints chooses where reachability starts: EntryAuto, EntryMain,
	// EntryExported, or EntryBoth.
	EntryPoints string
}

// Choices of entry points. EntryAuto takes main from the main packages
// that match the patterns and the exported API from the other packages that
// match and that other modules can import, or both when there are both.
const (
	EntryAuto     = "auto"
	EntryMain     = policy.EntryMain
	EntryExported = policy.EntryExported
	EntryBoth     = "both"
)

// EntryChoices are the values entry_points can have.
var EntryChoices = []string{EntryAuto, EntryMain, EntryExported, EntryBoth}

// CheckEntryPoints returns an error unless v is one of EntryChoices.
func CheckEntryPoints(v string) error {
	if !slices.Contains(EntryChoices, v) {
		return fmt.Errorf("%q isn't a choice of entry points: use %s", v, strings.Join(EntryChoices, ", "))
	}
	return nil
}

// Waiver records a decision about uses. The analyzer applies it.
type Waiver = policy.WaiverBlock

// Default returns the settings that apply without a config file.
func Default() Config {
	return Config{Policy: Policy{FailOn: slices.Clone(policy.DefaultFailOn), EntryPoints: EntryAuto}}
}

var (
	fileSchema = &hcl.BodySchema{
		Attributes: []hcl.AttributeSchema{{Name: "waiver_files"}},
		Blocks: []hcl.BlockHeaderSchema{
			{Type: "target"},
			{Type: "policy"},
			{Type: "waiver", LabelNames: []string{"name"}},
		},
	}
	targetSchema = &hcl.BodySchema{Attributes: []hcl.AttributeSchema{
		{Name: "packages"}, {Name: "exclude"}, {Name: "goos"}, {Name: "goarch"}, {Name: "tags"}, {Name: "gofips140"},
	}}
	policySchema = &hcl.BodySchema{Attributes: []hcl.AttributeSchema{
		{Name: "module"}, {Name: "fail_on"}, {Name: "include_tests"}, {Name: "entry_points"},
	}}
	waiverFileSchema = &hcl.BodySchema{Blocks: []hcl.BlockHeaderSchema{
		{Type: "waiver", LabelNames: []string{"name"}},
	}}
	waiverSchema = &hcl.BodySchema{Attributes: []hcl.AttributeSchema{
		{Name: "package"}, {Name: "uses"}, {Name: "category", Required: true},
		{Name: "reason", Required: true}, {Name: "owner", Required: true}, {Name: "expires"},
	}}
)

// LoadDir loads FileName from dir, or returns the defaults when dir has
// none.
func LoadDir(dir string) (Config, error) {
	path := filepath.Join(dir, FileName)
	if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) {
		return Default(), nil
	}
	return Load(path)
}

// Load reads the config file at path and the waiver files it names, which
// are relative to its directory and have to be inside it. Errors name the
// file and line, one to a line.
func Load(path string) (c Config, err error) {
	c = Default()
	c.File = path
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return c, fmt.Errorf("reading config: %w", err)
	}
	defer func() { err = errors.Join(err, root.Close()) }()
	src, err := root.ReadFile(filepath.Base(path))
	if err != nil {
		return c, fmt.Errorf("reading config: %w", err)
	}
	c.Sources = []Source{source(path, src)}
	body, diags := parse(src, path)
	if diags.HasErrors() {
		return c, errors.Join(diags.Errs()...)
	}
	content, d := body.Content(fileSchema)
	diags = append(diags, d...)

	var files []string
	filesAttr := content.Attributes["waiver_files"]
	if filesAttr != nil {
		diags = append(diags, decode(filesAttr, &files)...)
	}
	for _, b := range content.Blocks {
		switch b.Type {
		case "target":
			diags = append(diags, once(content.Blocks, b)...)
			diags = append(diags, c.Target.decode(b.Body)...)
		case "policy":
			diags = append(diags, once(content.Blocks, b)...)
			diags = append(diags, c.Policy.decode(b.Body)...)
		case "waiver":
			w, d := decodeWaiver(b)
			c.Waivers, diags = append(c.Waivers, w), append(diags, d...)
		}
	}
	for _, f := range files {
		ws, src, d := loadWaivers(root, filepath.Dir(path), f, filesAttr)
		c.Waivers, diags = append(c.Waivers, ws...), append(diags, d...)
		if src != nil {
			c.Sources = append(c.Sources, *src)
		}
	}
	diags = append(diags, uniqueWaivers(c.Waivers)...)
	// One line for each error, each with its file and line.
	return c, errors.Join(diags.Errs()...)
}

func parse(src []byte, path string) (hcl.Body, hcl.Diagnostics) {
	f, diags := hclsyntax.ParseConfig(src, path, hcl.InitialPos)
	if diags.HasErrors() {
		return nil, diags
	}
	return f.Body, diags
}

// loadWaivers reads the waiver file name in root, the config file's
// directory dir. It holds only waiver blocks. from is the waiver_files
// attribute that names it.
func loadWaivers(root *os.Root, dir, name string, from *hcl.Attribute) ([]Waiver, *Source, hcl.Diagnostics) {
	data, err := root.ReadFile(filepath.FromSlash(name))
	if err != nil {
		return nil, nil, invalid(from, "Can't read waiver file %q: %s.", name, err)
	}
	path := filepath.Join(dir, filepath.FromSlash(name))
	src := source(path, data)
	body, diags := parse(data, path)
	if diags.HasErrors() {
		return nil, &src, diags
	}
	content, d := body.Content(waiverFileSchema)
	diags = append(diags, d...)
	var ws []Waiver
	for _, b := range content.Blocks {
		w, d := decodeWaiver(b)
		ws, diags = append(ws, w), append(diags, d...)
	}
	return ws, &src, diags
}

// once reports b if an earlier block in blocks has its type.
func once(blocks hcl.Blocks, b *hcl.Block) hcl.Diagnostics {
	first := blocks[slices.IndexFunc(blocks, func(x *hcl.Block) bool { return x.Type == b.Type })]
	if first == b {
		return nil
	}
	return hcl.Diagnostics{{
		Severity: hcl.DiagError,
		Summary:  "Duplicate " + b.Type + " block",
		Detail:   fmt.Sprintf("A %s block is already at %s.", b.Type, first.DefRange),
		Subject:  b.DefRange.Ptr(),
	}}
}

// decode decodes an attribute's value into v. null is an error: it would
// decode to a zero value, and so could quietly replace a default, such as
// fail_on's.
func decode(a *hcl.Attribute, v any) hcl.Diagnostics {
	val, diags := a.Expr.Value(nil)
	if diags.HasErrors() {
		return diags
	}
	if val.IsNull() {
		return invalid(a, "%s can't be null. Leave it out for the default.", a.Name)
	}
	return gohcl.DecodeExpression(a.Expr, nil, v)
}

func invalid(a *hcl.Attribute, format string, args ...any) hcl.Diagnostics {
	return hcl.Diagnostics{{
		Severity: hcl.DiagError,
		Summary:  "Invalid " + a.Name,
		Detail:   fmt.Sprintf(format, args...),
		Subject:  a.Expr.Range().Ptr(),
	}}
}

func (t *Target) decode(body hcl.Body) hcl.Diagnostics {
	content, diags := body.Content(targetSchema)
	for _, a := range sorted(content.Attributes) {
		switch a.Name {
		case "packages":
			diags = append(diags, decode(a, &t.Packages)...)
			if slices.Contains(t.Packages, "") {
				diags = append(diags, invalid(a, "A package pattern can't be empty.")...)
			}
		case "exclude":
			diags = append(diags, decode(a, &t.Exclude)...)
			if slices.Contains(t.Exclude, "") {
				diags = append(diags, invalid(a, "A package pattern can't be empty.")...)
			}
		case "goos":
			diags = append(diags, decode(a, &t.GOOS)...)
		case "goarch":
			diags = append(diags, decode(a, &t.GOARCH)...)
		case "tags":
			t.TagsSet = true
			diags = append(diags, decode(a, &t.Tags)...)
			if err := CheckTags(t.Tags); err != nil {
				diags = append(diags, invalid(a, "A build tag can't be empty or contain commas, spaces, or quotes.")...)
			}
		case "gofips140":
			diags = append(diags, decode(a, &t.GOFIPS140)...)
		}
	}
	return diags
}

func (p *Policy) decode(body hcl.Body) hcl.Diagnostics {
	content, diags := body.Content(policySchema)
	for _, a := range sorted(content.Attributes) {
		switch a.Name {
		case "module":
			d := decode(a, &p.Module)
			diags = append(diags, d...)
			if !d.HasErrors() && !policy.KnownModule(p.Module) {
				diags = append(diags, invalid(a, "%q isn't a module version fipsy knows: %s.", p.Module, strings.Join(policy.ModuleVersions(), ", "))...)
			}
		case "fail_on":
			var classes []string
			d := decode(a, &classes)
			diags = append(diags, d...)
			if d.HasErrors() {
				continue
			}
			if err := CheckClasses(classes); err != nil {
				diags = append(diags, invalid(a, "%s.", err)...)
			}
			p.FailOn = classes
		case "include_tests":
			diags = append(diags, decode(a, &p.IncludeTests)...)
		case "entry_points":
			var v string
			d := decode(a, &v)
			diags = append(diags, d...)
			if d.HasErrors() {
				continue
			}
			if err := CheckEntryPoints(v); err != nil {
				diags = append(diags, invalid(a, "%s.", err)...)
				continue
			}
			p.EntryPoints = v
		}
	}
	return diags
}

// Patterns returns the target's package patterns and exclude patterns for
// the go command run in dir, with relative directory patterns rewritten
// from the config file's directory to dir.
func (c Config) Patterns(dir string) (packages, exclude []string, err error) {
	all := slices.Concat(c.Target.Packages, c.Target.Exclude)
	if c.File == "" || !slices.ContainsFunc(all, isRelative) {
		return slices.Clone(c.Target.Packages), slices.Clone(c.Target.Exclude), nil
	}
	// Both resolved, as the go command resolves module roots.
	from, err := resolve(filepath.Dir(c.File))
	if err != nil {
		return nil, nil, err
	}
	to, err := resolve(dir)
	if err != nil {
		return nil, nil, err
	}
	var patterns []string
	for _, p := range all {
		if isRelative(p) {
			rel, err := filepath.Rel(to, filepath.Join(from, filepath.FromSlash(p)))
			if err != nil {
				return nil, nil, err
			}
			if p = filepath.ToSlash(rel); !isRelative(p) {
				p = "./" + p
			}
		}
		patterns = append(patterns, p)
	}
	n := len(c.Target.Packages)
	return patterns[:n:n], patterns[n:], nil
}

func isRelative(pattern string) bool {
	return pattern == "." || pattern == ".." || strings.HasPrefix(pattern, "./") || strings.HasPrefix(pattern, "../")
}

func resolve(dir string) (string, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(abs)
}

// CheckTags returns an error for a build tag that's empty or has a comma,
// white space, or a quote. The go command splits -tags on commas, or, with
// a space or a quote, as a quoted list, so such a tag isn't the one the
// report would record.
func CheckTags(tags []string) error {
	for _, t := range tags {
		if t == "" || strings.ContainsAny(t, ", \t\n\r'\"") {
			return fmt.Errorf("%q isn't a build tag: a tag can't be empty or contain commas, spaces, or quotes", t)
		}
	}
	return nil
}

// CheckClasses checks a fail_on list: known classes, each once.
func CheckClasses(classes []string) error {
	for i, c := range classes {
		if !slices.Contains(policy.FailClasses, c) {
			return fmt.Errorf("%q isn't a class fail_on takes: use %s", c, strings.Join(policy.FailClasses, ", "))
		}
		if slices.Contains(classes[:i], c) {
			return fmt.Errorf("%q is listed twice", c)
		}
	}
	return nil
}

func decodeWaiver(b *hcl.Block) (Waiver, hcl.Diagnostics) {
	w := Waiver{Name: b.Labels[0], File: b.DefRange.Filename, Line: b.DefRange.Start.Line}
	content, diags := b.Body.Content(waiverSchema)
	// Reports tell a block from a comment by its name.
	if strings.TrimSpace(w.Name) == "" {
		diags = append(diags, &hcl.Diagnostic{
			Severity: hcl.DiagError,
			Summary:  "Invalid waiver name",
			Detail:   "A waiver block needs a name, which reports use to identify it.",
			Subject:  b.DefRange.Ptr(),
		})
	}
	for _, a := range sorted(content.Attributes) {
		switch a.Name {
		case "package":
			diags = append(diags, decode(a, &w.Package)...)
		case "uses":
			diags = append(diags, decode(a, &w.Uses)...)
			if slices.Contains(w.Uses, "") {
				diags = append(diags, invalid(a, "A use can't be empty: name a function, such as crypto/md5.New.")...)
			}
		case "category":
			d := decode(a, &w.Category)
			diags = append(diags, d...)
			if !d.HasErrors() && !slices.Contains(policy.WaiverCategories, w.Category) {
				diags = append(diags, invalid(a, "%q isn't a waiver category: use %s.", w.Category, strings.Join(policy.WaiverCategories, ", "))...)
			}
		case "reason":
			d := decode(a, &w.Reason)
			diags = append(diags, d...)
			if !d.HasErrors() && strings.TrimSpace(w.Reason) == "" {
				diags = append(diags, invalid(a, "A waiver needs a reason.")...)
			}
		case "owner":
			d := decode(a, &w.Owner)
			diags = append(diags, d...)
			if !d.HasErrors() && strings.TrimSpace(w.Owner) == "" {
				diags = append(diags, invalid(a, "A waiver needs an owner, who answers for the decision.")...)
			}
		case "expires":
			d := decode(a, &w.Expires)
			diags = append(diags, d...)
			if _, err := time.Parse(time.DateOnly, w.Expires); !d.HasErrors() && err != nil {
				diags = append(diags, invalid(a, "%q isn't a date: use YYYY-MM-DD.", w.Expires)...)
			}
		}
	}
	if w.Package == "" && len(w.Uses) == 0 && !diags.HasErrors() {
		diags = append(diags, &hcl.Diagnostic{
			Severity: hcl.DiagError,
			Summary:  "Waiver matches nothing",
			Detail:   "A waiver needs a package, uses, or both.",
			Subject:  b.DefRange.Ptr(),
		})
	}
	return w, diags
}

// uniqueWaivers reports a waiver name used twice, across all files.
func uniqueWaivers(ws []Waiver) hcl.Diagnostics {
	var diags hcl.Diagnostics
	for i, w := range ws {
		if j := slices.IndexFunc(ws[:i], func(x Waiver) bool { return x.Name == w.Name }); j >= 0 {
			diags = append(diags, &hcl.Diagnostic{
				Severity: hcl.DiagError,
				Summary:  "Duplicate waiver",
				Detail:   fmt.Sprintf("A waiver named %q is already at %s:%d.", w.Name, ws[j].File, ws[j].Line),
				Subject:  &hcl.Range{Filename: w.File, Start: hcl.Pos{Line: w.Line, Column: 1}, End: hcl.Pos{Line: w.Line, Column: 1}},
			})
		}
	}
	return diags
}

// sorted returns attributes in source order, so errors come in file order.
func sorted(attrs hcl.Attributes) []*hcl.Attribute {
	s := slices.Collect(maps.Values(attrs))
	slices.SortFunc(s, func(a, b *hcl.Attribute) int { return a.Range.Start.Byte - b.Range.Start.Byte })
	return s
}
