package main

import (
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/YakDriver/fipsy/internal/policy"
	"github.com/YakDriver/fipsy/internal/reach"
	"golang.org/x/mod/semver"
)

// SARIF output is for GitHub code scanning: SARIF 2.1.0 with the properties
// code scanning reads (docs.github.com, "SARIF support for code scanning").
// It's written from the same report as the other formats. A result is
// something the scan fails on: a failing build check, an unwaived use whose
// class is in fail_on and that runs in the target, or a waiver problem. A
// build check's warning is a result at level warning. So the scan fails
// exactly when there's a result at level error. A waived use isn't a
// result: code scanning doesn't read SARIF suppressions, so it would show
// one as an open alert. The JSON and Markdown reports record waivers.

const (
	sarifSchema  = "https://json.schemastore.org/sarif-2.1.0.json"
	sarifVersion = "2.1.0"
	// sarifRoot is the base of every artifact location: the repository root,
	// against which code scanning resolves relative paths.
	sarifRoot      = "%SRCROOT%"
	fipsyURI       = "https://github.com/YakDriver/fipsy"
	waiversHelpURI = fipsyURI + "#waivers"
	// sarifTextLimit is code scanning's limit on a rule's descriptions, in
	// characters, sarifResultLimit on a run's results, and sarifFlowLimit on
	// a thread flow's locations.
	sarifTextLimit   = 1024
	sarifResultLimit = 25000
	sarifFlowLimit   = 10000
)

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool               sarifTool                   `json:"tool"`
	OriginalURIBaseIDs map[string]sarifArtifactLoc `json:"originalUriBaseIds"`
	// ColumnKind is how regions count columns: Unicode code points, which
	// sarifTree converts the report's byte columns to.
	ColumnKind string        `json:"columnKind"`
	Results    []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name            string      `json:"name"`
	Version         string      `json:"version,omitempty"`
	SemanticVersion string      `json:"semanticVersion,omitempty"`
	InformationURI  string      `json:"informationUri"`
	Rules           []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID                   string         `json:"id"`
	Name                 string         `json:"name"`
	ShortDescription     sarifText      `json:"shortDescription"`
	FullDescription      sarifText      `json:"fullDescription"`
	Help                 sarifHelp      `json:"help"`
	HelpURI              string         `json:"helpUri,omitempty"`
	DefaultConfiguration sarifConfig    `json:"defaultConfiguration"`
	Properties           sarifRuleProps `json:"properties"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifHelp struct {
	Text     string `json:"text"`
	Markdown string `json:"markdown"`
}

type sarifConfig struct {
	Level string `json:"level"`
}

type sarifRuleProps struct {
	Tags            []string `json:"tags"`
	ProblemSeverity string   `json:"problem.severity"`
}

type sarifResult struct {
	RuleID    string          `json:"ruleId"`
	RuleIndex int             `json:"ruleIndex"`
	Level     string          `json:"level"`
	Message   sarifText       `json:"message"`
	Locations []sarifLocation `json:"locations"`
	CodeFlows []sarifCodeFlow `json:"codeFlows,omitempty"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysical `json:"physicalLocation"`
	Message          *sarifText    `json:"message,omitempty"`
}

type sarifPhysical struct {
	ArtifactLocation sarifArtifactLoc `json:"artifactLocation"`
	Region           sarifRegion      `json:"region"`
}

type sarifArtifactLoc struct {
	URI         string     `json:"uri,omitempty"`
	URIBaseID   string     `json:"uriBaseId,omitempty"`
	Description *sarifText `json:"description,omitempty"`
}

type sarifRegion struct {
	StartLine   int `json:"startLine"`
	StartColumn int `json:"startColumn"`
	EndLine     int `json:"endLine"`
	EndColumn   int `json:"endColumn"`
}

type sarifCodeFlow struct {
	ThreadFlows []sarifThreadFlow `json:"threadFlows"`
}

type sarifThreadFlow struct {
	Locations []sarifFlowLocation `json:"locations"`
}

type sarifFlowLocation struct {
	Location sarifLocation `json:"location"`
}

// sarifTree says where report paths are on disk, so a location can be given
// relative to the repository root, as code scanning resolves it.
type sarifTree struct {
	// root is the scanned directory, absolute, which report paths are
	// relative to.
	root string
	// repo is the repository root: the nearest directory at or above root
	// with a .git entry, or root when there's none.
	repo string
	// mains maps each main module's path to its directory, for a path step
	// in the module outside root, which reports name as path/file.
	mains map[string]string
	// fallback is a file relative to root, such as the main module's go.mod,
	// for a result with no location of its own, or "" when none is in the
	// repository.
	fallback string
	// lines caches each file's lines, to convert byte columns.
	lines map[string][]string
}

// newSarifTree returns the tree for root, the scanned directory. mains maps
// main modules' paths to their directories. The fallback is the first of
// candidates, paths relative to root, that's in the repository, or else a
// go.mod at or above root in it.
func newSarifTree(root string, mains map[string]string, candidates ...string) sarifTree {
	// The go command reports module directories with symlinks resolved,
	// so the root is resolved too, as cmdScan's is.
	if resolved, err := filepath.EvalSymlinks(root); err == nil {
		root = resolved
	}
	t := sarifTree{root: root, repo: root, mains: map[string]string{}, lines: map[string][]string{}}
	for dir := root; ; dir = filepath.Dir(dir) {
		if _, err := os.Lstat(filepath.Join(dir, ".git")); err == nil {
			t.repo = dir
			break
		}
		if filepath.Dir(dir) == dir {
			break
		}
	}
	for p, dir := range mains {
		if resolved, err := filepath.EvalSymlinks(dir); err == nil {
			dir = resolved
		}
		t.mains[p] = dir
	}
	for dir, rel := root, "go.mod"; ; dir, rel = filepath.Dir(dir), "../"+rel {
		candidates = append(candidates, rel)
		if dir == t.repo || filepath.Dir(dir) == dir {
			break
		}
	}
	for _, c := range candidates {
		if _, ok := t.uri(c); ok {
			t.fallback = c
			break
		}
	}
	return t
}

// file returns the absolute path of file, a report path: relative to root,
// absolute for a scanned file outside root, or path/file in a main module.
// Symlinks are resolved: code scanning can't show a result at a symlink's
// path, and the target may be outside the repository. It's "" for any other
// path, such as a dependency's path@version/file, or a file that isn't
// there.
func (t sarifTree) file(file string) string {
	if file == "" {
		return ""
	}
	resolve := func(p string) string {
		if resolved, err := filepath.EvalSymlinks(p); err == nil {
			return resolved
		}
		return ""
	}
	if filepath.IsAbs(file) {
		return resolve(file)
	}
	if abs := resolve(filepath.Join(t.root, filepath.FromSlash(file))); abs != "" {
		return abs
	}
	// The longest module path that file is in, since modules nest.
	best := ""
	for p := range t.mains {
		if strings.HasPrefix(file, p+"/") && len(p) > len(best) {
			best = p
		}
	}
	if best == "" {
		return ""
	}
	return resolve(filepath.Join(t.mains[best], filepath.FromSlash(file[len(best)+1:])))
}

// uri returns file, a report path, as a URI relative to the repository
// root, percent-encoded as a URI path, or false when it isn't a file in the
// repository.
func (t sarifTree) uri(file string) (string, bool) {
	abs := t.file(file)
	if abs == "" {
		return "", false
	}
	rel, err := filepath.Rel(t.repo, abs)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", false
	}
	return (&url.URL{Path: filepath.ToSlash(rel)}).EscapedPath(), true
}

// column converts column, a byte offset from 1 on line of file, as go/token
// counts, to Unicode code points from 1, as the run's columnKind says. ok
// is false when the file has no such line, as a //line directive can give:
// the region would point past the source. A column past the line's end is
// its end.
func (t sarifTree) column(file string, line, column int) (int, bool) {
	abs := t.file(file)
	lines, cached := t.lines[abs]
	if !cached {
		src, err := os.ReadFile(abs) //nolint:gosec // G304: a file of the scanned packages, in the repository.
		if err == nil {
			lines = strings.Split(string(src), "\n")
		}
		t.lines[abs] = lines
	}
	if line < 1 || line > len(lines) {
		return 0, false
	}
	text := lines[line-1]
	column = min(max(column, 1), len(text)+1)
	return utf8.RuneCountInString(text[:column-1]) + 1, true
}

// location returns a location at file, line, and column, a byte column,
// which is width code points wide, or false when file isn't in the
// repository or has no such line. A line or column below 1 is 1.
func (t sarifTree) location(file string, line, column, width int, msg string) (sarifLocation, bool) {
	uri, ok := t.uri(file)
	if !ok {
		return sarifLocation{}, false
	}
	line = max(line, 1)
	column, ok = t.column(file, line, column)
	if !ok {
		return sarifLocation{}, false
	}
	l := sarifLocation{PhysicalLocation: sarifPhysical{
		ArtifactLocation: sarifArtifactLoc{URI: uri, URIBaseID: sarifRoot},
		Region:           sarifRegion{StartLine: line, StartColumn: column, EndLine: line, EndColumn: column + max(width, 1)},
	}}
	if msg != "" {
		l.Message = &sarifText{Text: msg}
	}
	return l, true
}

// fallbackLocation returns a location at the start of the fallback file,
// with msg, or none when there's no such file.
func (t sarifTree) fallbackLocation(msg string) []sarifLocation {
	if l, ok := t.location(t.fallback, 1, 1, 1, msg); ok {
		return []sarifLocation{l}
	}
	return []sarifLocation{}
}

// sarifRules collects the rules of a run, in order, and their indexes.
type sarifRules struct {
	rules []sarifRule
	index map[string]int
}

func (s *sarifRules) add(r sarifRule) {
	if _, ok := s.index[r.ID]; ok {
		return
	}
	if s.index == nil {
		s.index = map[string]int{}
	}
	s.index[r.ID] = len(s.rules)
	s.rules = append(s.rules, r)
}

// waiverRules describe the waiver problems, which have no rule in
// package policy.
var waiverRules = []struct{ id, description string }{
	{policy.RuleWaiverInvalid, "A //fipsy:waive comment fipsy can't read, such as one with an unknown category or no reason. It waives nothing."},
	{policy.RuleWaiverUnused, "A waiver, a //fipsy:waive comment or a waiver block in fipsy.hcl, that matches no use."},
	{policy.RuleWaiverExpired, "A use that an expired waiver block matches. A block waives nothing after its expires day."},
}

// sarif writes the report as SARIF. A result's level is error for a fail
// and warning for a build check's warning. Locations are in the repository
// that holds the scanned directory (t). The rules are those of the results,
// from the report's criteria: the JSON and Markdown reports list them all.
func (r scanReport) sarif(w io.Writer, t sarifTree) error {
	descriptors := map[string]sarifRule{}
	for _, b := range r.Criteria.Build {
		descriptors[b.ID] = sarifDescriptor(b.ID, b.Check, b.Source, sarifLevel(b.Level), "build")
	}
	for _, u := range r.Criteria.Uses {
		level := "note"
		if slices.Contains(r.Inputs.FailOn, u.Class) {
			level = "error"
		}
		descriptors[u.ID] = sarifDescriptor(u.ID, u.Reason, u.Source, level, u.Class)
	}
	for _, wr := range waiverRules {
		descriptors[wr.id] = sarifDescriptor(wr.id, wr.description, waiversHelpURI, "error", "waiver")
	}

	var rules sarifRules
	results := []sarifResult{}
	result := func(rule, level, msg string, locs []sarifLocation) *sarifResult {
		d, ok := descriptors[rule]
		if !ok {
			// A rule the criteria don't list, which no release has had.
			d = sarifDescriptor(rule, msg, fipsyURI, level, "")
		}
		rules.add(d)
		results = append(results, sarifResult{RuleID: rule, RuleIndex: rules.index[rule], Level: level, Message: sarifText{Text: msg}, Locations: locs})
		return &results[len(results)-1]
	}

	// A build check fails for each main package. One result per check and
	// place names the packages.
	type place struct {
		rule, uri string
		line      int
	}
	built := map[place]int{}
	for _, p := range r.Packages {
		for _, f := range p.Findings {
			locs := buildLocation(t, p, f)
			key := place{rule: f.Rule}
			if len(locs) > 0 {
				key.uri, key.line = locs[0].PhysicalLocation.ArtifactLocation.URI, locs[0].PhysicalLocation.Region.StartLine
			}
			if i, ok := built[key]; ok {
				results[i].Message.Text += ", " + p.Package
				continue
			}
			built[key] = len(results)
			result(f.Rule, sarifLevel(f.Level), f.Message+" Main packages: "+p.Package, locs)
		}
	}
	for i := range built {
		results[built[i]].Message.Text += "."
	}

	for _, u := range r.failingUses() {
		useResult(result(u.Rule, "error", "", nil), t, u)
	}

	// An expired block is a finding at each use it matches. The block is
	// what to renew or remove, so the result is at the block, once.
	expired := map[string]int{}
	for _, wf := range r.Waivers {
		file, line, column := wf.File, wf.Line, wf.Column
		if wf.Rule == policy.RuleWaiverExpired && wf.WaiverFile != "" {
			key := fmt.Sprintf("%s:%d", wf.WaiverFile, wf.WaiverLine)
			at := fmt.Sprintf("%s:%d:%d", wf.File, wf.Line, wf.Column)
			if i, ok := expired[key]; ok {
				results[i].Message.Text = strings.TrimSuffix(results[i].Message.Text, ".") + ", " + at + "."
				continue
			}
			expired[key] = len(results)
			wf.Message += " It matches the uses at " + at + "."
			file, line, column = wf.WaiverFile, wf.WaiverLine, 1
		}
		locs := []sarifLocation{}
		if l, ok := t.location(file, line, column, 1, ""); ok {
			locs = append(locs, l)
		} else {
			locs = t.fallbackLocation(fmt.Sprintf("The waiver is at %s:%d, outside the repository.", file, line))
		}
		result(wf.Rule, "error", wf.Message, locs)
	}
	// Code scanning rejects a run over its limits, so a file it can't
	// take is an error here rather than at upload.
	if len(results) > sarifResultLimit {
		return fmt.Errorf("writing SARIF: %d results, more than code scanning's limit of %d per run", len(results), sarifResultLimit)
	}
	for _, res := range results {
		for _, f := range res.CodeFlows {
			for _, tf := range f.ThreadFlows {
				if len(tf.Locations) > sarifFlowLimit {
					return fmt.Errorf("writing SARIF: %s %q has a code flow of %d locations, more than code scanning's limit of %d", res.RuleID, firstSentence(res.Message.Text), len(tf.Locations), sarifFlowLimit)
				}
			}
		}
		if len(res.Locations) == 0 {
			return fmt.Errorf("writing SARIF: %s %q has no location in the repository at %s, and neither does go.work, go.mod, or fipsy.hcl", res.RuleID, firstSentence(res.Message.Text), t.repo)
		}
	}

	driver := sarifDriver{Name: "fipsy", Version: r.Fipsy.Version, InformationURI: fipsyURI, Rules: rules.rules}
	if driver.Rules == nil {
		driver.Rules = []sarifRule{} // code scanning requires the array.
	}
	if semver.Canonical(r.Fipsy.Version) == r.Fipsy.Version {
		driver.SemanticVersion = strings.TrimPrefix(r.Fipsy.Version, "v")
	}
	log := sarifLog{
		Schema: sarifSchema, Version: sarifVersion,
		Runs: []sarifRun{{
			Tool: sarifTool{Driver: driver},
			OriginalURIBaseIDs: map[string]sarifArtifactLoc{
				sarifRoot: {Description: &sarifText{Text: "The root of the repository that holds the scanned directory, or that directory when it's in no repository."}},
			},
			ColumnKind: "unicodeCodePoints",
			Results:    results,
		}},
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(log)
}

// useResult fills in res for u: a use in the scanned packages at its own
// position, and a dependency's use, whose file code scanning can't show, at
// the last step of its path in the repository, with the path as a code flow.
func useResult(res *sarifResult, t sarifTree, u policy.Use) {
	fn := u.Function
	if u.Argument != "" {
		fn += " with " + u.Argument
	}
	at := fmt.Sprintf("%s:%d:%d", u.File, u.Line, u.Column)
	l, ok := t.location(u.File, u.Line, u.Column, identWidth(u.Function), "")
	switch {
	case ok:
		res.Message.Text = fmt.Sprintf("%s (%s). %s", fn, u.Class, u.Message)
		res.Locations = []sarifLocation{l}
	case u.Reach == "":
		// A scanned package's file outside the repository, such as a
		// workspace module's elsewhere, or a position a //line directive
		// moved off the file.
		res.Message.Text = fmt.Sprintf("%s (%s) at %s. %s", fn, u.Class, at, u.Message)
		res.Locations = t.fallbackLocation("The use is at " + at + ", which isn't a line of a file in the repository.")
	default:
		// An unproven use has no path from an entry point: its path starts
		// at code fipsy can't follow.
		reaches := "which this code reaches"
		outside := "reached from code outside the repository"
		if u.Reach == policy.ReachUnproven {
			reaches = "which no entry point is shown to reach, but which code fipsy can't follow, such as a //go:linkname or cgo //export function, may reach from here"
			outside = "and no entry point is shown to reach it, but code fipsy can't follow may"
		}
		res.Message.Text = fmt.Sprintf("%s (%s) in %s, at %s, %s. %s", fn, u.Class, cmp.Or(u.Module, u.Package), at, reaches, u.Message)
		var flow []sarifFlowLocation
		for _, st := range u.Path {
			step := st.Edge + " " + st.Name
			// An unproven path starts at code fipsy can't follow calls,
			// not at an entry point.
			if u.Reach == policy.ReachUnproven && st.Edge == reach.EdgeRoot {
				step = "code fipsy can't follow may call " + st.Name
			}
			if l, ok := t.location(st.File, st.Line, st.Column, identWidth(st.Name), step); ok {
				flow = append(flow, sarifFlowLocation{Location: l})
			}
		}
		if len(flow) > 0 {
			last := flow[len(flow)-1].Location
			last.Message = &sarifText{Text: "Reaches " + u.Function + " at " + at + "."}
			res.Locations = []sarifLocation{last}
			res.CodeFlows = []sarifCodeFlow{{ThreadFlows: []sarifThreadFlow{{Locations: flow}}}}
		} else {
			res.Locations = t.fallbackLocation("The use is at " + at + ", " + outside + ".")
		}
	}
}

// buildKeys are the godebug keys that decide a build check, so the check's
// result can be at the line that sets one.
var buildKeys = map[string]string{"fips-mode-off": "fips140", "fips-mode-only": "fips140", "custom-rand": "cryptocustomrand"}

// buildLocation returns where f, a build check of main package p, is
// decided: the last godebug line for its key, which overrides the others,
// or else the fallback file, such as go.mod.
func buildLocation(t sarifTree, p scanPackage, f policy.Finding) []sarifLocation {
	if key, ok := buildKeys[f.Rule]; ok {
		for _, l := range slices.Backward(p.GoDebug) {
			if l.Key != key {
				continue
			}
			if loc, ok := t.location(l.File, l.Line, 1, 1, ""); ok {
				return []sarifLocation{loc}
			}
			break
		}
	}
	return t.fallbackLocation("")
}

// sarifDescriptor returns a rule's descriptor. text is its reason or check,
// and source its primary source, a URL with a section after a space, or
// text.
func sarifDescriptor(id, text, source, level, tag string) sarifRule {
	tags := []string{"fips-140-3"}
	if tag != "" {
		tags = append(tags, tag)
	}
	severity := level
	if level == "note" {
		severity = "recommendation"
	}
	r := sarifRule{
		ID: id, Name: id,
		ShortDescription:     sarifText{Text: truncate(firstSentence(text), sarifTextLimit)},
		FullDescription:      sarifText{Text: truncate(text, sarifTextLimit)},
		Help:                 sarifHelp{Text: text + "\n\nSource: " + source, Markdown: md(text) + "\n\nSource: " + mdSource(source)},
		DefaultConfiguration: sarifConfig{Level: level},
		Properties:           sarifRuleProps{Tags: tags, ProblemSeverity: severity},
	}
	if url, _, _ := strings.Cut(source, " "); strings.HasPrefix(url, "https://") {
		r.HelpURI = url
	}
	return r
}

// sarifLevel is a build check's level in SARIF.
func sarifLevel(level string) string {
	if level == policy.LevelWarn {
		return "warning"
	}
	return "error"
}

// firstSentence returns s up to the end of its first sentence: a period
// followed by a space, or all of s.
func firstSentence(s string) string {
	if i := strings.Index(s, ". "); i >= 0 {
		return s[:i+1]
	}
	return s
}

// truncate returns s cut to n characters, ending in an ellipsis when it's
// cut.
func truncate(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n-1]) + "…"
}

// identWidth returns the length of the identifier a use of fn is at: its
// last name, such as Sum for crypto/md5.Sum or Sign for
// (*crypto/ecdsa.PrivateKey).Sign. A name that isn't an identifier, such as
// a function literal's, has width 1.
func identWidth(fn string) int {
	name := fn[strings.LastIndexByte(fn, '.')+1:]
	if name == "" || !strings.ContainsFunc(name, unicode.IsLetter) || strings.ContainsFunc(name, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '_' }) {
		return 1
	}
	return utf8.RuneCountInString(name)
}
