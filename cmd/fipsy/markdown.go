package main

import (
	"cmp"
	"fmt"
	"io"
	"maps"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/YakDriver/fipsy/internal/policy"
	"github.com/YakDriver/fipsy/internal/reach"
)

// The Markdown reports are audit summaries for readers outside engineering.
// They're written from the same report values as JSON and text, so the
// formats can't disagree, and every finding and waiver in the JSON is in
// them. Text from scanned source, such as a waiver's reason or a file name,
// is escaped, so it can't add formatting, HTML, or links with hidden
// targets.

// disclaimer opens every Markdown report. It keeps the line AGENTS.md draws:
// modules are validated, and only a program's owner can claim that it uses
// one correctly.
const disclaimer = "fipsy gathers evidence about how a Go program uses cryptography and compares it with a FIPS 140-3 policy. It doesn't certify or validate the program. The Go Cryptographic Module is what CMVP validates. A program can use it, and only the program's owner can claim that it uses it correctly. This report is evidence for that claim, within the scope and limitations it states.\n\n"

// classMeanings say what each class of use means (docs/design/initial.md,
// Classification).
var classMeanings = map[string]string{
	policy.ClassNotAllowed:    "A module algorithm used in a way the Security Policy forbids.",
	policy.ClassOutsideModule: "Cryptography the module doesn't provide.",
	policy.ClassUnknown:       "A value that decides the class isn't known statically.",
	policy.ClassUnassessed:    "No rule flags the use, and fipsy has no basis to call it approved.",
	policy.ClassApproved:      "An approved service of the module, with every deciding argument known and allowed.",
}

// evidenceLimits say what each evidence kind shows and doesn't
// (docs/design/initial.md, Evidence).
var evidenceLimits = map[string]string{
	"declared":                "Build settings the go command records or computes: GOFIPS140, DefaultGODEBUG, the platform, cgo, tags, and GOEXPERIMENT. They don't show a GODEBUG set when the program runs.",
	policy.EvidenceReferenced: "A reference to a cryptography function in the source of a scanned package or a dependency. By itself, it doesn't show whether the program reaches or calls it.",
	policy.EvidenceReachable:  "A path in the source from an entry point to a dependency's use, through calls, function references, package variables, and the methods of the types the code uses. It overapproximates: the program may never take the path, for example because of its input or its configuration. A `crypto/fips140.Enabled()` guard is folded only as Scope says.",
	policy.EvidenceLinked:     "Functions linked into the binary. Being linked doesn't mean a function runs, and a binary doesn't show how a function is called.",
	policy.EvidenceObserved:   "A panic under GODEBUG=fips140=only whose call site is the use. It underapproximates: a run shows only what its tests execute, an error has no stack, so it gives a use no evidence, and code can swallow an error. Go describes fips140=only as a best-effort testing mode that may have false positives or false negatives.",
}

var mdEscaper = strings.NewReplacer(
	`\`, `\\`, "`", "\\`", "*", `\*`, "_", `\_`, "[", `\[`, "]", `\]`, "~", `\~`, "#", `\#`,
	"&", "&amp;", "<", "&lt;", ">", "&gt;", "\r", " ", "\n", " ",
)

// md escapes s for Markdown text. A table cell escapes | too (mdTable).
func md(s string) string {
	return mdEscaper.Replace(s)
}

var backticks = regexp.MustCompile("`+")

// mdCode returns s as a code span. Its fence is longer than any run of
// backticks in s, and a space pads s when it starts or ends with one.
func mdCode(s string) string {
	s = strings.NewReplacer("\r", " ", "\n", " ").Replace(s)
	fence := "`"
	for _, run := range backticks.FindAllString(s, -1) {
		if len(run) >= len(fence) {
			fence = strings.Repeat("`", len(run)+1)
		}
	}
	if strings.HasPrefix(s, "`") || strings.HasSuffix(s, "`") {
		s = " " + s + " "
	}
	return fence + s + fence
}

// mdSource links a rule's source, "URL" or "URL section", as its section
// or "source". A source with no URL, such as a section of an unknown
// module's Security Policy, is text.
func mdSource(source string) string {
	if !strings.HasPrefix(source, "https://") {
		return md(source)
	}
	url, section, _ := strings.Cut(source, " ")
	return "[" + md(cmp.Or(section, "source")) + "](" + strings.NewReplacer(" ", "%20", "(", "%28", ")", "%29").Replace(url) + ")"
}

// mdTable writes a table. Cells are Markdown already, and | is escaped in
// each, which GFM undoes inside code spans too.
func mdTable(b *strings.Builder, header []string, rows [][]string) {
	row := func(cells []string) {
		b.WriteString("|")
		for _, c := range cells {
			b.WriteString(" " + strings.ReplaceAll(c, "|", `\|`) + " |")
		}
		b.WriteString("\n")
	}
	row(header)
	b.WriteString("|" + strings.Repeat("---|", len(header)) + "\n")
	for _, r := range rows {
		row(r)
	}
	b.WriteString("\n")
}

// mdDetails wraps a long list in a collapsed section, so the summary stays
// readable and the detail is a click away.
func mdDetails(b *strings.Builder, summary string, body func()) {
	fmt.Fprintf(b, "<details>\n<summary>%s</summary>\n\n", summary)
	body()
	b.WriteString("</details>\n\n")
}

// plural returns one when n is 1, and many otherwise.
func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// shellQuote quotes s for a POSIX shell, unless it needs no quotes.
func shellQuote(s string) string {
	if s != "" && strings.Trim(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_./:=,@+-") == "" {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// workspaceValue returns the shell value of GOWORK that repeats a scan's
// workspace: off, or the go.work file. The go command needs an absolute
// GOWORK, so a relative file is under "$PWD", the directory the scan ran in.
func workspaceValue(gowork string) string {
	if gowork == "off" || filepath.IsAbs(gowork) {
		return shellQuote(gowork)
	}
	return `"$PWD/` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, "$", `\$`, "`", "\\`").Replace(gowork) + `"`
}

// mdFence writes s as a fenced code block, with a fence longer than any run
// of backticks in s.
func mdFence(b *strings.Builder, lang, s string) {
	fence := "```"
	for _, run := range backticks.FindAllString(s, -1) {
		if len(run) >= len(fence) {
			fence = strings.Repeat("`", len(run)+1)
		}
	}
	fmt.Fprintf(b, "%s%s\n%s\n%s\n\n", fence, lang, s, fence)
}

func mdModule(b *strings.Builder, m *policy.Module, gofips140 string) {
	b.WriteString("### Module\n\n")
	if m == nil {
		fmt.Fprintf(b, "None. GOFIPS140=%s doesn't name a module version fipsy knows, so no use is approved, and rules whose class depends on the module are unknown.\n\n", mdCode(orUnset(gofips140)))
		return
	}
	fmt.Fprintf(b, "- **Version:** %s, from snapshot %s\n", mdCode(m.Version), mdCode(m.Snapshot))
	fmt.Fprintf(b, "- **CMVP certificate:** [#%s](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/%s), %s, sunset %s\n", md(m.CMVP), m.CMVP, md(m.Status), md(m.Sunset))
	fmt.Fprintf(b, "- **CAVP certificates:** %s\n", md(strings.Join(m.CAVP, ", ")))
	fmt.Fprintf(b, "- **Security Policy:** [%s](%s)\n", md(m.CMVP), m.Source)
	fmt.Fprintf(b, "- **Caveat:** %s\n\n", md(m.Caveat))
}

func mdTarget(b *strings.Builder, s policy.Settings) {
	b.WriteString("### Target build\n\n")
	fmt.Fprintf(b, "- **Go:** %s\n", mdCode(s.GoVersion))
	fmt.Fprintf(b, "- **Platform:** %s\n", mdCode(s.GOOS+"/"+s.GOARCH))
	if s.ArchFeatureVar != "" {
		fmt.Fprintf(b, "- **%s:** %s\n", md(s.ArchFeatureVar), mdCode(orUnset(s.ArchFeature)))
	}
	fmt.Fprintf(b, "- **GOFIPS140:** %s\n", mdCode(orUnset(s.GOFIPS140)))
	fmt.Fprintf(b, "- **CGO_ENABLED:** %s\n", mdCode(orUnset(s.CGOEnabled)))
	if s.Tags != "" {
		fmt.Fprintf(b, "- **Tags:** %s\n", mdCode(s.Tags))
	}
	if s.GOEXPERIMENT != "" {
		fmt.Fprintf(b, "- **GOEXPERIMENT:** %s\n", mdCode(s.GOEXPERIMENT))
	}
	b.WriteString("\n")
}

func mdScope(b *strings.Builder, in, out []scopeItem) {
	b.WriteString("### Covered\n\n")
	for _, s := range in {
		fmt.Fprintf(b, "- **%s.** %s\n", md(s.Item), md(s.Reason))
	}
	b.WriteString("\n### Not covered\n\n")
	for _, s := range out {
		fmt.Fprintf(b, "- **%s.** %s\n", md(s.Item), md(s.Reason))
	}
	b.WriteString("\n")
}

func mdCriteria(b *strings.Builder, c criteria, module string) {
	b.WriteString("## Criteria\n\n")
	target := "an unknown module"
	if module != "" {
		target = "module " + mdCode(module)
	}
	var approved, other []policy.Rule
	for _, r := range slices.Concat(c.Uses, c.Linked) {
		if r.Class == policy.ClassApproved {
			approved = append(approved, r)
		} else if !slices.ContainsFunc(other, func(o policy.Rule) bool { return o.ID == r.ID }) {
			other = append(other, r)
		}
	}
	applied := count(len(c.Build), "build check") + " and " + count(len(other), "rule")
	if len(approved) > 0 {
		applied = count(len(c.Build), "build check") + ", " + count(len(other), "rule") + ", and " + count(len(approved), "approved service")
	}
	fmt.Fprintf(b, "fipsy applied %s for %s. Each cites its primary source.\n\n", applied, target)
	if len(approved) > 0 {
		b.WriteString("### Approved services\n\n")
		b.WriteString("A use is approved only when its function is listed here for the target's module, and every argument check that covers it passed.\n\n")
		var rows [][]string
		for _, r := range approved {
			fns := make([]string, len(r.Functions))
			for i, f := range r.Functions {
				fns[i] = mdCode(f)
			}
			rows = append(rows, []string{mdCode(r.ID), mdCode(r.Package), strings.Join(fns, ", "), md(r.Reason), mdSource(r.Source)})
		}
		mdTable(b, []string{"ID", "Package", "Functions", "Service", "Source"}, rows)
	}
	mdDetails(b, count(len(c.Build), "build check"), func() {
		var rows [][]string
		for _, r := range c.Build {
			rows = append(rows, []string{mdCode(r.ID), md(r.Level), md(r.Check), mdSource(r.Source)})
		}
		mdTable(b, []string{"ID", "Level", "Check", "Source"}, rows)
	})
	mdDetails(b, count(len(other), "rule"), func() {
		var rows [][]string
		for _, r := range other {
			rows = append(rows, []string{mdCode(r.ID), md(r.Class), md(r.Reason), mdSource(r.Source)})
		}
		mdTable(b, []string{"ID", "Class", "Reason", "Source"}, rows)
	})
	if len(c.Run) > 0 {
		mdDetails(b, count(len(c.Run), "run check"), func() {
			var rows [][]string
			for _, r := range c.Run {
				rows = append(rows, []string{mdCode(r.ID), md(r.Level), md(r.Check), mdSource(r.Source)})
			}
			mdTable(b, []string{"ID", "Level", "Check", "Source"}, rows)
		})
	}
	var exempt [][]string
	for _, r := range other {
		for _, e := range r.Exempt {
			exempt = append(exempt, []string{mdCode(e.Type), mdCode(r.ID), md(e.Reason), mdSource(e.Source)})
		}
	}
	if len(exempt) > 0 {
		mdDetails(b, count(len(exempt), "exempt type"), func() {
			b.WriteString("These types implement an interface that a rule covers, but they aren't cryptography, or they only wrap cryptography that a rule classifies where it's made.\n\n")
			mdTable(b, []string{"Type", "Rule", "Reason", "Source"}, exempt)
		})
	}
}

func mdBuildFindings(b *strings.Builder, findings []policy.Finding) {
	if len(findings) == 0 {
		b.WriteString("No build findings.\n\n")
		return
	}
	var rows [][]string
	for _, f := range findings {
		rows = append(rows, []string{md(f.Level), mdCode(f.Rule), md(f.Message), md(strings.Join(f.Evidence, ", ")), mdSource(f.Source)})
	}
	mdTable(b, []string{"Level", "Rule", "Finding", "Evidence", "Source"}, rows)
}

// mdLimitations writes what each evidence kind can show, and for a scan,
// which classifies uses, what approved means.
func mdLimitations(b *strings.Builder, kinds []string, m *policy.Module, notes []string, uses bool) {
	b.WriteString("## Limitations\n\n")
	b.WriteString("Each result names the kinds of evidence behind it. Each kind shows something different:\n\n")
	for _, k := range kinds {
		fmt.Fprintf(b, "- **%s:** %s\n", md(k), md(evidenceLimits[k]))
	}
	b.WriteString("\n")
	if uses {
		b.WriteString("`approved` rests on the module's Security Policy and CAVP certificates. It says a use is an approved service of the module, not that the program runs in FIPS 140-3 mode: the build checks cover that.")
		if m != nil {
			b.WriteString(" The certificate's caveat, under Scope, applies too.")
		}
		b.WriteString("\n\n")
	}
	if len(notes) > 0 {
		b.WriteString("Notes:\n\n")
	}
	for _, n := range notes {
		fmt.Fprintf(b, "- %s\n", md(n))
	}
	if len(notes) > 0 {
		b.WriteString("\n")
	}
}

func useLocation(u policy.Use) string {
	return mdCode(fmt.Sprintf("%s:%d:%d", u.File, u.Line, u.Column))
}

func useFunction(u policy.Use) string {
	s := mdCode(u.Function)
	if u.Argument != "" {
		s += " with " + mdCode(u.Argument)
	}
	if u.Direction != "" {
		s += " (" + md(u.Direction) + ")"
	}
	return s
}

// counted reports whether a use is counted by package and function rather
// than listed: an approved or unassessed use that doesn't fail the scan.
// A dependency's use that no entry point reaches is counted by module.
func counted(u policy.Use, failOn []string) bool {
	return (u.Class == policy.ClassApproved || u.Class == policy.ClassUnassessed) && !slices.Contains(failOn, u.Class)
}

// mdTraces writes where the arguments of each use that argument checks
// read came from, by class, collapsed. A dependency's uses that don't run
// are counted by module instead.
func mdTraces(b *strings.Builder, uses []policy.Use) {
	b.WriteString("### Argument traces\n\n")
	byClass := map[string][][]string{}
	for _, u := range uses {
		if len(u.Traces) == 0 || notRun(u) {
			continue
		}
		for _, t := range u.Traces {
			steps := make([]string, len(t.Steps))
			for i, st := range t.Steps {
				steps[i] = mdCode(st.Expr) + " at " + mdCode(fmt.Sprintf("%s:%d", st.File, st.Line))
			}
			byClass[u.Class] = append(byClass[u.Class], []string{useLocation(u), mdCode(u.Rule), mdCode(u.Function), md(t.Argument), strings.Join(steps, " ← "), md(t.Stopped)})
		}
	}
	if len(byClass) == 0 {
		b.WriteString("No use has an argument check that read a call's arguments.\n\n")
		return
	}
	b.WriteString("Where each argument of a call that argument checks read came from: the argument at the call, then the value assigned to each local variable fipsy followed, to the expression that made it. Stopped says why fipsy didn't follow the last step, as for a parameter.\n\n")
	for _, class := range policy.Classes {
		rows := byClass[class]
		if len(rows) == 0 {
			continue
		}
		mdDetails(b, fmt.Sprintf("%s: %s", class, count(len(rows), "argument")), func() {
			mdTable(b, []string{"Location", "Rule", "Function", "Argument", "Trace", "Stopped"}, rows)
		})
	}
}

// mdPath writes a path from an entry point as code spans joined by arrows,
// with how each step after the first is reached unless it's a call.
func mdPath(steps []policy.Step) string {
	var parts []string
	for i, st := range steps {
		p := mdCode(st.Name)
		if i > 0 && st.Edge != reach.EdgeCalls {
			p = md(st.Edge) + " " + p
		}
		parts = append(parts, p)
	}
	return strings.Join(parts, " → ")
}

func (r scanReport) markdown(w io.Writer) error {
	var b strings.Builder
	in := r.Inputs
	if r.Run != nil {
		b.WriteString("# fipsy run report\n\n")
	} else {
		b.WriteString("# fipsy scan report\n\n")
	}
	b.WriteString(disclaimer)

	// Summary.
	b.WriteString("## Summary\n\n")
	fmt.Fprintf(&b, "**Subject:** %s.\n\n", md(r.Subject.String()))
	pkgs, uses := r.failingPackages(), r.failingUses()
	failOn := cmp.Or(strings.Join(in.FailOn, ", "), "no class")
	if r.failed() {
		b.WriteString("**Result: fail.** The scan fails because:\n\n")
		for _, p := range pkgs {
			var rules []string
			for _, f := range p.Findings {
				if f.Level == policy.LevelFail {
					rules = append(rules, mdCode(f.Rule))
				}
			}
			fmt.Fprintf(&b, "- Main package %s fails %s: %s.\n", mdCode(p.Package), count(len(rules), "build check"), strings.Join(rules, ", "))
		}
		var rules []string
		for _, f := range r.TargetFindings {
			if f.Level == policy.LevelFail {
				rules = append(rules, mdCode(f.Rule))
			}
		}
		if len(rules) > 0 {
			fmt.Fprintf(&b, "- The target fails %s: %s.\n", count(len(rules), "build check"), strings.Join(rules, ", "))
		}
		if len(uses) > 0 {
			fmt.Fprintf(&b, "- %s %s a class the policy fails on (%s).\n", count(len(uses), "unwaived use"), plural(len(uses), "has", "have"), md(failOn))
		}
		if len(r.Waivers) > 0 {
			fmt.Fprintf(&b, "- %s %s a problem.\n", count(len(r.Waivers), "waiver"), plural(len(r.Waivers), "has", "have"))
		}
		if r.runFails() {
			n := 0
			for _, f := range r.Run.Failures {
				if len(f.Findings) > 0 {
					n++
				}
			}
			fmt.Fprintf(&b, "- %s under fips140=only %s a run check.\n", count(n, "failure"), plural(n, "fails", "fail"))
		}
		b.WriteString("\n")
	} else {
		fmt.Fprintf(&b, "**Result: pass.** No build check fails, no unwaived use has a class the policy fails on (%s), and every waiver is valid and matches a use.", md(failOn))
		if r.Run != nil {
			b.WriteString(" No failure under fips140=only fails a run check.")
		}
		b.WriteString("\n\n")
	}
	var rows [][]string
	for _, c := range r.Summary {
		fails := "no"
		switch {
		case c.Class == policy.ClassApproved:
			fails = "never"
		case slices.Contains(in.FailOn, c.Class):
			fails = "yes"
		}
		rows = append(rows, []string{mdCode(c.Class), md(classMeanings[c.Class]), strconv.Itoa(c.Uses), strconv.Itoa(c.Waived), strconv.Itoa(c.Verified), strconv.Itoa(c.Unreachable), strconv.Itoa(c.Guarded), strconv.Itoa(c.Through), fails})
	}
	mdTable(&b, []string{"Class", "Meaning", "Uses", "Waived", "Verified", "Unreachable", "Guarded", "Through an implementation", "Fails unwaived"}, rows)
	b.WriteString("Verified uses are waived uses that the program's owner checked are approved services, which fipsy couldn't decide. Unreachable uses are a dependency's uses that no entry point reaches. Guarded uses, in the scanned packages or a dependency, run only outside FIPS 140-3 mode, behind a `crypto/fips140.Enabled()` guard. Neither fails. Uses through an implementation are a dependency's that the entry points reach only through a package that a rule classifies as outside the module in full, such as `github.com/ProtonMail/go-crypto`, and they fail with that package's use.\n\n")

	// Scope.
	b.WriteString("## Scope\n\n")
	mdTarget(&b, r.Target)
	mdModule(&b, r.Module, r.Target.GOFIPS140)
	mdScope(&b, r.Scope.In, r.Scope.Out)
	mdDetails(&b, fmt.Sprintf("%s in %s", count(len(r.Scope.Packages), "package"), count(len(r.Scope.Modules), "module")), func() {
		b.WriteString("Modules:\n\n")
		for _, m := range r.Scope.Modules {
			fmt.Fprintf(&b, "- %s\n", mdCode(m))
		}
		b.WriteString("\nPackages:\n\n")
		for _, p := range r.Scope.Packages {
			fmt.Fprintf(&b, "- %s\n", mdCode(p))
		}
		b.WriteString("\n")
	})
	if len(r.Scope.Dependencies) > 0 {
		mdDetails(&b, fmt.Sprintf("%s in %s", count(len(r.Scope.Dependencies), "dependency package"), count(len(r.Scope.DependencyModules), "module")), func() {
			b.WriteString("Modules. The JSON report lists the packages.\n\n")
			for _, m := range r.Scope.DependencyModules {
				fmt.Fprintf(&b, "- %s\n", mdCode(m))
			}
			b.WriteString("\n")
		})
	}

	mdCriteria(&b, r.Criteria, moduleVersion(r.Module))

	// Results.
	b.WriteString("## Results\n\n")
	b.WriteString("### Build settings\n\n")
	if len(r.Packages) == 0 {
		b.WriteString("No main package matches the patterns. A library's importer chooses its build settings.\n\n")
		if len(r.TargetFindings) > 0 {
			mdBuildFindings(&b, r.TargetFindings)
		}
	}
	for _, p := range r.Packages {
		fmt.Fprintf(&b, "#### %s\n\n", mdCode(p.Package))
		fmt.Fprintf(&b, "DefaultGODEBUG: %s\n\n", mdCode(orUnset(p.DefaultGODEBUG)))
		for _, l := range p.GoDebug {
			fmt.Fprintf(&b, "- %s at %s\n", mdCode(l.Key+"="+l.Value), mdCode(fmt.Sprintf("%s:%d", l.File, l.Line)))
		}
		if len(p.GoDebug) > 0 {
			b.WriteString("\n")
		}
		mdBuildFindings(&b, p.Findings)
	}

	b.WriteString("### Findings\n\n")
	fmt.Fprintf(&b, "Every use whose class is a finding, or that the policy fails on, by position, the scanned packages' first. Evidence: %s, and %s for a dependency's use that an entry point reaches.\n\n", policy.EvidenceReferenced, policy.EvidenceReachable)
	rows = nil
	byFunc := map[string]map[[3]string]int{}
	unreachable, guarded := map[[3]string]int{}, map[[4]string]int{}
	through := throughUses(r.Uses)
	var paths []policy.Use
	for _, u := range r.Uses {
		if u.Through != nil {
			continue
		}
		// A waived one is under Exceptions too.
		switch u.Reach {
		case policy.ReachNo:
			unreachable[[3]string{u.Module, u.Class, u.Function}]++
			continue
		case policy.ReachGuarded:
			guarded[[4]string{u.Module, u.Class, u.Function, guardSite(u)}]++
			continue
		}
		if counted(u, in.FailOn) {
			if byFunc[u.Class] == nil {
				byFunc[u.Class] = map[[3]string]int{}
			}
			byFunc[u.Class][[3]string{u.Package, u.Rule, u.Function}]++
			continue
		}
		waived := ""
		if u.Waived != nil {
			waived = md(u.Waived.Category)
		}
		reached := md(u.Reach)
		if len(r.Scope.EntryPoints) > 1 && len(u.EntryPoints) > 0 {
			reached += " from " + md(strings.Join(u.EntryPoints, ", "))
		}
		finding := md(u.Message) + " " + mdSource(u.Source)
		if n := len(through[throughOf(u)]); n > 0 {
			finding += fmt.Sprintf(" Only through this implementation: %s, under [Uses through an implementation](#uses-through-an-implementation).", count(n, "more failing use"))
		}
		rows = append(rows, []string{useLocation(u), mdCode(u.Class), mdCode(u.Rule), useFunction(u), finding, reached, waived})
		if len(u.Path) > 0 || u.Reach == policy.ReachUnproven {
			paths = append(paths, u)
		}
	}
	if len(rows) == 0 {
		b.WriteString("No findings.\n\n")
	} else {
		mdTable(&b, []string{"Location", "Class", "Rule", "Use", "Finding", "Reach", "Waived"}, rows)
	}

	b.WriteString("### Findings by feature\n\n")
	if counts := r.featureCounts(); len(counts) == 0 {
		b.WriteString("No use fails.\n\n")
	} else {
		b.WriteString("The failing uses, by the package of the owner's code that brings each one in: a scanned package's own, or for a dependency's use, the last package of the owner's on its path, or the first package of a path that starts in a dependency. The JSON report gives each use's `feature`.\n\n")
		header := []string{"Package", "Failing"}
		for _, class := range in.FailOn {
			header = append(header, mdCode(class))
		}
		rows = nil
		for _, c := range counts {
			pkg := "no path"
			switch {
			case c.dependency:
				pkg = mdCode(c.pkg) + " (dependency)"
			case c.pkg != "":
				pkg = mdCode(c.pkg)
			}
			row := []string{pkg, strconv.Itoa(c.total)}
			for _, class := range in.FailOn {
				row = append(row, strconv.Itoa(c.byClass[class]))
			}
			rows = append(rows, row)
		}
		mdTable(&b, header, rows)
	}

	b.WriteString("### Dependency paths\n\n")
	if len(paths) == 0 {
		b.WriteString("No dependency finding.\n\n")
	} else {
		b.WriteString("A shortest path from an entry point to each dependency finding. An unproven use starts from code fipsy can't follow, or has no path when fipsy has no summary of its function.\n\n")
		for _, u := range paths {
			fmt.Fprintf(&b, "- %s, %s: %s\n", useLocation(u), useFunction(u), cmp.Or(mdPath(u.Path), "no path"))
		}
		b.WriteString("\n")
	}

	b.WriteString("### Unreachable dependency uses\n\n")
	if len(unreachable) == 0 {
		b.WriteString("None.\n\n")
	} else {
		b.WriteString("A dependency's uses that no entry point reaches, by module. They don't fail. The JSON report gives each use's position.\n\n")
		rows = nil
		for _, k := range slices.SortedFunc(maps.Keys(unreachable), func(a, b [3]string) int {
			return cmp.Or(strings.Compare(a[0], b[0]), strings.Compare(a[1], b[1]), strings.Compare(a[2], b[2]))
		}) {
			rows = append(rows, []string{mdCode(k[0]), mdCode(k[1]), mdCode(k[2]), strconv.Itoa(unreachable[k])})
		}
		mdTable(&b, []string{"Module", "Class", "Function", "Uses"}, rows)
	}

	b.WriteString("### Uses through an implementation\n\n")
	if len(through) == 0 {
		b.WriteString("None.\n\n")
	} else {
		b.WriteString("A dependency's uses that the entry points reach only through an implementation, a package that a rule classifies as outside the module in full, by the implementation's use. Replacing or guarding it removes them, so they fail with its use and not on their own, and its waiver covers them. The JSON report gives each use's `through`.\n\n")
		rows = nil
		for _, k := range slices.SortedFunc(maps.Keys(through), compareThrough) {
			for _, u := range through[k] {
				rows = append(rows, []string{mdCode(k.Module) + " " + mdCode(k.Rule) + " at " + mdCode(fmt.Sprintf("%s:%d", k.File, k.Line)), useLocation(u), mdCode(u.Class), mdCode(u.Rule), useFunction(u)})
			}
		}
		mdTable(&b, []string{"Module", "Location", "Class", "Rule", "Use"}, rows)
	}

	b.WriteString("### Guarded uses\n\n")
	if len(guarded) == 0 {
		b.WriteString("None.\n\n")
	} else {
		b.WriteString("Uses, in the scanned packages or a dependency, that run only outside FIPS 140-3 mode, by module and the `crypto/fips140.Enabled()` guard that skips them. They don't fail. The JSON report gives each use's position and path.\n\n")
		rows = nil
		for _, k := range slices.SortedFunc(maps.Keys(guarded), func(a, b [4]string) int {
			return cmp.Or(strings.Compare(a[0], b[0]), strings.Compare(a[1], b[1]), strings.Compare(a[2], b[2]), strings.Compare(a[3], b[3]))
		}) {
			rows = append(rows, []string{mdCode(k[0]), mdCode(k[1]), mdCode(k[2]), mdCode(k[3]), strconv.Itoa(guarded[k])})
		}
		mdTable(&b, []string{"Module", "Class", "Function", "Guard", "Uses"}, rows)
	}

	mdTraces(&b, r.Uses)

	if r.Run != nil {
		r.runMarkdown(&b)
	}

	b.WriteString("### Waiver problems\n\n")
	if len(r.Waivers) == 0 {
		b.WriteString("None.\n\n")
	} else {
		rows = nil
		for _, wf := range r.Waivers {
			rows = append(rows, []string{mdCode(fmt.Sprintf("%s:%d:%d", wf.File, wf.Line, wf.Column)), mdCode(wf.Rule), md(wf.Message)})
		}
		mdTable(&b, []string{"Location", "Rule", "Problem"}, rows)
	}

	for _, class := range []string{policy.ClassApproved, policy.ClassUnassessed} {
		fmt.Fprintf(&b, "### %s uses\n\n", strings.ToUpper(class[:1])+class[1:])
		groups := byFunc[class]
		if len(groups) == 0 {
			if slices.Contains(in.FailOn, class) {
				b.WriteString("Listed under Findings, because the policy fails on them.\n\n")
			} else {
				b.WriteString("None.\n\n")
			}
			continue
		}
		b.WriteString("By package and function. The JSON report gives each use's position.\n\n")
		rows = nil
		for _, k := range slices.SortedFunc(maps.Keys(groups), func(a, b [3]string) int {
			return cmp.Or(strings.Compare(a[0], b[0]), strings.Compare(a[1], b[1]), strings.Compare(a[2], b[2]))
		}) {
			rows = append(rows, []string{mdCode(k[0]), mdCode(k[1]), mdCode(k[2]), strconv.Itoa(groups[k])})
		}
		mdTable(&b, []string{"Package", "Rule", "Function", "Uses"}, rows)
	}

	// Exceptions.
	b.WriteString("## Exceptions\n\n")
	var verified, accepted [][]string
	for _, u := range r.Uses {
		w := u.Waived
		if w == nil {
			continue
		}
		at := mdCode(fmt.Sprintf("%s:%d", w.File, w.Line))
		owner, expires := "none: a comment", ""
		if w.Name != "" {
			at = mdCode(w.Name) + " at " + at
			owner, expires = md(w.Owner), md(w.Expires)
		}
		row := []string{at, md(w.Category), md(w.Reason), owner, expires, useLocation(u), useFunction(u), mdCode(u.Class)}
		if w.Category == policy.CategoryVerified {
			verified = append(verified, row)
		} else {
			accepted = append(accepted, row)
		}
	}
	if len(verified)+len(accepted) == 0 {
		b.WriteString("No use is waived.\n\n")
	} else {
		fmt.Fprintf(&b, "A waived use keeps its class and is listed under Results too. A waiver is a `//fipsy:waive` comment, which gives a category and a reason, or a waiver block in the config, which gives an owner and may expire. Expiry was checked against %s.\n\n", mdCode(in.Date))
		header := []string{"Waiver", "Category", "Reason", "Owner", "Expires", "Use at", "Use", "Class"}
		b.WriteString("### Verified approved\n\n")
		if len(verified) == 0 {
			b.WriteString("None.\n\n")
		} else {
			b.WriteString("Uses that the program's owner checked are approved services of the module, where fipsy couldn't decide. The reason gives the evidence.\n\n")
			mdTable(&b, header, verified)
		}
		b.WriteString("### Other waivers\n\n")
		if len(accepted) == 0 {
			b.WriteString("None.\n\n")
		} else {
			b.WriteString("Uses that aren't approved services, or that fipsy couldn't decide, which the program's owner accepts for the reason given.\n\n")
			mdTable(&b, header, accepted)
		}
	}

	kinds := []string{"declared", policy.EvidenceReferenced, policy.EvidenceReachable}
	if r.Run != nil {
		kinds = append(kinds, policy.EvidenceObserved)
	}
	mdLimitations(&b, kinds, r.Module, r.Notes, true)

	// Reproduce.
	b.WriteString("## Reproduce\n\n")
	fmt.Fprintf(&b, "- **fipsy:** %s\n", md(r.Fipsy.String()))
	fmt.Fprintf(&b, "- **Go toolchain:** %s\n", mdCode(r.Target.GoVersion))
	fmt.Fprintf(&b, "- **Subject:** %s", md(r.Subject.String()))
	for _, f := range r.Subject.Files {
		fmt.Fprintf(&b, ", %s sha256:%s", mdCode(f.Path), mdCode(f.SHA256))
	}
	fmt.Fprintf(&b, "; go.sum hashes for %d of %s, in the JSON report\n", r.Subject.hashed(), count(len(r.Subject.Modules), "dependency module"))
	fmt.Fprintf(&b, "- **Workspace:** %s\n", mdCode(in.GOWORK))
	fmt.Fprintf(&b, "- **Config:** %s", mdCode(cmp.Or(in.Config, "none")))
	for _, s := range in.Sources {
		fmt.Fprintf(&b, ", %s sha256:%s", mdCode(s.Path), mdCode(s.SHA256))
	}
	b.WriteString("\n")
	tests := "excluded"
	if in.IncludeTests {
		tests = "included"
	}
	fmt.Fprintf(&b, "- **Policy:** fail on %s; test files %s; required module %s; entry points %s (%s)\n", md(failOn), tests, mdCode(cmp.Or(in.Module, "none")), mdCode(in.EntryPoints), md(strings.Join(r.Scope.EntryPoints, ", ")))
	if r.Run == nil {
		b.WriteString("\nRun it in the directory the scan ran in, which is its `-C` directory if it had one: patterns and GOFLAGS paths are relative to it. Use the same source, config, and module cache. The scan runs offline, so the same inputs give the same report.\n\n")
	} else {
		b.WriteString("\nRun it in the directory the scan ran in, which is its `-C` directory if it had one: patterns, GOFLAGS paths, and the stream and profile paths are relative to it, and the tests run there. Use the same source, config, and module cache. The scan runs offline, so the same inputs, stream, and profile give the same report. Tests needn't give the same stream twice, so to repeat a report, save the stream with `--save` and read it with `--from`.\n\n")
	}
	command, err := r.command()
	if err != nil {
		return err
	}
	mdFence(&b, "sh", command)

	_, err = io.WriteString(w, b.String())
	return err
}

// command returns the shell command that repeats the scan, or the run. Every setting
// that chose the source is explicit, even when it's off or empty, so
// neither the shell's environment nor fipsy.hcl can change it: the go
// environment that has no flag, then the target and policy flags.
func (r scanReport) command() (string, error) {
	in, t := r.Inputs, r.Target
	goflags, err := joinQuoted(in.GOFLAGS)
	if err != nil {
		return "", fmt.Errorf("GOFLAGS: %w", err)
	}
	var args []string
	if t.ArchFeatureVar != "" {
		args = append(args, t.ArchFeatureVar+"="+shellQuote(t.ArchFeature))
	}
	args = append(args,
		"GOWORK="+workspaceValue(in.GOWORK),
		"CGO_ENABLED="+shellQuote(t.CGOEnabled),
		"GOEXPERIMENT="+shellQuote(t.GOEXPERIMENT),
		"GOFLAGS="+shellQuote(goflags),
		"fipsy", "scan", "--format", "markdown",
		// go env reports an unset GOFIPS140 as empty, which means off.
		"--gofips140", shellQuote(cmp.Or(t.GOFIPS140, "off")),
		"--goos", shellQuote(t.GOOS), "--goarch", shellQuote(t.GOARCH),
		"--tags", shellQuote(t.Tags),
		"--include-tests="+strconv.FormatBool(in.IncludeTests),
		"--entry-points", shellQuote(in.EntryPoints),
		"--fail-on", shellQuote(strings.Join(in.FailOn, ",")),
		"--date", shellQuote(in.Date),
	)
	if r.Run == nil {
		args = append(args, "--")
		for _, p := range in.Patterns {
			args = append(args, shellQuote(p))
		}
		return strings.Join(args, " "), nil
	}
	// fipsy run's command follows the first "--", so patterns can't.
	i := slices.Index(args, "fipsy")
	args[i+1] = "run"
	if res := r.Run; res.Mode == "command" {
		// fipsy run adds fips140=only to the rest of GODEBUG, which can
		// change what fips140=only rejects, as cryptocustomrand does.
		godebug := strings.TrimSuffix(strings.TrimSuffix(res.GODEBUG, "fips140=only"), ",")
		args = slices.Insert(args, i, "GODEBUG="+shellQuote(godebug))
	}
	if res := r.Run; res.Coverprofile != "" {
		args = append(args, "--coverprofile", shellQuote(res.Coverprofile))
	}
	if res := r.Run; res.Mode == "from" {
		args = append(args, "--from", shellQuote(res.From))
	}
	for _, p := range in.Patterns {
		args = append(args, shellQuote(p))
	}
	if res := r.Run; res.Mode == "command" {
		args = append(args, "--")
		for _, c := range res.Command {
			args = append(args, shellQuote(c))
		}
	}
	return strings.Join(args, " "), nil
}

func (r binaryReport) markdown(w io.Writer) error {
	var b strings.Builder
	b.WriteString("# fipsy binary report\n\n")
	b.WriteString(disclaimer)

	b.WriteString("## Summary\n\n")
	var fails, warns []string
	for _, f := range r.Findings {
		switch f.Level {
		case policy.LevelFail:
			fails = append(fails, mdCode(f.Rule))
		case policy.LevelWarn:
			warns = append(warns, mdCode(f.Rule))
		}
	}
	if len(fails) > 0 {
		fmt.Fprintf(&b, "**Result: fail.** %s %s: %s.\n\n", count(len(fails), "build check"), plural(len(fails), "fails", "fail"), strings.Join(fails, ", "))
	} else {
		b.WriteString("**Result: pass.** No build check fails.\n\n")
	}
	if len(warns) > 0 {
		fmt.Fprintf(&b, "%s %s: %s.\n\n", count(len(warns), "build check"), plural(len(warns), "warns", "warn"), strings.Join(warns, ", "))
	}
	fmt.Fprintf(&b, "%s outside the module %s linked. Linked packages don't change the result, because being linked doesn't mean running.\n\n", count(len(r.Linked), "package"), plural(len(r.Linked), "is", "are"))

	b.WriteString("## Scope\n\n")
	b.WriteString("### Binary\n\n")
	fmt.Fprintf(&b, "- **File:** %s\n", mdCode(r.Inputs.File))
	fmt.Fprintf(&b, "- **SHA-256:** %s\n", mdCode(r.Inputs.SHA256))
	fmt.Fprintf(&b, "- **Main module:** %s\n\n", mdCode(cmp.Or(r.Main, "unknown")))
	mdTarget(&b, r.Settings)
	fmt.Fprintf(&b, "DefaultGODEBUG: %s\n\n", mdCode(orUnset(r.Settings.DefaultGODEBUG)))
	mdModule(&b, r.Module, r.Settings.GOFIPS140)
	mdScope(&b, r.Scope.In, r.Scope.Out)

	mdCriteria(&b, r.Criteria, moduleVersion(r.Module))

	b.WriteString("## Results\n\n")
	b.WriteString("### Build settings\n\n")
	mdBuildFindings(&b, r.Findings)
	b.WriteString("### Linked outside the module\n\n")
	if len(r.Linked) == 0 {
		b.WriteString("None.\n\n")
	} else {
		fmt.Fprintf(&b, "Evidence: %s. The JSON report lists each function.\n\n", policy.EvidenceLinked)
		var rows [][]string
		for _, l := range r.Linked {
			rows = append(rows, []string{mdCode(cmp.Or(l.Package, "C symbols")), mdCode(cmp.Or(l.Module, "none")), mdCode(l.Rule), strconv.Itoa(len(l.Functions)), md(l.Reason) + " " + mdSource(l.Source)})
		}
		mdTable(&b, []string{"Package", "Module", "Rule", "Functions", "Reason"}, rows)
	}

	b.WriteString("## Exceptions\n\n")
	b.WriteString("None: `fipsy binary` doesn't apply waivers. Waivers apply to uses in source, which `fipsy scan` reports.\n\n")

	mdLimitations(&b, []string{"declared", policy.EvidenceLinked}, r.Module, r.Notes, false)

	b.WriteString("## Reproduce\n\n")
	fmt.Fprintf(&b, "- **fipsy:** %s\n", md(r.Fipsy.String()))
	fmt.Fprintf(&b, "- **File SHA-256:** %s\n\n", mdCode(r.Inputs.SHA256))
	mdFence(&b, "sh", "fipsy binary --format markdown -- "+shellQuote(r.Inputs.File))

	_, err := io.WriteString(w, b.String())
	return err
}
