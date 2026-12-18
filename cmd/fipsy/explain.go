package main

import (
	"cmp"
	"flag"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/YakDriver/fipsy/internal/policy"
)

// explainReport is the output of fipsy explain: one rule, build check,
// waiver problem, or run check, whichever has the ID.
type explainReport struct {
	Schema int    `json:"schema"`
	ID     string `json:"id"`
	// Evidence is the kinds of evidence the rule applies to: declared for a
	// build check, referenced for a rule of source or a waiver problem,
	// linked for a rule of a binary's linked functions, and observed for a
	// run check.
	Evidence []string           `json:"evidence"`
	Rule     *policy.Rule       `json:"rule,omitempty"`
	Build    *policy.BuildRule  `json:"build,omitempty"`
	Waiver   *policy.WaiverRule `json:"waiver,omitempty"`
	Run      *policy.BuildRule  `json:"run,omitempty"`
	policy.Explanation
	// Waive shows how to waive a use the rule reports, for a rule of source
	// that isn't an approved service.
	Waive *waiveExample `json:"waive,omitempty"`
}

// waiveExample is a //fipsy:waive comment and a waiver block, with
// placeholders, for a rule's uses.
type waiveExample struct {
	// Matches says what a waiver matches, which isn't the rule.
	Matches    string   `json:"matches"`
	Comment    string   `json:"comment"`
	Block      string   `json:"block"`
	Categories []string `json:"categories"`
}

const waiveMatches = "A waiver matches uses by package and function, not by rule, so it waives every use of the function there. A comment waives the uses on its line, or on the next line when it's on its own."

func cmdExplain(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("explain", flag.ContinueOnError)
	// explain is for reading, so text is its default.
	f := formatText
	allowed := []format{formatText, formatJSON}
	fs.Var(formatFlag{f: &f, allowed: allowed}, "format", "output format: "+formatList(allowed))
	if help, err := parse(fs, args, stderr); help || err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return fmt.Errorf("%w: explain takes one rule ID, which fipsy rules lists", errUsage)
	}
	r, err := explain(fs.Arg(0))
	if err != nil {
		return err
	}
	return emit(stdout, f, r, r.text, nil)
}

// explain returns the report for the rule with the given ID, or a usage
// error that lists close matches.
func explain(id string) (explainReport, error) {
	e, ok := policy.Explain(id)
	if !ok {
		return explainReport{}, unknownRule(id)
	}
	r := explainReport{Schema: reportSchema, ID: id, Explanation: e}
	if i := slices.IndexFunc(policy.AllBuildRules(), func(b policy.BuildRule) bool { return b.ID == id }); i >= 0 {
		r.Build, r.Evidence = &policy.AllBuildRules()[i], []string{policy.EvidenceDeclared}
		return r, nil
	}
	if id == policy.RuleModuleRequired {
		r.Build = &policy.BuildRule{ID: id, Level: policy.LevelFail, Check: "GOFIPS140 selects the module that policy.module in fipsy.hcl requires.", Source: "fipsy.hcl"}
		r.Evidence = []string{policy.EvidenceDeclared}
		return r, nil
	}
	if i := slices.IndexFunc(policy.WaiverRules, func(w policy.WaiverRule) bool { return w.ID == id }); i >= 0 {
		r.Waiver, r.Evidence = &policy.WaiverRules[i], []string{policy.EvidenceReferenced}
		return r, nil
	}
	if i := slices.IndexFunc(policy.RunRules, func(b policy.BuildRule) bool { return b.ID == id }); i >= 0 {
		r.Run, r.Evidence = &policy.RunRules[i], []string{policy.EvidenceObserved}
		return r, nil
	}
	rule, _ := policy.RuleByID(id)
	r.Rule = &rule
	// c-crypto is for C symbols in a binary, so it's only linked.
	if id != "c-crypto" {
		r.Evidence = append(r.Evidence, policy.EvidenceReferenced)
	}
	if slices.ContainsFunc(policy.LinkedRules(), func(l policy.Rule) bool { return l.ID == id }) {
		r.Evidence = append(r.Evidence, policy.EvidenceLinked)
	}
	if rule.Class != policy.ClassApproved && slices.Contains(r.Evidence, policy.EvidenceReferenced) {
		r.Waive = waive(rule, e)
	}
	return r, nil
}

// waive returns the waiver forms for uses of rule r. The function is a
// placeholder in its package, or for a rule without one, the first its
// checks name.
func waive(r policy.Rule, e policy.Explanation) *waiveExample {
	pkg, fn := "<import path>", "<function>"
	switch {
	case r.Package != "" && !strings.HasSuffix(r.Package, "/"):
		fn = r.Package + ".<function>"
	case r.Package == "" && len(e.Checks) > 0:
		fn = e.Checks[0].Functions[0]
	}
	block := fmt.Sprintf(`waiver "<name>" {
  package  = %q
  uses     = [%q]
  category = "<category>"
  reason   = "<reason>"
  owner    = "<owner>"
  expires  = "<YYYY-MM-DD>"
}`, pkg, fn)
	return &waiveExample{
		Matches: waiveMatches, Comment: "//fipsy:waive <category> <reason>", Block: block,
		Categories: policy.WaiverCategories,
	}
}

// ruleIDs returns every ID that explain accepts.
func ruleIDs() []string {
	var ids []string
	for _, b := range policy.AllBuildRules() {
		ids = append(ids, b.ID)
	}
	ids = append(ids, policy.RuleModuleRequired)
	for _, r := range policy.Rules() {
		ids = append(ids, r.ID)
	}
	for _, w := range policy.WaiverRules {
		ids = append(ids, w.ID)
	}
	for _, b := range policy.RunRules {
		ids = append(ids, b.ID)
	}
	return ids
}

// unknownRule returns a usage error for id that lists the IDs that contain
// it, then those at most two edits from it, nearest first.
func unknownRule(id string) error {
	type match struct {
		id string
		d  int
	}
	var matches []match
	for _, c := range ruleIDs() {
		// An ID that contains id comes before a misspelling.
		if id != "" && strings.Contains(c, id) {
			matches = append(matches, match{c, -1})
		} else if d := editDistance(id, c); d <= 2 {
			matches = append(matches, match{c, d})
		}
	}
	slices.SortStableFunc(matches, func(a, b match) int { return cmp.Compare(a.d, b.d) })
	if len(matches) == 0 {
		return fmt.Errorf("%w: no rule %q. fipsy rules lists them", errUsage, id)
	}
	var near []string
	for _, m := range matches[:min(len(matches), 8)] {
		near = append(near, m.id)
	}
	return fmt.Errorf("%w: no rule %q. Close matches: %s", errUsage, id, strings.Join(near, ", "))
}

// editDistance is the Levenshtein distance between a and b, in bytes.
func editDistance(a, b string) int {
	prev := make([]int, len(b)+1)
	cur := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		cur[0] = i
		for j := 1; j <= len(b); j++ {
			sub := prev[j-1]
			if a[i-1] != b[j-1] {
				sub++
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, sub)
		}
		prev, cur = cur, prev
	}
	return prev[len(b)]
}

func (r explainReport) text(w io.Writer) error {
	var b strings.Builder
	var source string
	switch {
	case r.Build != nil:
		fmt.Fprintf(&b, "%s (build check, %s): %s\n", r.ID, r.Build.Level, r.Build.Check)
		source = r.Build.Source
	case r.Waiver != nil:
		fmt.Fprintf(&b, "%s (waiver problem, fails a scan): %s\n", r.ID, r.Waiver.Description)
		source = r.Waiver.Source
	case r.Run != nil:
		fmt.Fprintf(&b, "%s (run check, %s): %s\n", r.ID, r.Run.Level, r.Run.Check)
		source = r.Run.Source
	default:
		fmt.Fprintf(&b, "%s (%s, %s): %s\n", r.ID, r.Rule.Class, strings.Join(r.Rule.Modules, " "), r.Rule.Reason)
		url, section := r.Rule.SourceURL()
		source = strings.Join(slices.DeleteFunc([]string{url, section}, func(s string) bool { return s == "" }), ", ")
	}
	fmt.Fprintf(&b, "  Evidence: %s\n  Source: %s\n", strings.Join(r.Evidence, ", "), source)
	if r.Rule != nil {
		if len(r.Rule.Functions) > 0 {
			fmt.Fprintf(&b, "  Functions: %s %s\n", r.Rule.Package, strings.Join(r.Rule.Functions, ", "))
		}
		for _, e := range r.Rule.Exempt {
			fmt.Fprintf(&b, "  Exempt: %s: %s\n    Source: %s\n", e.Type, e.Reason, e.Source)
		}
	}
	fmt.Fprintf(&b, "\nCovers: %s\n", r.Covers)
	if len(r.Checks) > 0 {
		b.WriteString("\nChecks, where every argument of a function value, such as f := hmac.New, is unresolved:\n")
		for _, c := range r.Checks {
			fmt.Fprintf(&b, "  - %s (%s): %s\n", c.Argument, strings.Join(c.Functions, ", "), c.Requires)
			if len(c.Fails) == 0 && c.Unknown == "" {
				b.WriteString("    Otherwise: unassessed.\n")
			} else {
				fails := "unassessed"
				if len(c.Fails) > 0 {
					fails = strings.Join(c.Fails, ", ")
				}
				fmt.Fprintf(&b, "    Fails: %s. Unresolved: %s.\n", fails, cmp.Or(c.Unknown, "unassessed"))
			}
			if len(c.Sources) > 0 {
				fmt.Fprintf(&b, "    Sources: %s\n", strings.Join(c.Sources, ", "))
			}
		}
	}
	if len(r.NotApproved) > 0 {
		b.WriteString("\nNot approved, even when every check passes, if:\n")
		for _, n := range r.NotApproved {
			fmt.Fprintf(&b, "  - %s\n", n)
		}
	}
	if r.Fix != "" {
		fmt.Fprintf(&b, "\nFix: %s\n", r.Fix)
	}
	if r.Waive != nil {
		fmt.Fprintf(&b, "\nWaive: %s Categories: %s.\n\n  %s\n\n", r.Waive.Matches, strings.Join(r.Waive.Categories, ", "), r.Waive.Comment)
		for line := range strings.SplitSeq(r.Waive.Block, "\n") {
			fmt.Fprintf(&b, "  %s\n", line)
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}
