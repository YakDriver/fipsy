package main

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode"
)

// repoRoot is the repository root, from cmd/fipsy.
const repoRoot = "../.."

var (
	// mdRefDef matches a reference-style link's definition, whose
	// destination linkDestination reads.
	mdRefDef  = regexp.MustCompile(`(?m)^ {0,3}\[[^\]]+\]:[ \t]*(.+)$`)
	mdHeading = regexp.MustCompile("(?m)^#{1,6} +(.+?) *#*$")
	mdFenced  = regexp.MustCompile("(?ms)^```.*?^```")
	mdInline  = regexp.MustCompile("`[^`\n]*`")
	// mdLinkText matches a link, keeping its text.
	mdLinkText = regexp.MustCompile(`\[([^\]]*)\]\([^)]*\)`)
)

// TestDocs_links checks every relative link in README.md and docs: the file
// exists, and an anchor names a heading in it. External links aren't
// checked, so the test stays offline.
func TestDocs_links(t *testing.T) {
	t.Parallel()

	files := []string{filepath.Join(repoRoot, "README.md")}
	err := filepath.WalkDir(filepath.Join(repoRoot, "docs"), func(path string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && strings.HasSuffix(path, ".md") {
			files = append(files, path)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	anchors := map[string]map[string]bool{}
	headings := func(path string) map[string]bool {
		if a, ok := anchors[path]; ok {
			return a
		}
		a := map[string]bool{}
		if b, err := os.ReadFile(path); err == nil { //nolint:gosec // G304: a Markdown file in the repository.
			seen := map[string]int{}
			for _, m := range mdHeading.FindAllStringSubmatch(mdFenced.ReplaceAllString(string(b), ""), -1) {
				id := headingID(m[1])
				if n := seen[id]; n > 0 {
					a[id+"-"+strconv.Itoa(n)] = true
				} else {
					a[id] = true
				}
				seen[id]++
			}
		}
		anchors[path] = a
		return a
	}
	for _, f := range files {
		b, err := os.ReadFile(f) //nolint:gosec // G304: a Markdown file in the repository.
		if err != nil {
			t.Fatal(err)
		}
		// GitHub Pages runs Jekyll, which reads these as Liquid tags, in
		// code too.
		if strings.Contains(string(b), "{{") || strings.Contains(string(b), "{%") {
			t.Errorf("%s: has {{ or {%%, which Jekyll would render as Liquid", f)
		}
		text := mdInline.ReplaceAllString(mdFenced.ReplaceAllString(string(b), ""), "")
		for _, link := range linkTargets(text) {
			if strings.Contains(link, "://") || strings.HasPrefix(link, "mailto:") {
				continue
			}
			target, anchor, _ := strings.Cut(link, "#")
			path := f
			if target != "" {
				path = filepath.Join(filepath.Dir(f), target)
				if _, err := os.Stat(path); err != nil { //nolint:gosec // G703: a link target in the repository's docs.
					t.Errorf("%s: link %s: %v", f, link, err)
					continue
				}
			}
			if anchor != "" && strings.HasSuffix(path, ".md") && !headings(path)[anchor] {
				t.Errorf("%s: link %s: no heading with that anchor", f, link)
			}
		}
	}
}

// linkTargets returns the destinations of the inline links and
// reference-style definitions in text, as CommonMark reads them.
func linkTargets(text string) []string {
	var out []string
	for rest := text; ; {
		i := strings.Index(rest, "](")
		if i < 0 {
			break
		}
		rest = rest[i+2:]
		if d, ok := linkDestination(rest); ok {
			out = append(out, d)
		}
	}
	for _, m := range mdRefDef.FindAllStringSubmatch(text, -1) {
		if d, ok := linkDestination(m[1]); ok {
			out = append(out, d)
		}
	}
	return out
}

// linkDestination reads a link destination at the start of s: text in
// angle brackets, which can hold spaces, or text up to a space or an
// unbalanced closing parenthesis, which can hold balanced ones.
func linkDestination(s string) (string, bool) {
	s = strings.TrimLeft(s, " \t")
	if rest, ok := strings.CutPrefix(s, "<"); ok {
		d, _, ok := strings.Cut(rest, ">")
		return d, ok && !strings.ContainsAny(d, "<\n")
	}
	depth := 0
	for i, r := range s {
		switch {
		case r == '(':
			depth++
		case r == ')' && depth == 0, unicode.IsSpace(r):
			return s[:i], i > 0
		case r == ')':
			depth--
		}
	}
	return s, s != ""
}

// siteURL is where GitHub Pages publishes docs, with each page.md at
// page.html.
const siteURL = "https://yakdriver.github.io/fipsy/"

var (
	// siteURLs matches a whole URL on the site, up to a quote, space, or
	// closing parenthesis, and sitePage what a link must be: a page and
	// an optional anchor.
	siteURLs = regexp.MustCompile(regexp.QuoteMeta(siteURL) + "[^\"'`\\s)]*")
	sitePage = regexp.MustCompile(`^` + regexp.QuoteMeta(siteURL) + `([a-z0-9/_-]+)\.html(?:#([a-z0-9_-]+))?$`)
)

// TestDocs_siteLinks checks the links to the published docs in fipsy's
// source, which reports and diagnostics print: each names a page in docs,
// and a heading in it.
func TestDocs_siteLinks(t *testing.T) {
	t.Parallel()

	found := 0
	err := filepath.WalkDir(repoRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") || strings.Contains(path, "testdata") {
			return err
		}
		b, err := os.ReadFile(path) //nolint:gosec // G304: a Go file in the repository.
		if err != nil {
			return err
		}
		for _, u := range siteURLs.FindAllString(string(b), -1) {
			found++
			m := sitePage.FindStringSubmatch(u)
			if m == nil {
				t.Errorf("%s: %s: want %s<page>.html, with an optional #anchor in lower case", path, u, siteURL)
				continue
			}
			page := filepath.Join(repoRoot, "docs", m[1]+".md")
			text, err := os.ReadFile(page) //nolint:gosec // G304: a page in docs.
			if err != nil {
				t.Errorf("%s: %s: %v", path, m[0], err)
				continue
			}
			if m[2] == "" {
				continue
			}
			ids := map[string]bool{}
			for _, h := range mdHeading.FindAllStringSubmatch(mdFenced.ReplaceAllString(string(text), ""), -1) {
				ids[headingID(h[1])] = true
			}
			if !ids[m[2]] {
				t.Errorf("%s: %s: no heading with that anchor in %s", path, m[0], page)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if found == 0 {
		t.Error("no links to the published docs in the source")
	}
}

// headingID is the anchor GitHub and GitHub Pages give a heading: lower
// case, with spaces as hyphens, and only letters, digits, hyphens, and
// underscores kept.
func headingID(h string) string {
	h = strings.NewReplacer("`", "", "*", "").Replace(h)
	// A link's text is the heading's.
	h = mdLinkText.ReplaceAllString(h, "$1")
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(h)) {
		switch {
		case r == ' ':
			b.WriteRune('-')
		case r == '-', r == '_', unicode.IsLetter(r), unicode.IsDigit(r):
			b.WriteRune(r)
		}
	}
	return b.String()
}

func TestHeadingID(t *testing.T) {
	t.Parallel()

	for h, want := range map[string]string{
		"Code scanning":                "code-scanning",
		"fipsy-vet in CI":              "fipsy-vet-in-ci",
		"`hmac-key`":                   "hmac-key",
		"Modules v1.0.0 and v1.0.1":    "modules-v100-and-v101",
		"What it doesn't do":           "what-it-doesnt-do",
		"Classes, and `fail_on`":       "classes-and-fail_on",
		"[Approved](approved.md) uses": "approved-uses",
	} {
		if got := headingID(h); got != want {
			t.Errorf("headingID(%q) = %q, want %q", h, got, want)
		}
	}
}

func TestLinkTargets(t *testing.T) {
	t.Parallel()

	text := "[a](a.md) [b](b.md \"Title\") [c](<c d.md> \"Title\") [e](e_(cli).md) [f](f.md#x) [g](<g.md>)\n\n[ref]: ref.md \"Title\"\n[angle]: <angle ref.md>\n"
	want := []string{"a.md", "b.md", "c d.md", "e_(cli).md", "f.md#x", "g.md", "ref.md", "angle ref.md"}
	if got := linkTargets(text); !slices.Equal(got, want) {
		t.Errorf("linkTargets = %q, want %q", got, want)
	}
}
