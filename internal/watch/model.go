// Package watch finds critical vulnerabilities (CVSS >= 9.0 or in CISA KEV) for the
// products in config.toml and formats and sends the alerts. It is the checker; the
// web pages only read what it stores.
package watch

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// Product is a product to watch, fully defined in config.toml.
type Product struct {
	Name           string   `toml:"name"`
	CPEs           []string `toml:"cpes"`            // NVD virtualMatchString prefixes
	Keywords       []string `toml:"keywords"`        // NVD keywordSearch phrases
	GitHubRepos    []string `toml:"github_repos"`    // owner/repo with security advisories
	KEV            []string `toml:"kev"`             // regexes on "vendor product" in CISA KEV
	Include        []string `toml:"include"`         // regexes; if set, description must match one
	Exclude        []string `toml:"exclude"`         // regexes; description matching any is dropped
	DebianPackages []string `toml:"debian_packages"` // source packages in the Debian security tracker

	// Silent: a product added on the web that has not run yet. Its first run records the
	// findings as seen instead of alerting, so adding a product sends no burst of old CVEs.
	Silent bool `toml:"-"`

	kev, include, exclude []*regexp.Regexp
}

// Compile checks the product (a name, valid regexes) and prepares it for a run.
func (p *Product) Compile() error { return p.compile() }

// compile prepares the regexes once (case-insensitive, like Python's re.I) and says
// which product and pattern is wrong.
func (p *Product) compile() error {
	if strings.TrimSpace(p.Name) == "" {
		return fmt.Errorf("a product has no name")
	}
	var err error
	if p.kev, err = compileAll(p.Name, "kev", p.KEV); err != nil {
		return err
	}
	if p.include, err = compileAll(p.Name, "include", p.Include); err != nil {
		return err
	}
	p.exclude, err = compileAll(p.Name, "exclude", p.Exclude)
	return err
}

func compileAll(name, field string, pats []string) ([]*regexp.Regexp, error) {
	out := make([]*regexp.Regexp, 0, len(pats))
	for _, pat := range pats {
		re, err := regexp.Compile("(?i)" + pat)
		if err != nil {
			return nil, fmt.Errorf("product %q: bad %s regex %q: %v", name, field, pat, err)
		}
		out = append(out, re)
	}
	return out, nil
}

// Accepts applies include (at least one must match, when set) and exclude (none may match).
func (p *Product) Accepts(text string) bool {
	if len(p.include) > 0 && !slices.ContainsFunc(p.include, func(re *regexp.Regexp) bool { return re.MatchString(text) }) {
		return false
	}
	return !slices.ContainsFunc(p.exclude, func(re *regexp.Regexp) bool { return re.MatchString(text) })
}

// MatchesKEV says whether a KEV "vendorProject product" label belongs to this product.
func (p *Product) MatchesKEV(label string) bool {
	return slices.ContainsFunc(p.kev, func(re *regexp.Regexp) bool { return re.MatchString(label) })
}

// Finding is one vulnerability for one product, merged across sources.
type Finding struct {
	ID        string // CVE id when known, otherwise GHSA id
	Product   string
	Summary   string
	Score     float64 // 0 = no score
	Severity  string
	KEV       bool
	URLs      []string
	Aliases   map[string]bool
	Sources   map[string]bool
	Fixed     []string        // versions that fix it, e.g. "2.14.2"
	Unfixed   bool            // a source says at least one affected line has no fix yet
	Debian    []string        // Debian tracker status per release, e.g. "trixie 6.12.95-1"
	Published time.Time       // first publication (NVD or advisory); zero = unknown
	KEVAdded  time.Time       // date it entered the CISA KEV catalog
	Updated   time.Time       // last change upstream
	Reason    string          // why it is being sent: "new", "kev" or "critical"
	Matched   map[string]bool // every product that found it (Product is the first)
}

// Critical is the alert threshold: CVSS 9+, vendor CRITICAL, or exploited in the wild.
func (f *Finding) Critical() bool {
	return f.KEV || f.Score >= 9.0 || strings.EqualFold(f.Severity, "CRITICAL")
}

// Merge folds another source's view of the same vulnerability into f.
func (f *Finding) Merge(o *Finding) {
	if o.Score > f.Score {
		f.Score = o.Score
	}
	if strings.EqualFold(o.Severity, "CRITICAL") {
		f.Severity = "CRITICAL"
	}
	f.KEV = f.KEV || o.KEV
	if utf8.RuneCountInString(o.Summary) > utf8.RuneCountInString(f.Summary) {
		f.Summary = o.Summary
	}
	f.URLs = appendNew(f.URLs, o.URLs...)
	f.Fixed = appendNew(f.Fixed, o.Fixed...)
	f.Unfixed = f.Unfixed || o.Unfixed
	f.Published = earliest(f.Published, o.Published)
	if f.KEVAdded.IsZero() {
		f.KEVAdded = o.KEVAdded
	}
	if o.Updated.After(f.Updated) {
		f.Updated = o.Updated
	}
	f.Aliases = union(f.Aliases, o.Aliases)
	f.Matched = union(f.Matched, o.Matched)
	f.Sources = union(f.Sources, o.Sources)
}

// SortedSources lists the sources, for output.
func (f *Finding) SortedSources() []string { return sortedKeys(f.Sources) }

// SortedAliases lists the aliases other than the id itself.
func (f *Finding) SortedAliases() []string {
	out := []string{}
	for _, a := range sortedKeys(f.Aliases) {
		if a != f.ID {
			out = append(out, a)
		}
	}
	return out
}

func appendNew(dst []string, xs ...string) []string {
	for _, x := range xs {
		if !slices.Contains(dst, x) {
			dst = append(dst, x)
		}
	}
	return dst
}

func earliest(a, b time.Time) time.Time {
	switch {
	case a.IsZero():
		return b
	case b.IsZero():
		return a
	case b.Before(a):
		return b
	}
	return a
}

func union(a, b map[string]bool) map[string]bool {
	if a == nil {
		a = map[string]bool{}
	}
	for k := range b {
		a[k] = true
	}
	return a
}

func set(xs ...string) map[string]bool {
	m := map[string]bool{}
	for _, x := range xs {
		m[x] = true
	}
	return m
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}
