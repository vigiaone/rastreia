// Package watch finds critical vulnerabilities (CVSS >= 9.0 or in CISA KEV) for the
// products in the config file and formats and sends the alerts. It is the checker; the
// web pages only read what it stores.
package watch

import (
	"fmt"
	"regexp"
	"regexp/syntax"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// Product is a product to watch, fully defined in the config file.
type Product struct {
	Name           string   `toml:"name" yaml:"name"`
	CPEs           []string `toml:"cpes" yaml:"cpes,omitempty"`                       // NVD virtualMatchString prefixes
	Keywords       []string `toml:"keywords" yaml:"keywords,omitempty"`               // NVD keywordSearch phrases
	GitHubRepos    []string `toml:"github_repos" yaml:"github_repos,omitempty"`       // owner/repo with security advisories
	KEV            []string `toml:"kev" yaml:"kev,omitempty"`                         // regexes on "vendor product" in CISA KEV
	Include        []string `toml:"include" yaml:"include,omitempty"`                 // regexes; if set, description must match one
	Exclude        []string `toml:"exclude" yaml:"exclude,omitempty"`                 // regexes; description matching any is dropped
	DebianPackages []string `toml:"debian_packages" yaml:"debian_packages,omitempty"` // source packages in the Debian security tracker
	CNA            []string `toml:"cna" yaml:"cna,omitempty"`                         // who publishes its CVEs (NVD sourceIdentifier), for the pending list

	// MinScore lowers this product's alert threshold (0 = 9, critical only): findings from it
	// up to 8.9 are alerted as high-severity, never as critical (decision 0017).
	MinScore float64 `toml:"min_score" yaml:"min_score,omitempty"`
	// BeforeAnalysis also alerts on CVEs NVD has not tied to a product yet, on the score they
	// were published with: those from the product's CNAs or, without cna, those naming it.
	BeforeAnalysis bool `toml:"before_analysis" yaml:"before_analysis,omitempty"`

	// Silent: a product added on the web that has not run yet. Its first run records the
	// findings as seen instead of alerting, so adding a product sends no burst of old CVEs.
	Silent bool `toml:"-" yaml:"-"`

	kev, include, exclude, mention []*regexp.Regexp
}

// Compile checks the product (a name, valid regexes) and prepares it for a run.
func (p *Product) Compile() error { return p.compile() }

// compile prepares the regexes once (case-insensitive, like Python's re.I) and says
// which product and pattern is wrong.
func (p *Product) compile() error {
	if strings.TrimSpace(p.Name) == "" {
		return fmt.Errorf("a product has no name")
	}
	if p.MinScore != 0 && !(p.MinScore >= 1 && p.MinScore <= 9) {
		return fmt.Errorf("product %q: min_score must be between 1 and 9 (9 = critical only, the default)", p.Name)
	}
	var err error
	if p.kev, err = compileAll(p.Name, "kev", p.KEV); err != nil {
		return err
	}
	if p.include, err = compileAll(p.Name, "include", p.Include); err != nil {
		return err
	}
	if p.exclude, err = compileAll(p.Name, "exclude", p.Exclude); err != nil {
		return err
	}
	p.mention = mentions(p)
	return nil
}

// CriticalScore is where "critical" starts, and the alert threshold of a product that sets none.
const CriticalScore = 9.0

func (p *Product) minScore() float64 {
	if p.MinScore == 0 {
		return CriticalScore
	}
	return p.MinScore
}

// rule names the product's own alert rule ("" = none). A changed rule starts silent: its first
// run records what is already published (see Check).
func (p *Product) rule() string {
	if p.minScore() == CriticalScore && !p.BeforeAnalysis {
		return ""
	}
	r := fmt.Sprintf("%.1f", p.minScore())
	if p.BeforeAnalysis {
		r += " before_analysis " + strings.Join(p.CNA, ",")
	}
	return r
}

// early says whether a CVE NVD has not tied to a product yet is this product's own. With a cna
// only that publisher counts, whatever NVD's status (it may never analyse it): the name alone
// also matches other software that uses the product.
func (p *Product) early(c *nvdCVE) bool {
	if c.VulnStatus == "Rejected" || len(c.Configurations) > 0 {
		return false
	}
	if len(p.CNA) > 0 {
		return slices.ContainsFunc(p.CNA, func(s string) bool { return strings.EqualFold(s, c.Source) }) && p.Accepts(c.desc())
	}
	return pendingStatus[c.VulnStatus] && p.Mentioned(c.desc())
}

// mentions are the words that tie a CVE NVD has not analysed yet (no CPE to match) to
// the product: its keywords and its name, or each part of a name like "QEMU / KVM".
// Whole words only, not after a hyphen and not in a file name: "nginx" matches
// "nginx-module" but not "nginxWebUI" or "ingress-nginx", and "PHP" does not match
// "edit.php" (an application written in PHP, not PHP).
func mentions(p *Product) []*regexp.Regexp {
	terms := append([]string{}, p.Keywords...)
	for _, part := range strings.Split(p.Name, "/") {
		terms = append(terms, part)
	}
	var out []*regexp.Regexp
	seen := map[string]bool{}
	for _, t := range terms {
		t = strings.TrimSpace(t)
		if t == "" || seen[strings.ToLower(t)] {
			continue
		}
		seen[strings.ToLower(t)] = true
		flags := "(?i)"
		if utf8.RuneCountInString(t) <= 3 { // "Go", "APT", "PHP": as written, or "go" matches any sentence
			flags = ""
		}
		out = append(out, regexp.MustCompile(flags+`(?:^|[^\w.-])`+regexp.QuoteMeta(t)+`(?:$|[^\w.]|\.(?:[^\w]|$))`))
	}
	return out
}

// Mentioned says whether a description names the product (see mentions) and passes
// its include/exclude rules.
func (p *Product) Mentioned(text string) bool {
	if !slices.ContainsFunc(p.mention, func(re *regexp.Regexp) bool { return re.MatchString(text) }) {
		return false
	}
	return p.Accepts(text)
}

// Pending says whether a CVE NVD has not analysed yet belongs to the product: it names
// the product, or it comes from one of the product's CNAs (Go's CVEs never say "Go":
// "net/http", "cgo"), and it passes include/exclude.
func (p *Product) Pending(text, source string) bool {
	if source != "" && slices.ContainsFunc(p.CNA, func(c string) bool { return strings.EqualFold(c, source) }) {
		return p.Accepts(text)
	}
	return p.Mentioned(text)
}

// MaxPatternInsts caps a product pattern's compiled size: matching costs about the text's
// length times this, so `\pL{1000}x` (linear, but about 0.8 s on 60k characters) cannot stretch a round to hours.
const MaxPatternInsts = 300

// CompilePattern compiles a product pattern (case-insensitive) within MaxPatternInsts.
func CompilePattern(pat string) (*regexp.Regexp, error) {
	parsed, err := syntax.Parse("(?i)"+pat, syntax.Perl)
	if err != nil {
		return nil, err
	}
	prog, err := syntax.Compile(parsed.Simplify())
	if err != nil {
		return nil, err
	}
	if len(prog.Inst) > MaxPatternInsts {
		return nil, fmt.Errorf("pattern too large (%d steps, at most %d): use fewer or smaller repetitions", len(prog.Inst), MaxPatternInsts)
	}
	return regexp.Compile("(?i)" + pat)
}

func compileAll(name, field string, pats []string) ([]*regexp.Regexp, error) {
	out := make([]*regexp.Regexp, 0, len(pats))
	for _, pat := range pats {
		re, err := CompilePattern(pat)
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
	Min       float64         // the lowest threshold of the products that found it; 0 = CriticalScore
	Early     bool            // only known from before NVD's analysis (Product.BeforeAnalysis)
}

// Pending is a CVE for a watched product that NVD has not analysed yet: no CPE, so the
// alert searches cannot see it. It is only listed on the panel, never sent.
type Pending struct {
	ID        string
	Products  []string // every product whose name it mentions
	Summary   string
	Score     float64 // the publisher's (CNA) score, when it gave one; 0 = none
	Severity  string
	Status    string // NVD's vulnStatus: Received, Awaiting Analysis, Undergoing Analysis
	Published time.Time
	Updated   time.Time
}

// Reviewed is a CVE NVD has analysed (or deferred) since: it leaves the pending list,
// unless it scores 9 or more, which the alert searches may still miss.
type Reviewed struct {
	ID, Status string
	Score      float64
}

// Critical: CVSS 9+, vendor CRITICAL, or exploited in the wild.
func (f *Finding) Critical() bool {
	return f.KEV || f.Score >= CriticalScore || strings.EqualFold(f.Severity, "CRITICAL")
}

// Alerts is the alert threshold: critical, or from the min_score of a product that found it.
func (f *Finding) Alerts() bool {
	if f.Critical() {
		return true
	}
	if f.Score == 0 { // an advisory with a severity and no score: "high" is 7.0 to 8.9
		return f.Min > 0 && f.Min <= 7 && strings.EqualFold(f.Severity, "HIGH")
	}
	return f.Min > 0 && f.Score >= f.Min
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
	f.Early = f.Early && o.Early
	if o.Min > 0 && (f.Min == 0 || o.Min < f.Min) {
		f.Min = o.Min
	}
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
