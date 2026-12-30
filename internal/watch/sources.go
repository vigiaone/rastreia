package watch

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// fetchFunc reads one source for every product, for changes since a time.
type fetchFunc func(products []*Product, since time.Time, cfg Table) ([]*Finding, error)

var sources = map[string]fetchFunc{"nvd": fetchNVD, "kev": fetchKEV, "ghsa": fetchGHSA}

// ---------------------------------------------------------------- NVD API 2.0

var nvdAPI = "https://services.nvd.nist.gov/rest/json/cves/2.0"

const nvdMaxWindow = 119 * 24 * time.Hour // NVD rejects date ranges over 120 days

type nvdCVE struct {
	ID           string  `json:"id"`
	Published    string  `json:"published"`
	LastModified string  `json:"lastModified"`
	VulnStatus   string  `json:"vulnStatus"`
	Source       string  `json:"sourceIdentifier"`
	CISAExploit  *string `json:"cisaExploitAdd"`
	Descriptions []struct {
		Lang  string `json:"lang"`
		Value string `json:"value"`
	} `json:"descriptions"`
	Metrics map[string][]struct {
		CVSSData struct {
			BaseScore    *float64 `json:"baseScore"`
			BaseSeverity string   `json:"baseSeverity"`
		} `json:"cvssData"`
	} `json:"metrics"`
	Configurations []struct {
		Nodes []struct {
			CPEMatch []struct {
				Vulnerable          bool   `json:"vulnerable"`
				Criteria            string `json:"criteria"`
				VersionEndExcluding string `json:"versionEndExcluding"`
			} `json:"cpeMatch"`
		} `json:"nodes"`
	} `json:"configurations"`
}

type nvdPage struct {
	ResultsPerPage  int `json:"resultsPerPage"`
	TotalResults    int `json:"totalResults"`
	Vulnerabilities []struct {
		CVE nvdCVE `json:"cve"`
	} `json:"vulnerabilities"`
}

func (c *nvdCVE) score() (float64, string) {
	best, sev, found := 0.0, "", false
	for _, key := range []string{"cvssMetricV40", "cvssMetricV31", "cvssMetricV30"} {
		for _, m := range c.Metrics[key] {
			s := m.CVSSData.BaseScore
			if s != nil && (!found || *s > best) {
				best, sev, found = *s, m.CVSSData.BaseSeverity, true
			}
		}
	}
	return best, sev
}

func (c *nvdCVE) desc() string {
	for _, d := range c.Descriptions {
		if d.Lang == "en" {
			return d.Value
		}
	}
	return ""
}

// vulnerable is true if the CPE is itself marked vulnerable, not just the platform
// something runs on.
func (c *nvdCVE) vulnerable(prefix string) bool {
	for _, conf := range c.Configurations {
		for _, n := range conf.Nodes {
			for _, m := range n.CPEMatch {
				if m.Vulnerable && strings.HasPrefix(m.Criteria, prefix) {
					return true
				}
			}
		}
	}
	return false
}

// fixedIn lists the first fixed versions (versionEndExcluding) of the vulnerable ranges.
func (c *nvdCVE) fixedIn(prefix string) []string {
	var out []string
	for _, conf := range c.Configurations {
		for _, n := range conf.Nodes {
			for _, m := range n.CPEMatch {
				if m.Vulnerable && strings.HasPrefix(m.Criteria, prefix) && m.VersionEndExcluding != "" {
					out = appendNew(out, m.VersionEndExcluding)
				}
			}
		}
	}
	return out
}

func nvdQuery(ctx context.Context, base string, params url.Values, apiKey string) ([]nvdCVE, error) {
	var out []nvdCVE
	err := nvdEach(ctx, base, params, apiKey, func(page []nvdCVE) { out = append(out, page...) })
	return out, err
}

// nvdEach reads a query page by page and hands each page to fn, so a large read (every
// CVE NVD changed in days) never sits whole in memory. ctx nil = no deadline (the worker).
func nvdEach(ctx context.Context, base string, params url.Values, apiKey string, fn func([]nvdCVE)) error {
	start := 0
	headers := map[string]string{}
	if apiKey != "" {
		headers["apiKey"] = apiKey
	}
	for {
		q := url.Values{}
		for k, v := range params {
			q[k] = v
		}
		q.Set("startIndex", strconv.Itoa(start))
		q.Set("resultsPerPage", "2000")
		var page nvdPage
		// NVD answers transient 404/503 under load: retry those too.
		err := getJSON(base+"?"+q.Encode(), req{ctx: ctx, headers: headers, timeout: 60 * time.Second, retries: 4,
			retryOn: []int{403, 404, 429, 500, 502, 503, 504}}, &page)
		if err != nil {
			return err
		}
		cves := make([]nvdCVE, 0, len(page.Vulnerabilities))
		for _, v := range page.Vulnerabilities {
			cves = append(cves, v.CVE)
		}
		fn(cves)
		start += page.ResultsPerPage
		// Public rate limit is 5 requests / 30 s without a key, 50 with one.
		wait := 6500 * time.Millisecond
		if apiKey != "" {
			wait = time.Second
		}
		if err := pause(ctx, wait); err != nil {
			return err
		}
		if start >= page.TotalResults || page.ResultsPerPage == 0 {
			return nil
		}
	}
}

// keyField carries a key handed in by code (the panel's test), not by the config file, which
// refuses keys starting with "_".
const keyField = "_key"

// ctxField carries the panel's test context the same way, so every request and wait of a
// test stops when the test does. The worker passes none.
const ctxField = "_ctx"

func ctxOf(cfg Table) context.Context {
	if ctx, ok := cfg[ctxField].(context.Context); ok {
		return ctx
	}
	return nil
}

func nvdKey(cfg Table) string {
	if k, ok := cfg[keyField].(string); ok {
		return k
	}
	return os.Getenv(cfg.Str("api_key_env", "NVD_API_KEY"))
}

const nvdTime = "2006-01-02T15:04:05.000Z"

func fetchNVD(products []*Product, since time.Time, cfg Table) ([]*Finding, error) {
	apiKey := nvdKey(cfg)
	t := now()
	// Old CVEs get re-analysed all the time; only alert on recently published ones.
	oldest := t.AddDate(0, 0, -cfg.Int("max_age_days", 90))
	var findings []*Finding
	for _, p := range products {
		type search struct {
			key, val string
			early    bool // CVEs NVD has not tied to a product yet (before_analysis)
		}
		var searches []search
		for _, c := range p.CPEs {
			searches = append(searches, search{key: "virtualMatchString", val: c})
		}
		for _, k := range p.Keywords {
			searches = append(searches, search{key: "keywordSearch", val: k})
		}
		if p.BeforeAnalysis {
			for _, c := range p.CNA {
				searches = append(searches, search{"sourceIdentifier", c, true})
			}
			if len(p.CNA) == 0 {
				for _, part := range strings.Split(p.Name, "/") {
					searches = append(searches, search{"keywordSearch", strings.TrimSpace(part), true})
				}
			}
		}
		for _, s := range searches {
			for frm := since; frm.Before(t); {
				to := frm.Add(nvdMaxWindow)
				if to.After(t) {
					to = t
				}
				params := url.Values{s.key: {s.val},
					"lastModStartDate": {frm.UTC().Format(nvdTime)}, "lastModEndDate": {to.UTC().Format(nvdTime)}}
				if !s.early && p.minScore() == CriticalScore {
					params.Set("cvssV3Severity", "CRITICAL")
				}
				cves, err := nvdQuery(ctxOf(cfg), cfg.Str("url", nvdAPI), params, apiKey)
				if err != nil {
					return nil, err
				}
				for i := range cves {
					c := &cves[i]
					desc := c.desc()
					published, err := parseTime(c.Published)
					if err != nil || published.Before(oldest) || !p.Accepts(desc) {
						continue
					}
					if s.early && !p.early(c) {
						continue
					}
					cpe := ""
					if s.key == "virtualMatchString" {
						cpe = s.val
						if !c.vulnerable(cpe) {
							continue
						}
					}
					score, sev := c.score()
					f := &Finding{ID: c.ID, Product: p.Name, Summary: desc, Score: score, Severity: sev,
						KEV: c.CISAExploit != nil, Published: published, Early: s.early,
						URLs: []string{"https://nvd.nist.gov/vuln/detail/" + c.ID}, Sources: set("nvd")}
					f.Min = p.MinScore
					if params.Get("cvssV3Severity") == "" && !f.Alerts() {
						continue // read without NVD's severity filter: the threshold is applied here
					}
					if c.LastModified != "" {
						f.Updated, _ = parseTime(c.LastModified)
					}
					if cpe != "" {
						f.Fixed = c.fixedIn(cpe)
					}
					findings = append(findings, f)
				}
				frm = to
			}
		}
	}
	return findings, nil
}

// pendingStatus are NVD's states before analysis. "Deferred" is left out: NVD will not
// analyse those, and they are almost all old or third-party.
var pendingStatus = map[string]bool{"Received": true, "Awaiting Analysis": true, "Undergoing Analysis": true}

var cveID = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)

// FetchPending reads every CVE NVD changed since a time, with no product filter, and
// keeps the ones it has not analysed yet (no CPE) whose description names a watched
// product, whatever their score. The CPE and severity searches cannot see these (NVD
// filters on its own analysis), so a CVE its publisher already rates 9.2 can wait days
// unseen. It also returns the ones analysed since, so the panel can drop them. These
// are never alerted: the panel lists them.
func FetchPending(products []*Product, since time.Time, cfg Table) ([]*Pending, []Reviewed, error) {
	apiKey := nvdKey(cfg)
	t := now()
	oldest := t.AddDate(0, 0, -cfg.Int("max_age_days", 90))
	var pending []*Pending
	var reviewed []Reviewed
	for frm := since; frm.Before(t); {
		to := frm.Add(nvdMaxWindow)
		if to.After(t) {
			to = t
		}
		params := url.Values{"lastModStartDate": {frm.UTC().Format(nvdTime)}, "lastModEndDate": {to.UTC().Format(nvdTime)}}
		err := nvdEach(ctxOf(cfg), cfg.Str("url", nvdAPI), params, apiKey, func(cves []nvdCVE) {
			for i := range cves {
				c := &cves[i]
				if !cveID.MatchString(c.ID) {
					continue
				}
				if c.VulnStatus == "Rejected" { // leaves the list, if it was there
					reviewed = append(reviewed, Reviewed{ID: c.ID, Status: c.VulnStatus})
					continue
				}
				score, sev := c.score()
				if len(c.Configurations) > 0 || !pendingStatus[c.VulnStatus] {
					reviewed = append(reviewed, Reviewed{ID: c.ID, Status: c.VulnStatus, Score: score})
					continue
				}
				published, err := parseTime(c.Published)
				if err != nil || published.Before(oldest) {
					continue
				}
				desc := c.desc()
				var names []string
				for _, p := range products {
					if p.Pending(desc, c.Source) {
						names = append(names, p.Name)
					}
				}
				if len(names) == 0 {
					continue
				}
				pd := &Pending{ID: c.ID, Products: names, Summary: desc, Score: score, Severity: sev,
					Status: c.VulnStatus, Published: published}
				pd.Updated, _ = parseTime(c.LastModified)
				pending = append(pending, pd)
			}
		})
		if err != nil {
			return nil, nil, err
		}
		frm = to
	}
	return pending, reviewed, nil
}

// nvdLookup fetches one CVE by id (to fill score and date for KEV-only findings).
func nvdLookup(id string, cfg Table) (*nvdCVE, error) {
	res, err := nvdQuery(ctxOf(cfg), cfg.Str("url", nvdAPI), url.Values{"cveId": {id}}, nvdKey(cfg))
	if err != nil || len(res) == 0 {
		return nil, err
	}
	return &res[0], nil
}

// ---------------------------------------------------------------- CISA KEV

var kevFeed = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

type kevCatalog struct {
	Vulnerabilities []struct {
		CVEID             string `json:"cveID"`
		VendorProject     string `json:"vendorProject"`
		Product           string `json:"product"`
		VulnerabilityName string `json:"vulnerabilityName"`
		ShortDescription  string `json:"shortDescription"`
		DateAdded         string `json:"dateAdded"`
	} `json:"vulnerabilities"`
}

func fetchKEV(products []*Product, since time.Time, cfg Table) ([]*Finding, error) {
	var data kevCatalog
	if err := getJSON(cfg.Str("url", kevFeed), req{ctx: ctxOf(cfg), timeout: 60 * time.Second}, &data); err != nil {
		return nil, err
	}
	var findings []*Finding
	for _, v := range data.Vulnerabilities {
		added, err := parseTime(v.DateAdded)
		if err != nil || added.Before(since) {
			continue
		}
		label := v.VendorProject + " " + v.Product
		text := label + " " + v.VulnerabilityName + " " + v.ShortDescription
		for _, p := range products {
			if p.MatchesKEV(label) && p.Accepts(text) {
				findings = append(findings, &Finding{ID: v.CVEID, Product: p.Name,
					Summary: strings.TrimSpace(v.VulnerabilityName + ". " + v.ShortDescription),
					KEV:     true, KEVAdded: added, URLs: []string{"https://nvd.nist.gov/vuln/detail/" + v.CVEID},
					Sources: set("kev")})
			}
		}
	}
	return findings, nil
}

// ---------------------------------------------------------------- GitHub advisories

var ghsaAPI = "https://api.github.com/repos/%s/security-advisories?state=published&per_page=100&sort=updated&direction=desc"

type ghsaScore struct {
	Score *float64 `json:"score"`
}

type ghsaAdvisory struct {
	GHSAID         string     `json:"ghsa_id"`
	CVEID          string     `json:"cve_id"`
	HTMLURL        string     `json:"html_url"`
	Summary        string     `json:"summary"`
	Description    string     `json:"description"`
	Severity       string     `json:"severity"`
	UpdatedAt      string     `json:"updated_at"`
	PublishedAt    string     `json:"published_at"`
	CVSS           *ghsaScore `json:"cvss"`
	CVSSSeverities *struct {
		Score  *float64   `json:"score"`
		CVSSv3 *ghsaScore `json:"cvss_v3"`
		CVSSv4 *ghsaScore `json:"cvss_v4"`
	} `json:"cvss_severities"`
	Vulnerabilities []struct {
		PatchedVersions string `json:"patched_versions"`
	} `json:"vulnerabilities"`
}

func (a *ghsaAdvisory) score() float64 {
	var all []*float64
	if a.CVSS != nil {
		all = append(all, a.CVSS.Score)
	}
	if s := a.CVSSSeverities; s != nil {
		all = append(all, s.Score)
		if s.CVSSv3 != nil {
			all = append(all, s.CVSSv3.Score)
		}
		if s.CVSSv4 != nil {
			all = append(all, s.CVSSv4.Score)
		}
	}
	best := 0.0
	for _, x := range all {
		if x != nil && *x > best {
			best = *x
		}
	}
	return best
}

var patchedJunk = regexp.MustCompile(`[<>=v\s]`)

// ghsaRepo is a GitHub owner/repo; anything else would change the API path.
var ghsaRepo = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)

// GitHubRepo says repo is owner/repo: one slash, and neither part "." or "..", which the
// API host would resolve (`../orgs` reaches /orgs with the token). The panel and the API
// use it too, so a stored product never holds one.
func GitHubRepo(repo string) bool {
	if !ghsaRepo.MatchString(repo) {
		return false
	}
	owner, name, _ := strings.Cut(repo, "/")
	return owner != "." && owner != ".." && name != "." && name != ".."
}

// ghsaPath is owner/repo with each part escaped for the URL path.
func ghsaPath(repo string) string {
	owner, name, _ := strings.Cut(repo, "/")
	return url.PathEscape(owner) + "/" + url.PathEscape(name)
}

func fetchGHSA(products []*Product, since time.Time, cfg Table) ([]*Finding, error) {
	headers := map[string]string{"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
	tok, given := cfg[keyField].(string)
	if !given {
		tok = os.Getenv(cfg.Str("token_env", "GITHUB_TOKEN"))
	}
	if tok != "" {
		headers["Authorization"] = "Bearer " + tok
	}
	var findings []*Finding
	for _, p := range products {
		for _, repo := range p.GitHubRepos {
			if !GitHubRepo(repo) {
				return nil, fmt.Errorf("product %q: github repo must be owner/repo, got %q", p.Name, repo)
			}
			var advs []ghsaAdvisory
			if err := getJSON(fmt.Sprintf(cfg.Str("url", ghsaAPI), ghsaPath(repo)), req{ctx: ctxOf(cfg), headers: headers}, &advs); err != nil {
				return nil, err
			}
			for _, a := range advs {
				updated, err := parseTime(a.UpdatedAt)
				if err != nil {
					continue
				}
				if updated.Before(since) {
					break // sorted by update time, newest first
				}
				if !p.Accepts(a.Summary + " " + a.Description) {
					continue
				}
				var fixed []string
				unfixed := false
				for _, v := range a.Vulnerabilities {
					pv := patchedJunk.ReplaceAllString(v.PatchedVersions, "")
					if pv == "" {
						unfixed = true
					}
					for _, x := range strings.Split(pv, ",") {
						if x != "" {
							fixed = appendNew(fixed, x)
						}
					}
				}
				id := a.CVEID
				if id == "" {
					id = a.GHSAID
				}
				f := &Finding{ID: id, Product: p.Name, Summary: a.Summary, Score: a.score(), Severity: a.Severity,
					URLs: []string{a.HTMLURL}, Aliases: set(a.GHSAID), Sources: set("ghsa"),
					Fixed: fixed, Unfixed: unfixed, Updated: updated}
				if a.PublishedAt != "" {
					f.Published, _ = parseTime(a.PublishedAt)
				}
				findings = append(findings, f)
			}
		}
	}
	return findings, nil
}
