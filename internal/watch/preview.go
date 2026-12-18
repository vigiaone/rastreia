package watch

import (
	"context"
	"errors"
	"fmt"
	"go.yaml.in/yaml/v3"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

// Preview is what a product would find, for the panel's "Test" button. Nothing is
// stored and nothing is sent.
type Preview struct {
	Days     int
	Matched  int        // findings from every source, merged
	Critical []*Finding // the ones that would alert, worst first
	KEV      int
	Errors   []string // a source that failed
}

// PreviewDays is how far back a test looks: one NVD window, so a test fits in a page load.
const PreviewDays = 119

// Keys are the API keys a test may use (optional; without them NVD is much slower).
type Keys struct{ NVD, GitHub string }

// ErrTooSlow: the sources did not answer in time.
var ErrTooSlow = errors.New("the sources took too long")

// ErrBusy: another test is running in this process; one at a time.
var ErrBusy = errors.New("another test is running")

// PreviewParallel is how many searches of a test run at once: NVD allows 5 requests in
// 30 s without a key, and the worker's own checks share the address.
const PreviewParallel = 3

// previewLock lets one test run at a time per process, so repeated clicks cannot pile up
// searches against NVD.
var previewLock = make(chan struct{}, 1)

// RunPreview runs the product against NVD, KEV and GitHub for PreviewDays, the sources
// (and each NVD search) PreviewParallel at a time. When ctx ends, it returns what has
// arrived and names the sources still running as too slow: NVD's CPE search alone can
// take 20 s. Every request and wait stops with ctx, and RunPreview returns only once
// they have: nothing it started outlives it. A second test while one runs gets ErrBusy.
func RunPreview(ctx context.Context, p *Product, k Keys) (*Preview, error) {
	if err := p.compile(); err != nil {
		return nil, err
	}
	select {
	case previewLock <- struct{}{}:
		defer func() { <-previewLock }()
	default:
		return nil, ErrBusy
	}
	since := now().AddDate(0, 0, -PreviewDays)
	type job struct {
		name string
		p    *Product
		src  string
	}
	var jobs []job
	for _, c := range p.CPEs { // one NVD search per CPE and keyword, so a slow one does not hold the rest
		jobs = append(jobs, job{"nvd " + c, &Product{Name: p.Name, CPEs: []string{c}, include: p.include, exclude: p.exclude}, "nvd"})
	}
	for _, kw := range p.Keywords {
		jobs = append(jobs, job{"nvd " + kw, &Product{Name: p.Name, Keywords: []string{kw}, include: p.include, exclude: p.exclude}, "nvd"})
	}
	if len(p.KEV) > 0 {
		jobs = append(jobs, job{"kev", p, "kev"})
	}
	if len(p.GitHubRepos) > 0 {
		jobs = append(jobs, job{"ghsa", p, "ghsa"})
	}
	type result struct {
		i     int
		found []*Finding
		err   error
	}
	results := make(chan result, len(jobs))
	cfgs := map[string]Table{"nvd": {"max_age_days": int64(3650)}, "kev": {}, "ghsa": {}}
	jctx, stop := context.WithCancel(ctx)
	slots := make(chan struct{}, PreviewParallel)
	var wg sync.WaitGroup
	defer func() { stop(); wg.Wait() }() // every job has ended before the lock is let go
	for i, j := range jobs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case slots <- struct{}{}:
				defer func() { <-slots }()
			case <-jctx.Done():
				results <- result{i, nil, jctx.Err()}
				return
			}
			if jctx.Err() != nil { // a free slot and the end can come together
				results <- result{i, nil, jctx.Err()}
				return
			}
			found, err := fetchWithKeys(jctx, j.src, j.p, since, cfgs[j.src], k)
			results <- result{i, found, err}
		}()
	}
	pv := &Preview{Days: PreviewDays}
	got := make([][]*Finding, len(jobs))
	done := make([]bool, len(jobs))
	for range jobs {
		select {
		case r := <-results:
			if ctx.Err() != nil && r.err != nil { // cut short by the end of the test: too slow
				continue
			}
			done[r.i] = true
			if r.err != nil {
				pv.Errors = append(pv.Errors, fmt.Sprintf("%s: %v", jobs[r.i].name, r.err))
			}
			got[r.i] = r.found
			continue
		case <-ctx.Done():
		}
		break
	}
	for i, j := range jobs {
		if !done[i] {
			pv.Errors = append(pv.Errors, j.name+": "+ErrTooSlow.Error())
		}
	}
	if len(pv.Errors) == len(jobs) && len(jobs) > 0 && ctx.Err() != nil {
		return nil, ErrTooSlow
	}
	merged := map[string]*Finding{}
	var order []string
	for _, found := range got { // in job order, so the result does not depend on timing
		for _, f := range found {
			key := f.ID
			for _, a := range sortedKeys(f.Aliases) {
				if merged[a] != nil {
					key = a
				}
			}
			if merged[key] != nil {
				merged[key].Merge(f)
			} else {
				merged[key] = f
				order = append(order, key)
			}
		}
	}
	pv.Matched = len(merged)
	for _, key := range order {
		if f := merged[key]; f.Critical() {
			pv.Critical = append(pv.Critical, f)
			if f.KEV {
				pv.KEV++
			}
		}
	}
	slices.SortStableFunc(pv.Critical, func(a, b *Finding) int {
		if a.Score != b.Score {
			if a.Score > b.Score {
				return -1
			}
			return 1
		}
		return strings.Compare(a.ID, b.ID)
	})
	return pv, nil
}

// fetchWithKeys runs one source with the panel's keys (passed in, never from config.toml)
// and its context, so the requests stop when the test does.
func fetchWithKeys(ctx context.Context, name string, p *Product, since time.Time, cfg Table, k Keys) ([]*Finding, error) {
	c := Table{ctxField: ctx}
	for key, v := range cfg {
		c[key] = v
	}
	switch name {
	case "nvd":
		c[keyField] = k.NVD
	case "ghsa":
		c[keyField] = k.GitHub
	}
	return sources[name]([]*Product{p}, since, c)
}

// CPEHit is one product prefix found in the NVD CPE dictionary.
type CPEHit struct {
	Prefix   string // cpe:2.3:a:vendor:product
	Title    string
	Versions int
}

var nvdCPEAPI = "https://services.nvd.nist.gov/rest/json/cpes/2.0"

// SearchCPE looks a name up in the NVD CPE dictionary and groups the answers by
// vendor:product, most versions first.
func SearchCPE(ctx context.Context, keyword, nvdKey string) ([]CPEHit, error) {
	keyword = strings.TrimSpace(keyword)
	if keyword == "" || len(keyword) > 60 {
		return nil, errors.New("keyword: 1 to 60 characters")
	}
	q := url.Values{"keywordSearch": {keyword}, "resultsPerPage": {"500"}}
	headers := map[string]string{}
	if nvdKey != "" {
		headers["apiKey"] = nvdKey
	}
	var data struct {
		Products []struct {
			CPE struct {
				Name   string `json:"cpeName"`
				Titles []struct {
					Title string `json:"title"`
					Lang  string `json:"lang"`
				} `json:"titles"`
			} `json:"cpe"`
		} `json:"products"`
	}
	// the request and its retries stop with ctx: nothing outlives the page
	if err := getJSON(nvdCPEAPI+"?"+q.Encode(), req{ctx: ctx, headers: headers, timeout: 20 * time.Second, retries: 2,
		retryOn: []int{403, 429, 503}}, &data); err != nil {
		if ctx.Err() != nil {
			return nil, ErrTooSlow
		}
		return nil, err
	}
	hits := map[string]*CPEHit{}
	var order []string
	for _, p := range data.Products {
		parts := strings.Split(p.CPE.Name, ":")
		if len(parts) < 5 {
			continue
		}
		prefix := strings.Join(parts[:5], ":")
		h := hits[prefix]
		if h == nil {
			h = &CPEHit{Prefix: prefix}
			for _, t := range p.CPE.Titles {
				if t.Lang == "en" {
					h.Title = cpeVersionTail.ReplaceAllString(t.Title, "")
					break
				}
			}
			hits[prefix] = h
			order = append(order, prefix)
		}
		h.Versions++
	}
	out := make([]CPEHit, 0, len(order))
	for _, k := range order {
		out = append(out, *hits[k])
	}
	// the product whose name is what was asked for first, then the most versions
	want := strings.ReplaceAll(strings.ToLower(keyword), " ", "_")
	exact := func(h CPEHit) bool { return strings.HasSuffix(h.Prefix, ":"+want) }
	slices.SortStableFunc(out, func(a, b CPEHit) int {
		if ea, eb := exact(a), exact(b); ea != eb {
			if ea {
				return -1
			}
			return 1
		}
		return b.Versions - a.Versions
	})
	return out[:min(8, len(out))], nil
}

var cpeVersionTail = regexp.MustCompile(`\s+[vV]?\d[\w.\-]*$`)

// YAMLItem is the product as an item of rastreia.yaml's products list, so a web product can
// move to the file.
func YAMLItem(p *Product) string {
	b, err := yaml.Marshal([]*Product{p})
	if err != nil {
		return ""
	}
	return string(b)
}

// TOML is the [[products]] block for config.toml (installs that have not moved to YAML yet).
func TOML(p *Product) string {
	var b strings.Builder
	b.WriteString("[[products]]\n")
	fmt.Fprintf(&b, "name = %s\n", tomlString(p.Name))
	for _, f := range []struct {
		key  string
		vals []string
	}{{"cpes", p.CPEs}, {"keywords", p.Keywords}, {"github_repos", p.GitHubRepos}, {"kev", p.KEV},
		{"include", p.Include}, {"exclude", p.Exclude}, {"debian_packages", p.DebianPackages}, {"cna", p.CNA}} {
		if len(f.vals) == 0 {
			continue
		}
		q := make([]string, len(f.vals))
		for i, v := range f.vals {
			q[i] = tomlString(v)
		}
		fmt.Fprintf(&b, "%s = [%s]\n", f.key, strings.Join(q, ", "))
	}
	return b.String()
}

func tomlString(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`, "\r", `\r`, "\t", `\t`)
	return `"` + r.Replace(s) + `"`
}
