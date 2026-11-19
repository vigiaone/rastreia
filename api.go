package main

import (
	"encoding/json"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"gitlab.gutocarvalho.net/open/gcn/cve-watch/internal/store"
	"gitlab.gutocarvalho.net/open/gcn/goweb/auth"
)

// The read-only API (/api/v1): what the panel shows, as JSON, for scripts and agents. A
// request needs a token (cve-watch token add ...) or a signed-in browser session; tokens
// are viewer level and never reach a page (open/gcn/goweb, decision 0008 there, ADR 0008
// here). Nothing here writes.

const (
	apiMaxLimit     = 200
	apiDefaultLimit = 50
)

func (s *server) apiRoutes(mux *http.ServeMux) {
	guard := func(h http.HandlerFunc) http.Handler { return s.auth.RequireToken(s.tokens, auth.Viewer, h) }
	mux.Handle("GET /api/v1/findings", guard(s.apiFindings))
	mux.Handle("GET /api/v1/pending", guard(s.apiPending))
	mux.Handle("GET /api/v1/products", guard(s.apiProducts))
	mux.Handle("GET /api/v1/health", guard(s.apiHealth))
	mux.Handle("GET /api/v1/cve/{id}", guard(s.apiCVE))
	// anything else under /api: JSON, and still behind the token (no route listing for free)
	mux.Handle("/api/", guard(func(w http.ResponseWriter, _ *http.Request) { apiJSON(w, http.StatusNotFound, apiErr("not_found")) }))
}

func apiErr(code string) map[string]string { return map[string]string{"error": code} }

func apiJSON(w http.ResponseWriter, status int, v any) {
	h := w.Header()
	h.Set("Content-Type", "application/json; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

// apiTime is RFC 3339 UTC, or null when unknown.
func apiTime(t time.Time) *string {
	if t.IsZero() {
		return nil
	}
	s := t.UTC().Format(time.RFC3339)
	return &s
}

// apiPage reads limit and offset (limit 1..200, default 50).
func apiPage(r *http.Request) (limit, offset int, ok bool) {
	q := r.URL.Query()
	limit, offset = apiDefaultLimit, 0
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > apiMaxLimit {
			return 0, 0, false
		}
		limit = n
	}
	if v := q.Get("offset"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 || n > 1_000_000 {
			return 0, 0, false
		}
		offset = n
	}
	return limit, offset, true
}

// apiFilters reads the panel's filters: days (1..365, default 30), product, q, kev, open.
func apiFilters(r *http.Request) (filters, bool) {
	q := r.URL.Query()
	f := filters{Days: 30, Product: q.Get("product"), Query: strings.TrimSpace(q.Get("q")), KEV: q.Get("kev") == "1", Open: q.Get("open") == "1"}
	if v := q.Get("days"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 365 {
			return f, false
		}
		f.Days = n
	}
	if len([]rune(f.Query)) > 100 || len(f.Product) > 200 {
		return f, false
	}
	return f, true
}

type apiFinding struct {
	ID        string   `json:"id"`
	Product   string   `json:"product"`
	Summary   string   `json:"summary"`
	Score     float64  `json:"score"`
	Severity  string   `json:"severity,omitempty"`
	KEV       bool     `json:"kev"`
	NoFix     bool     `json:"no_fix_yet"`
	Fixed     []string `json:"fixed"`
	Debian    []string `json:"debian"`
	Sources   []string `json:"sources"`
	URLs      []string `json:"urls"`
	Published *string  `json:"published"`
	KEVAdded  *string  `json:"kev_added"`
	When      *string  `json:"alerted_or_seen"`
	Reason    string   `json:"reason"` // new | kev | critical | init | imported; "" = not sent
}

func findingOf(r store.Row) apiFinding {
	nz := func(xs []string) []string {
		if xs == nil {
			return []string{}
		}
		return xs
	}
	return apiFinding{ID: r.ID, Product: r.Product, Summary: r.Summary, Score: r.Score, Severity: r.Severity, KEV: r.KEV,
		NoFix: r.Open(), Fixed: nz(r.Fixed), Debian: nz(r.Debian), Sources: nz(r.Sources), URLs: nz(r.URLs),
		Published: apiTime(r.Published), KEVAdded: apiTime(r.KEVAdded), When: apiTime(r.When), Reason: r.Reason}
}

// GET /api/v1/findings?days=30&product=&q=&kev=1&open=1&limit=50&offset=0
func (s *server) apiFindings(w http.ResponseWriter, r *http.Request) {
	f, ok := apiFilters(r)
	limit, offset, ok2 := apiPage(r)
	if !ok || !ok2 {
		apiJSON(w, http.StatusBadRequest, apiErr("bad_parameter"))
		return
	}
	rows, err := s.db.Findings(store.Filter{Since: s.since(f.Days), Product: f.Product, Query: f.Query, OnlyKEV: f.KEV, OnlyOpen: f.Open})
	if err != nil {
		s.apiFail(w, "findings", err)
		return
	}
	out := []apiFinding{}
	for i := offset; i < len(rows) && len(out) < limit; i++ {
		out = append(out, findingOf(rows[i]))
	}
	apiJSON(w, http.StatusOK, map[string]any{"version": version, "days": f.Days, "total": len(rows),
		"limit": limit, "offset": offset, "findings": out})
}

type apiPendingCVE struct {
	ID        string   `json:"id"`
	Products  []string `json:"products"`
	Summary   string   `json:"summary"`
	Score     float64  `json:"score"` // the publisher's, 0 = none
	Status    string   `json:"nvd_status"`
	Published *string  `json:"published"`
	FirstSeen *string  `json:"first_seen"`
	URL       string   `json:"url"`
}

func pendingOf(r store.PendingRow) apiPendingCVE {
	return apiPendingCVE{ID: r.ID, Products: r.Products, Summary: r.Summary, Score: r.Score, Status: r.Status,
		Published: apiTime(r.Published), FirstSeen: apiTime(r.FirstSeen), URL: r.URL()}
}

// GET /api/v1/pending?product=&q=&limit=50&offset=0: CVEs NVD has not analysed yet, highest
// score first, and the count per product.
func (s *server) apiPending(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	product, query := q.Get("product"), strings.TrimSpace(q.Get("q"))
	limit, offset, ok := apiPage(r)
	if !ok || len(product) > 200 || len([]rune(query)) > 100 {
		apiJSON(w, http.StatusBadRequest, apiErr("bad_parameter"))
		return
	}
	rows, total, err := s.db.PendingCVEs(product, query, limit, offset)
	if err != nil {
		s.apiFail(w, "pending", err)
		return
	}
	groups, err := s.db.PendingGroups(query, 0)
	if err != nil {
		s.apiFail(w, "pending", err)
		return
	}
	counts := map[string]int{}
	for _, g := range groups {
		if product == "" || g.Product == product {
			counts[g.Product] = g.Total
		}
	}
	read, err := s.db.PendingRun()
	if err != nil {
		s.apiFail(w, "pending", err)
		return
	}
	out := []apiPendingCVE{}
	for _, row := range rows {
		out = append(out, pendingOf(row))
	}
	apiJSON(w, http.StatusOK, map[string]any{"version": version, "read_from_nvd": apiTime(read), "total": total,
		"limit": limit, "offset": offset, "per_product": counts, "pending": out})
}

// GET /api/v1/products?days=30: every watched product, how it is searched and its count.
func (s *server) apiProducts(w http.ResponseWriter, r *http.Request) {
	f, ok := apiFilters(r)
	if !ok {
		apiJSON(w, http.StatusBadRequest, apiErr("bad_parameter"))
		return
	}
	prods, err := s.products.ProductList(s.since(f.Days))
	if err != nil {
		s.apiFail(w, "products", err)
		return
	}
	type apiProduct struct {
		Name     string   `json:"name"`
		Origin   string   `json:"origin"`
		Paused   bool     `json:"paused"`
		Findings int      `json:"findings"`
		CPEs     []string `json:"cpes"`
		Keywords []string `json:"keywords"`
		Repos    []string `json:"github_repos"`
		Debian   []string `json:"debian_packages"`
		CNA      []string `json:"cna"`
	}
	nz := func(xs []string) []string {
		if xs == nil {
			return []string{}
		}
		return xs
	}
	out := []apiProduct{}
	for _, p := range prods {
		out = append(out, apiProduct{Name: p.Name, Origin: p.Origin, Paused: p.Paused, Findings: p.Count, CPEs: nz(p.CPEs),
			Keywords: nz(p.Keywords), Repos: nz(p.GitHubRepos), Debian: nz(p.DebianPackages), CNA: nz(p.CNA)})
	}
	apiJSON(w, http.StatusOK, map[string]any{"version": version, "days": f.Days, "products": out})
}

// GET /api/v1/health: the last check, the sources over the last 24 h, the last NVD read.
func (s *server) apiHealth(w http.ResponseWriter, _ *http.Request) {
	last, err := s.db.LastCheck()
	if err != nil {
		s.apiFail(w, "health", err)
		return
	}
	runs, err := s.db.Runs(s.now().Add(-24 * time.Hour))
	if err != nil {
		s.apiFail(w, "health", err)
		return
	}
	read, err := s.db.PendingRun()
	if err != nil {
		s.apiFail(w, "health", err)
		return
	}
	type src struct {
		Name      string  `json:"name"`
		Runs      int     `json:"runs"`
		Failed    int     `json:"failed"`
		LastError *string `json:"last_error"`
	}
	sources := []src{}
	for _, h := range health(runs) {
		sources = append(sources, src{h.Name, h.Runs, h.Failed, apiTime(h.LastError)})
	}
	apiJSON(w, http.StatusOK, map[string]any{"version": version, "last_check": apiTime(last.At), "last_check_ok": last.OK,
		"pending_read_from_nvd": apiTime(read), "sources_24h": sources})
}

var apiCVEID = regexp.MustCompile(`^(CVE-\d{4}-\d{4,}|GHSA(-[23456789cfghjmpqrvwx]{4}){3})$`)

// GET /api/v1/cve/{id}: one CVE (or GHSA), as an alert and/or as not analysed yet.
func (s *server) apiCVE(w http.ResponseWriter, r *http.Request) {
	id := strings.ToUpper(r.PathValue("id"))
	if strings.HasPrefix(id, "GHSA-") {
		id = "GHSA-" + strings.ToLower(id[5:])
	}
	if !apiCVEID.MatchString(id) {
		apiJSON(w, http.StatusBadRequest, apiErr("bad_id"))
		return
	}
	rows, err := s.db.Findings(store.Filter{Since: time.Unix(0, 0), Query: id}) // every date
	if err != nil {
		s.apiFail(w, "cve", err)
		return
	}
	var found []apiFinding
	for _, row := range rows {
		if row.ID == id || containsFold(row.URLs, id) {
			found = append(found, findingOf(row))
		}
	}
	pend, _, err := s.db.PendingCVEs("", id, 50, 0)
	if err != nil {
		s.apiFail(w, "cve", err)
		return
	}
	var pending *apiPendingCVE
	for _, p := range pend {
		if p.ID == id {
			v := pendingOf(p)
			pending = &v
		}
	}
	if len(found) == 0 && pending == nil {
		apiJSON(w, http.StatusNotFound, map[string]any{"version": version, "id": id, "error": "not_found"})
		return
	}
	if found == nil {
		found = []apiFinding{}
	}
	apiJSON(w, http.StatusOK, map[string]any{"version": version, "id": id, "findings": found, "pending": pending})
}

func containsFold(xs []string, sub string) bool {
	for _, x := range xs {
		if strings.Contains(strings.ToLower(x), strings.ToLower(sub)) {
			return true
		}
	}
	return false
}

// apiFail logs the error and answers 500 without detail (rule 8).
func (s *server) apiFail(w http.ResponseWriter, what string, err error) {
	s.logf("api %s: %v", what, err)
	apiJSON(w, http.StatusInternalServerError, apiErr("internal"))
}
