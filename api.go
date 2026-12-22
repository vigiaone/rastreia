package main

import (
	"context"
	_ "embed"
	"log"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"gitlab.gutocarvalho.net/open/base/goweb/api"
	"gitlab.gutocarvalho.net/open/base/goweb/auth"
	"gitlab.gutocarvalho.net/open/base/goweb/metrics"
	"gitlab.gutocarvalho.net/open/vigia/rastreia/internal/store"
)

// openapiDoc is the API's contract, served at /api/v1/openapi.json and checked against the
// routes in api_test.go.
//
//go:embed openapi.yaml
var openapiDoc []byte

// The read-only API (/api/v1): what the panel shows, as JSON, for scripts and agents. A
// request needs a token (rastreia token add ...) or a signed-in browser session; tokens
// are viewer level and never reach a page (open/base/goweb, decision 0008 there, ADR 0008
// here). Nothing here writes. The shape is goweb's api package (decision 0009 there): one
// style for every app of the family, with the OpenAPI document as the contract.

// apiRoutes registers the API and returns its router (the tests hold its routes against
// openapi.yaml).
func (s *server) apiRoutes(mux *http.ServeMux) *api.Router {
	guard := func(h http.Handler) http.Handler { return s.auth.RequireToken(s.tokens, auth.Viewer, h) }
	r := api.NewRouter(mux, guard) // unknown /api/v1 paths: JSON 404, still behind the token
	r.Handle("GET /findings", guard(http.HandlerFunc(s.apiFindings)))
	r.Handle("GET /pending", guard(http.HandlerFunc(s.apiPending)))
	r.Handle("GET /products", guard(http.HandlerFunc(s.apiProducts)))
	r.Handle("GET /health", guard(http.HandlerFunc(s.apiHealth)))
	r.Handle("GET /runs", guard(http.HandlerFunc(s.apiRuns)))
	r.Handle("GET /cve/{id}", guard(http.HandlerFunc(s.apiCVE)))
	r.Handle("GET /products/{name}", guard(http.HandlerFunc(s.apiProduct)))
	r.Handle("GET /config", guard(http.HandlerFunc(s.apiConfig)))
	s.writeRoutes(r)
	if err := r.ServeSpec(openapiDoc); err != nil {
		panic(err) // the embedded document is checked by the tests
	}
	return r
}

func badParameter(w http.ResponseWriter, msg string) {
	api.Error(w, http.StatusBadRequest, api.CodeBadParameter, msg)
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
	ID         string   `json:"id"`
	Product    string   `json:"product"`
	Summary    string   `json:"summary"`
	Score      float64  `json:"score"`
	Severity   string   `json:"severity,omitempty"`
	KEV        bool     `json:"kev"`
	NoFix      bool     `json:"no_fix_yet"`
	PartialFix bool     `json:"partial_fix"`
	Fixed      []string `json:"fixed"`
	Debian     []string `json:"debian"`
	Sources    []string `json:"sources"`
	URLs       []string `json:"urls"`
	Published  *string  `json:"published"`
	KEVAdded   *string  `json:"kev_added"`
	When       *string  `json:"alerted_or_seen"`
	Reason     string   `json:"reason"` // new | kev | critical | init | imported; "" = not sent
}

func findingOf(r store.Row) apiFinding {
	nz := func(xs []string) []string {
		if xs == nil {
			return []string{}
		}
		return xs
	}
	return apiFinding{ID: r.ID, Product: r.Product, Summary: r.Summary, Score: r.Score, Severity: r.Severity, KEV: r.KEV,
		NoFix: r.Open(), PartialFix: r.Partial(), Fixed: nz(r.Fixed), Debian: nz(r.Debian), Sources: nz(r.Sources), URLs: nz(r.URLs),
		Published: api.Time(r.Published), KEVAdded: api.Time(r.KEVAdded), When: api.Time(r.When), Reason: r.Reason}
}

// GET /api/v1/findings?days=30&product=&q=&kev=1&open=1&limit=50&offset=0
func (s *server) apiFindings(w http.ResponseWriter, r *http.Request) {
	f, ok := apiFilters(r)
	page, err := api.ParsePage(r)
	if !ok || err != nil {
		badParameter(w, "days 1-365, q up to 100 characters, limit 1-200, offset 0-1000000")
		return
	}
	rows, err := s.db.Findings(store.Filter{Since: s.since(f.Days), Product: f.Product, Query: f.Query, OnlyKEV: f.KEV, OnlyOpen: f.Open})
	if err != nil {
		s.apiFail(w, "findings", err)
		return
	}
	window, list := api.Window(rows, page)
	out := []apiFinding{}
	for _, row := range window {
		out = append(out, findingOf(row))
	}
	api.JSON(w, http.StatusOK, struct {
		Version string `json:"version"`
		Days    int    `json:"days"`
		api.List
		Findings []apiFinding `json:"findings"`
	}{version, f.Days, list, out})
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
		Published: api.Time(r.Published), FirstSeen: api.Time(r.FirstSeen), URL: r.URL()}
}

// GET /api/v1/pending?product=&q=&limit=50&offset=0: CVEs NVD has not analysed yet, highest
// score first, and the count per product.
func (s *server) apiPending(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	product, query := q.Get("product"), strings.TrimSpace(q.Get("q"))
	page, err := api.ParsePage(r)
	if err != nil || len(product) > 200 || len([]rune(query)) > 100 {
		badParameter(w, "q up to 100 characters, limit 1-200, offset 0-1000000")
		return
	}
	rows, total, err := s.db.PendingCVEs(product, query, page.Limit, page.Offset)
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
	api.JSON(w, http.StatusOK, struct {
		Version     string  `json:"version"`
		ReadFromNVD *string `json:"read_from_nvd"`
		api.List
		PerProduct map[string]int  `json:"per_product"`
		Pending    []apiPendingCVE `json:"pending"`
	}{version, api.Time(read), api.List{Total: total, Limit: page.Limit, Offset: page.Offset}, counts, out})
}

// GET /api/v1/products?days=30: every watched product, how it is searched and its count.
func (s *server) apiProducts(w http.ResponseWriter, r *http.Request) {
	f, ok := apiFilters(r)
	if !ok {
		badParameter(w, "days 1-365")
		return
	}
	prods, err := s.products.ProductList(s.since(f.Days))
	if err != nil {
		s.apiFail(w, "products", err)
		return
	}
	out := []apiProduct{}
	for _, p := range prods {
		out = append(out, apiProductOf(p))
	}
	api.JSON(w, http.StatusOK, map[string]any{"version": version, "days": f.Days, "products": out})
}

// apiRunItem is one check of the run log. Errors is a count: the text stays on the panel.
type apiRunItem struct {
	At       *string  `json:"at"`
	OK       bool     `json:"ok"`
	Errors   int      `json:"errors"`
	Sources  []string `json:"sources"`
	Matched  int      `json:"matched"`
	Critical int      `json:"critical"`
	New      int      `json:"new"`
}

// GET /api/v1/runs?limit=: the latest checks, newest first (at most 200), and the schedule.
func (s *server) apiRuns(w http.ResponseWriter, r *http.Request) {
	page, err := api.ParsePage(r)
	if err != nil || page.Offset != 0 {
		badParameter(w, "limit 1-200 (no offset: the latest checks only)")
		return
	}
	runs, err := s.db.RecentRuns(page.Limit)
	if err != nil {
		s.apiFail(w, "runs", err)
		return
	}
	out := []apiRunItem{}
	for _, run := range runs {
		srcs := run.Sources
		if srcs == nil {
			srcs = []string{}
		}
		out = append(out, apiRunItem{At: api.Time(run.At), OK: run.OK, Errors: len(run.Errors), Sources: srcs,
			Matched: run.Matched, Critical: run.Critical, New: run.New})
	}
	sc, _ := s.schedule()
	api.JSON(w, http.StatusOK, map[string]any{"version": version, "every_hours": sc.EveryHours, "minute": sc.Minute, "runs": out})
}

// GET /api/v1/health: the last check, the sources over the last 24 h, the last NVD read.
func (s *server) apiHealth(w http.ResponseWriter, _ *http.Request) {
	a, err := s.healthAnswer()
	if err != nil {
		s.apiFail(w, "health", err)
		return
	}
	status := a.Settle() // before a is copied into the answer: it sets a.Status
	api.JSON(w, status, a)
}

// newMetrics is what /metrics shows (goweb metrics): the requests and the health's checks.
func (s *server) newMetrics() *metrics.Registry {
	m := metrics.New("rastreia", version)
	m.Health(func(context.Context) api.Health {
		a, err := s.healthAnswer()
		if err != nil {
			log.Printf("metrics: health: %v", err)
			return api.Health{Checks: map[string]api.Check{"database": {Status: api.StatusDown}}}
		}
		h := a.Health
		h.Checks = metricChecks(a.Checks)
		h.Checks["database"] = api.Check{Status: api.StatusOK}
		return h
	})
	return m
}

type apiSource struct {
	Name      string  `json:"name"`
	Runs      int     `json:"runs"`
	Failed    int     `json:"failed"`
	LastError *string `json:"last_error"`
}

type apiHealthAnswer struct {
	api.Health
	LastCheck   *string     `json:"last_check"`
	LastCheckOK bool        `json:"last_check_ok"`
	PendingRead *string     `json:"pending_read_from_nvd"`
	Sources     []apiSource `json:"sources_24h"`
}

// metricChecks is the health's checks with fixed names only. A source's name comes from the run
// log, where a failed web product is `web product "its name"`: words typed on the panel, which
// /metrics, open to whoever reaches its port, must not show. Those go into one check, the worst.
func metricChecks(in map[string]api.Check) map[string]api.Check {
	rank := map[string]int{api.StatusOK: 0, api.StatusDegraded: 1, api.StatusDown: 2}
	out := map[string]api.Check{}
	for name, c := range in {
		switch src, isSource := strings.CutPrefix(name, "source:"); {
		case !isSource, src == "nvd", src == "kev", src == "ghsa":
		case strings.HasPrefix(src, "web product"):
			name = "source:web_products"
		default:
			name = "source:other"
		}
		if old, ok := out[name]; !ok || rank[c.Status] > rank[old.Status] {
			out[name] = c
		}
	}
	return out
}

// healthAnswer reads the health, for the API and /metrics.
func (s *server) healthAnswer() (apiHealthAnswer, error) {
	last, err := s.db.LastCheck()
	if err != nil {
		return apiHealthAnswer{}, err
	}
	runs, err := s.db.Runs(s.now().Add(-24 * time.Hour))
	if err != nil {
		return apiHealthAnswer{}, err
	}
	read, err := s.db.PendingRun()
	if err != nil {
		return apiHealthAnswer{}, err
	}
	h := api.Health{App: "rastreia", Version: version, Checks: map[string]api.Check{}}
	check := api.Check{Status: api.StatusOK, At: api.Time(last.At)}
	switch {
	case last.At.IsZero():
		check = api.Check{Status: api.StatusDegraded, Detail: "no check has run yet"}
	case !last.OK:
		check.Status, check.Detail = api.StatusDegraded, "the last check failed"
	case s.now().Sub(last.At) > 13*time.Hour: // two missed 6-hour rounds
		check.Status, check.Detail = api.StatusDegraded, "the last check is late"
	}
	h.Checks["last_check"] = check
	sources := []apiSource{}
	for _, sh := range health(runs) {
		sources = append(sources, apiSource{sh.Name, sh.Runs, sh.Failed, api.Time(sh.LastError)})
		c := api.Check{Status: api.StatusOK}
		if sh.Failed > 0 {
			c = api.Check{Status: api.StatusDegraded, Detail: strconv.Itoa(sh.Failed) + " of " + strconv.Itoa(sh.Runs) + " runs failed in 24 h", At: api.Time(sh.LastError)}
		}
		h.Checks["source:"+sh.Name] = c
	}
	return apiHealthAnswer{h, api.Time(last.At), last.OK, api.Time(read), sources}, nil
}

var apiCVEID = regexp.MustCompile(`^(CVE-\d{4}-\d{4,}|GHSA(-[23456789cfghjmpqrvwx]{4}){3})$`)

// GET /api/v1/cve/{id}: one CVE (or GHSA), as an alert and/or as not analysed yet.
func (s *server) apiCVE(w http.ResponseWriter, r *http.Request) {
	id := strings.ToUpper(r.PathValue("id"))
	if strings.HasPrefix(id, "GHSA-") {
		id = "GHSA-" + strings.ToLower(id[5:])
	}
	if !apiCVEID.MatchString(id) {
		api.Error(w, http.StatusBadRequest, "bad_id", "a CVE-YYYY-NNNN or GHSA-xxxx-xxxx-xxxx id")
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
		api.Fail(w, http.StatusNotFound, struct {
			api.Problem
			Version string `json:"version"`
			ID      string `json:"id"`
		}{api.Problem{Error: api.CodeNotFound, Message: "no alert and nothing pending for this id"}, version, id})
		return
	}
	if found == nil {
		found = []apiFinding{}
	}
	api.JSON(w, http.StatusOK, map[string]any{"version": version, "id": id, "findings": found, "pending": pending})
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
	api.Error(w, http.StatusInternalServerError, api.CodeInternal, "")
}
