package main

import (
	"bytes"
	"context"
	"fmt"
	"gitlab.gutocarvalho.net/open/base/goweb/apidocs"
	"gitlab.gutocarvalho.net/open/base/goweb/feedback"
	"html/template"
	"io/fs"
	"log"
	"log/slog"
	"net/http"
	"net/url"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"time"

	"gitlab.gutocarvalho.net/open/base/goweb/auth"
	"gitlab.gutocarvalho.net/open/base/goweb/probe"
	"gitlab.gutocarvalho.net/open/base/goweb/release"
	"gitlab.gutocarvalho.net/open/vigia/rastreia/internal/relnotes"
	"gitlab.gutocarvalho.net/open/vigia/rastreia/internal/store"
)

// reader is what the pages need from the store (read only).
type reader interface {
	Ping(context.Context) error
	GetConfigStatus() (store.ConfigStatus, bool, error) // the worker's view of the config file
	Findings(store.Filter) ([]store.Row, error)
	Products(since time.Time) ([]store.ProductCount, error)
	Runs(since time.Time) ([]store.Run, error)
	LastCheck() (store.Run, error)
	RecentRuns(limit int) ([]store.Run, error)
	PendingCVEs(product, query string, limit, offset int) ([]store.PendingRow, int, error)
	PendingRun() (time.Time, error)
	PendingGroups(query string, top int) ([]store.PendingGroup, error)
}

type server struct {
	latest   *release.Checker // the latest version of the app; nil with updates.check off (goweb 0022)
	probes   *probe.Probes    // /livez, /readyz and the stop
	cfg      config
	tmpl     *template.Template
	db       reader
	products productStore
	sched    scheduleStore
	creds    credentialStore
	chans    channelStore
	tester   tester
	auth     *auth.Auth
	tokens   *auth.Tokens // the API's (rastreia token ...)
	lang     liveString   // the file's lang once it changes (config_file.go)
	now      func() time.Time
}

// database is the store as the server uses it: the panel reads, the products pages write.
type database interface {
	reader
	productStore
	scheduleStore
	credentialStore
	channelStore
}

// newServer builds the server and its sign-in (open/base/goweb). Every page but the
// health check, assets and release notes needs a signed-in viewer.
func newServer(cfg config, tmpl *template.Template, db database) (*server, error) {
	s := &server{cfg: cfg, tmpl: tmpl, db: db, products: db, sched: db, creds: db, chans: db, tester: liveTester{cfg.keys}, now: time.Now,
		tokens: cfg.tokens}
	s.probes = probe.New()
	s.probes.Check("database", db.Ping)
	ac := cfg.auth
	if ac.DB != nil { // without it nobody is signed in
		s.probes.Check("sign-in database", ac.DB.SQL.PingContext)
	}
	ac.App = "rastreia"
	ac.Title, ac.Family, ac.Version = "rastreia", cfg.family, version
	ac.Lang = s.language
	ac.Feedback = func(lang string) feedback.View { return s.cfg.feedback.View("rastreia", version, lang) }
	ac.OnError = func(w http.ResponseWriter, r *http.Request, status int, key string) {
		s.renderAuthError(w, r, status, key)
	}
	// Sign-in events go to the log (docker logs), one line each, without secrets.
	ac.OnEvent = func(r *http.Request, e auth.Event) {
		log.Printf("access: %s provider=%s account=%q level=%s detail=%q", e.Kind, e.Provider, e.Account, e.Level, e.Detail)
	}
	var err error
	if s.auth, err = auth.New(ac); err != nil {
		return nil, err
	}
	// /admin/users revokes the API tokens a local account made when it is disabled or
	// deleted, and a new account under an old name starts with none (goweb 0015).
	if l, ok := s.auth.Local(); ok {
		l.Tokens = s.tokens
	}
	return s, nil
}

func (s *server) routes() http.Handler {
	mux := http.NewServeMux()
	s.probes.Register(mux)                      // /livez and /readyz
	mux.Handle("GET /healthz", s.probes.Live()) // docker's healthcheck and Uptime Kuma
	mux.HandleFunc("GET /robots.txt", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fmt.Fprint(w, "User-agent: *\nDisallow: /\n")
	})
	assets, err := fs.Sub(assetFS, "assets")
	if err != nil {
		panic(err)
	}
	mux.Handle("GET /assets/", http.StripPrefix("/assets/", http.FileServerFS(assets)))
	s.auth.Register(mux) // /login, /auth/callback, /logout (+ /account and /admin/users for local accounts)
	mux.Handle("GET /{$}", s.auth.Require(auth.Viewer, http.HandlerFunc(s.handlePanel)))
	mux.Handle("GET /products", s.auth.Require(auth.Viewer, http.HandlerFunc(s.handleProducts)))
	mux.Handle("GET /products/form", s.auth.Require(auth.Viewer, http.HandlerFunc(s.handleProductForm))) // read-only below editor
	mux.Handle("POST /products/save", s.auth.Require(auth.Editor, limitBody(s.auth.CSRF(http.HandlerFunc(s.handleProductSave)))))
	mux.Handle("GET /settings", s.auth.Require(auth.Viewer, http.HandlerFunc(s.handleSettings)))
	mux.Handle("POST /settings/save", s.auth.Require(auth.Admin, limitBody(s.auth.CSRF(http.HandlerFunc(s.handleSettingsSave)))))
	mux.Handle("GET /settings/credentials", s.auth.Require(auth.Viewer, http.HandlerFunc(s.handleCredentials)))
	mux.Handle("POST /settings/credentials", s.auth.Require(auth.Admin, limitBody(s.auth.CSRF(http.HandlerFunc(s.handleCredentialSave)))))
	mux.Handle("GET /settings/notifications", s.auth.Require(auth.Viewer, http.HandlerFunc(s.handleNotifications)))
	mux.Handle("GET /settings/notifications/form", s.auth.Require(auth.Admin, http.HandlerFunc(s.handleChannelForm)))
	mux.Handle("POST /settings/notifications/save", s.auth.Require(auth.Admin, limitBody(s.auth.CSRF(http.HandlerFunc(s.handleChannelSave)))))
	mux.Handle("POST /settings/notifications/state", s.auth.Require(auth.Admin, limitBody(s.auth.CSRF(http.HandlerFunc(s.handleChannelState)))))
	mux.Handle("POST /settings/run", s.auth.Require(auth.Editor, limitBody(s.auth.CSRF(http.HandlerFunc(s.handleSettingsRun)))))
	mux.Handle("POST /products/state", s.auth.Require(auth.Editor, limitBody(s.auth.CSRF(http.HandlerFunc(s.handleProductState)))))
	mux.HandleFunc("GET /release-notes", s.handleNotes)
	mux.HandleFunc("GET /api-docs", s.handleAPIDocs)
	if s.auth != nil {
		mux.Handle("POST /api-docs", limitBody(s.auth.CSRF(http.HandlerFunc(s.handleAPIDocs))))
	}
	apidocs.Register(mux)
	mux.Handle("GET /release-notes.json", relnotes.JSONHandler("rastreia", version, releases))
	s.apiRoutes(mux)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		s.renderError(w, r, http.StatusNotFound)
	})
	return recoverPanics(securityHeaders(mux))
}

// maxForm caps a form's body before goweb's CSRF check reads it (that check alone allows
// 1 MiB). The largest form here, a product, takes 64 KiB; handlers may cap tighter.
const maxForm = 64 << 10

func limitBody(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, maxForm)
		next.ServeHTTP(w, r)
	})
}

// securityHeaders go on every response. The CSP allows only the app's own files: no
// inline script or style, no third party. The panel needs no script at all: filters
// are links and a GET form.
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; img-src 'self'; font-src 'self'; script-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		h.Set("X-Robots-Tag", "noindex, nofollow")
		next.ServeHTTP(w, r)
	})
}

// recoverPanics turns a panic in one request into a 500 for that request only, and
// logs the stack. The visitor never sees the panic text.
func recoverPanics(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if v := recover(); v != nil {
				if v == http.ErrAbortHandler {
					panic(v)
				}
				slog.Error("panic", "method", r.Method, "path", r.URL.Path, "panic", fmt.Sprint(v), "stack", string(debug.Stack()))
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// page is what every template gets.
type page struct {
	Lang     string
	Family   string // bolha | gcn: picks the accent and the "part of" link (VISUAL.md)
	T        map[string]string
	Version  string
	Feedback feedback.View // where to report a problem
	Release  release.View  // the version, the notice of a new one, where it runs
	Path     string
	Nav      string // which top link is current
	Notes    bool
	Releases template.HTML
	Status   int
	AuthErr  string // a sign-in error key (goweb), for the error page
	Data     any
	Account  string         // signed-in name; empty on public pages
	Local    bool           // local account: link to /account
	Admin    bool           // local administrator: link to /admin/users
	CSRF     template.HTML  // hidden field for the sign-out form
	TZ       *time.Location // dates are shown in the schedule's zone (else panel.timezone)
	Refresh  int            // seconds; reload the page (while a job runs)
	APIPage  *apidocs.Page  // /api-docs (goweb apidocs)
}

func (s *server) newPage(w http.ResponseWriter, r *http.Request) page {
	lang := s.language(w, r)
	p := page{Lang: lang, Family: s.cfg.family, T: translations[lang], Version: version, Release: s.latest.View("rastreia", version, lang, false), Feedback: s.cfg.feedback.View("rastreia", version, lang), Path: r.URL.Path, TZ: s.cfg.tz}
	if s.sched != nil {
		p.TZ = s.loc()
	}
	if s.auth != nil {
		if u, ok := s.auth.User(r); ok {
			p.Release = s.latest.View("rastreia", version, lang, u.Level >= auth.Admin)
			p.Account, p.Local = u.Name, u.Provider == "local"
			p.Admin = p.Local && u.Level >= auth.Admin
			p.CSRF = s.auth.CSRFInput(w, r)
		}
	}
	return p
}

// periods are the panel's windows, in days; 1 means "today" (since midnight in panel.timezone).
var periods = []int{1, 7, 30, 182, 365}

// filters is the panel's state, all of it in the query string.
type filters struct {
	Days    int
	Product string
	Query   string
	KEV     bool
	Open    bool
	Page    int // page of the "not analysed yet" list; 0 and 1 are the first
}

// pendingPerPage is how many CVEs not analysed yet one page lists.
const pendingPerPage = 25

func readFilters(r *http.Request) filters {
	q := r.URL.Query()
	f := filters{Days: 30, Product: q.Get("product"), Query: strings.TrimSpace(q.Get("q")), KEV: q.Get("kev") == "1", Open: q.Get("open") == "1"}
	if d, err := strconv.Atoi(q.Get("days")); err == nil && slices.Contains(periods, d) {
		f.Days = d
	}
	if n, err := strconv.Atoi(q.Get("page")); err == nil && n > 1 && n <= 10000 {
		f.Page = n
	}
	if len([]rune(f.Query)) > 100 {
		f.Query = string([]rune(f.Query)[:100])
	}
	if len(f.Product) > 200 {
		f.Product = ""
	}
	return f
}

// link is the panel URL with one thing changed. Any change but the page itself goes back
// to the first page of the "not analysed yet" list.
func (f filters) link(change func(*filters)) string {
	c := f
	c.Page = 0
	change(&c)
	v := url.Values{}
	if c.Days != 30 {
		v.Set("days", strconv.Itoa(c.Days))
	}
	if c.Product != "" {
		v.Set("product", c.Product)
	}
	if c.Query != "" {
		v.Set("q", c.Query)
	}
	if c.KEV {
		v.Set("kev", "1")
	}
	if c.Open {
		v.Set("open", "1")
	}
	if c.Page > 1 {
		v.Set("page", strconv.Itoa(c.Page))
	}
	if len(v) == 0 {
		return "/"
	}
	return "/?" + v.Encode()
}

type periodLink struct {
	Label, URL string
	Current    bool
}

type productLink struct {
	Name, URL string
	Count     int
	Current   bool
}

type sourceHealth struct {
	Name         string
	Runs, Failed int
	LastError    time.Time
}

type panelData struct {
	F         filters
	Periods   []periodLink
	Products  []productLink
	Rows      []store.Row
	Total     int
	KEV       int
	Open      int
	Hit       int
	Watched   int
	Health    []sourceHealth
	Last      store.Run
	ClearURL  string
	HasFilter bool
	// CVEs NVD has not analysed yet: one page, the total, and the page links
	Pending      []pendingGroup // one group per product, highest score first
	PendingTotal int
	PendingPage  int
	PendingPages int
	PendingPrev  string
	PendingNext  string
	PendingRead  time.Time // last read from NVD (zero = not yet)
}

func (s *server) since(days int) time.Time {
	loc := s.cfg.tz
	if s.sched != nil {
		loc = s.loc()
	}
	t := s.now().In(loc)
	if days == 1 {
		return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, loc)
	}
	return t.AddDate(0, 0, -days)
}

func (s *server) handlePanel(w http.ResponseWriter, r *http.Request) {
	p := s.newPage(w, r)
	p.Nav = "panel"
	f := readFilters(r)
	since := s.since(f.Days)
	d := panelData{F: f}
	for _, n := range periods {
		d.Periods = append(d.Periods, periodLink{Label: p.T[fmt.Sprintf("period_%d", n)], Current: n == f.Days,
			URL: f.link(func(c *filters) { c.Days = n })})
	}
	// tiles and product counts cover the whole window; the list below follows the filters
	all, err := s.db.Findings(store.Filter{Since: since})
	if err != nil {
		s.fail(w, r, "findings", err)
		return
	}
	hit := map[string]bool{}
	for _, row := range all {
		d.Total++
		if row.KEV {
			d.KEV++
		}
		if row.Open() {
			d.Open++
		}
		hit[row.Product] = true
	}
	d.Hit = len(hit)
	prods, err := s.db.Products(since)
	if err != nil {
		s.fail(w, r, "products", err)
		return
	}
	d.Watched = len(prods)
	for _, pc := range prods {
		name := pc.Name
		d.Products = append(d.Products, productLink{Name: name, Count: pc.Count, Current: name == f.Product,
			URL: f.link(func(c *filters) {
				if c.Product == name {
					c.Product = ""
				} else {
					c.Product = name
				}
			})})
	}
	d.Rows, err = s.db.Findings(store.Filter{Since: since, Product: f.Product, Query: f.Query, OnlyKEV: f.KEV, OnlyOpen: f.Open})
	if err != nil {
		s.fail(w, r, "findings", err)
		return
	}
	runs, err := s.db.Runs(s.now().Add(-24 * time.Hour))
	if err != nil {
		s.fail(w, r, "runs", err)
		return
	}
	d.Health = health(runs)
	if d.Last, err = s.db.LastCheck(); err != nil {
		s.fail(w, r, "runs", err)
		return
	}
	if err := s.pendingPage(&d, f); err != nil {
		s.fail(w, r, "pending", err)
		return
	}
	d.HasFilter = f.Product != "" || f.Query != "" || f.KEV || f.Open
	d.ClearURL = f.link(func(c *filters) { *c = filters{Days: c.Days} })
	p.Data = d
	s.render(w, http.StatusOK, "panel.html", p)
}

// pendingGroup is one product in the "not analysed yet" block: its top CVEs and, when it
// has more than the block shows, a link to all of them (the product filter).
type pendingGroup struct {
	Name    string
	Total   int
	High    int // scored 9 or more
	Rows    []store.PendingRow
	MoreURL string
	Open    bool // shown open (the product filter is on it)
}

// pendingPerGroup is how many CVEs each product shows before "see all".
const pendingPerGroup = 10

// groupPending turns the store's groups into the block's, the product with the highest
// score first, then the biggest, then by name; more links a group to all of its CVEs.
func groupPending(groups []store.PendingGroup, limit int, more func(product string) string) []pendingGroup {
	out := make([]pendingGroup, 0, len(groups))
	for _, g := range groups {
		pg := pendingGroup{Name: g.Product, Total: g.Total, High: g.High, Rows: g.Rows}
		if limit > 0 && g.Total > limit && more != nil {
			pg.MoreURL = more(g.Product)
		}
		out = append(out, pg)
	}
	top := func(g pendingGroup) float64 {
		if len(g.Rows) == 0 {
			return 0
		}
		return g.Rows[0].Score
	}
	slices.SortStableFunc(out, func(a, b pendingGroup) int {
		switch {
		case top(a) != top(b):
			if top(a) > top(b) {
				return -1
			}
			return 1
		case a.Total != b.Total:
			return b.Total - a.Total
		}
		return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
	})
	return out
}

// pendingPage fills the "not analysed yet" block: the page asked for (the last one if it
// is past the end), following the product and search filters.
func (s *server) pendingPage(d *panelData, f filters) error {
	var err error
	if d.PendingRead, err = s.db.PendingRun(); err != nil {
		return err
	}
	if f.Product == "" {
		// every product, its top CVEs each; "see all" opens the product's own pages
		groups, err := s.db.PendingGroups(f.Query, pendingPerGroup)
		if err != nil {
			return err
		}
		if _, d.PendingTotal, err = s.db.PendingCVEs("", f.Query, 1, 0); err != nil {
			return err
		}
		d.Pending = groupPending(groups, pendingPerGroup, func(p string) string {
			return f.link(func(c *filters) { c.Product = p }) + "#pending"
		})
		return nil
	}
	// one product: all of its CVEs, 25 a page (the last page if past the end)
	page := max(f.Page, 1)
	rows, total, err := s.db.PendingCVEs(f.Product, f.Query, pendingPerPage, (page-1)*pendingPerPage)
	if err != nil {
		return err
	}
	pages := max((total+pendingPerPage-1)/pendingPerPage, 1)
	if page > pages {
		page = pages
		if rows, total, err = s.db.PendingCVEs(f.Product, f.Query, pendingPerPage, (page-1)*pendingPerPage); err != nil {
			return err
		}
	}
	d.PendingTotal, d.PendingPage, d.PendingPages = total, page, pages
	if len(rows) > 0 {
		d.Pending = []pendingGroup{{Name: f.Product, Total: total, Rows: rows, Open: true}}
	}
	at := func(n int) string { return f.link(func(c *filters) { c.Page = n }) + "#pending" }
	if page > 1 {
		d.PendingPrev = at(page - 1)
	}
	if page < pages {
		d.PendingNext = at(page + 1)
	}
	return nil
}

// health counts runs and failures per source (and per notifier) from the run log.
func health(runs []store.Run) []sourceHealth {
	byName := map[string]*sourceHealth{}
	var order []string
	get := func(n string) *sourceHealth {
		if byName[n] == nil {
			byName[n] = &sourceHealth{Name: n}
			order = append(order, n)
		}
		return byName[n]
	}
	for _, src := range []string{"nvd", "kev", "ghsa"} {
		get(src)
	}
	for _, r := range runs {
		for _, src := range r.Sources {
			get(src).Runs++
		}
		for _, e := range r.Errors {
			name, _, _ := strings.Cut(e, ":")
			h := get(name)
			h.Failed++
			if r.At.After(h.LastError) {
				h.LastError = r.At
			}
		}
	}
	var out []sourceHealth
	for _, n := range order {
		if h := byName[n]; h.Runs > 0 || h.Failed > 0 {
			out = append(out, *h)
		}
	}
	return out
}

// handleAPIDocs is the API page (goweb apidocs, its decision 0014): the documentation for
// everyone and, signed in at viewer or more, the person's own read tokens. Write scopes stay
// on the command line (rastreia token add ... --scope products:write).
func (s *server) handleAPIDocs(w http.ResponseWriter, r *http.Request) {
	p := s.newPage(w, r)
	p.Nav = "api"
	base := s.cfg.auth.BaseURL
	o := apidocs.Options{App: "rastreia", Kicker: "vigia · rastreia", BaseURL: base, Lang: p.Lang, Lede: p.T["api_lede"],
		Scopes: []apidocs.Def{{Name: "read", What: p.T["api_scope_read"]}, {Name: "products:write", What: p.T["api_scope_products"]}, {Name: "checks:write", What: p.T["api_scope_checks"]}},
		Rule:   p.T["api_rule"],
		Examples: []apidocs.Example{
			{Title: p.T["api_ex_week"], Code: "TOKEN=cve-watch_…   # " + p.T["api_from_vault"] + "\nAPI=" + base + "/api/v1\ncurl -s -H \"Authorization: Bearer $TOKEN\" \"$API/findings?days=7\""},
			{Title: p.T["api_ex_kev"], Code: "curl -s -H \"Authorization: Bearer $TOKEN\" \"$API/findings?kev=1&open=1\""}}}
	var wt *auth.WebTokens
	if s.auth != nil {
		wt = &auth.WebTokens{Tokens: s.tokens}
	}
	ap, err := apidocs.New(w, r, s.auth, wt, openapiDoc, o)
	if err != nil {
		s.fail(w, r, "api docs", err)
		return
	}
	p.APIPage = &ap
	s.render(w, http.StatusOK, "apidocs.html", p)
}

func (s *server) handleNotes(w http.ResponseWriter, r *http.Request) {
	p := s.newPage(w, r)
	p.Notes, p.Releases = true, relnotes.HTML(releases)
	s.render(w, http.StatusOK, "notes.html", p)
}

// logf logs (an indirection so tests can silence it if needed).
func (s *server) logf(format string, args ...any) { log.Printf(format, args...) }

// fail logs an internal error and shows only the status.
func (s *server) fail(w http.ResponseWriter, r *http.Request, what string, err error) {
	log.Printf("%s: %v", what, err)
	s.renderError(w, r, http.StatusInternalServerError)
}

// renderError shows a translated error page. Never put an internal error's text
// (database, upstream API, file paths) on a page: log it and show the status.
func (s *server) renderError(w http.ResponseWriter, r *http.Request, status int) {
	p := s.newPage(w, r)
	p.Status = status
	s.render(w, status, "error.html", p)
}

// renderAuthError is the error page for a sign-in problem (goweb's keys: expired,
// denied, upstream, role, form, internal).
func (s *server) renderAuthError(w http.ResponseWriter, r *http.Request, status int, key string) {
	p := s.newPage(w, r)
	p.Status, p.AuthErr = status, key
	s.render(w, status, "error.html", p)
}

// render executes into a buffer first, so a template error becomes a clean 500
// instead of half a page.
func (s *server) render(w http.ResponseWriter, status int, name string, data page) {
	var buf bytes.Buffer
	if err := s.tmpl.ExecuteTemplate(&buf, name, data); err != nil {
		log.Printf("template %s: %v", name, err)
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	w.Write(buf.Bytes()) // #nosec G104 -- the client went away; nothing to do
}

var funcs = template.FuncMap{
	// day shows a date in the display zone: dd/mm/yyyy in pt, yyyy-mm-dd in en.
	"day": func(t time.Time, tz *time.Location, lang string) string {
		if t.IsZero() {
			return "—"
		}
		if lang == "pt" {
			return t.In(tz).Format("02/01/2006")
		}
		return t.In(tz).Format("2006-01-02")
	},
	"deref": func(t *time.Time) time.Time { // a time that may be unset (zero then)
		if t == nil {
			return time.Time{}
		}
		return *t
	},
	"clock": func(t time.Time, tz *time.Location, lang string) string {
		if t.IsZero() {
			return "—"
		}
		if lang == "pt" {
			return t.In(tz).Format("02/01 15:04")
		}
		return t.In(tz).Format("Jan 2 15:04")
	},
	"score": func(f float64) string {
		if f <= 0 {
			return "?"
		}
		return strconv.FormatFloat(f, 'f', 1, 64)
	},
	"join": strings.Join,
	"first": func(xs []string) string {
		if len(xs) == 0 {
			return ""
		}
		return xs[0]
	},
	// safeURL keeps only http(s) links from the sources.
	"safeURL": func(u string) string {
		if strings.HasPrefix(u, "https://") || strings.HasPrefix(u, "http://") {
			return u
		}
		return ""
	},
	"reasonClass": func(r string) string {
		switch r {
		case "new":
			return "accent"
		case "kev":
			return "info"
		}
		return ""
	},
	"t":       func(T map[string]string, key string) string { return T[key] },
	"sources": sourcesLine,
	"has":     func(xs []string, x string) bool { return slices.Contains(xs, x) },
	// inList: is this CPE already one of the lines of the CPEs field?
	"inList": func(text, v string) bool { return slices.Contains(lines(text), v) },
}
