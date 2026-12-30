package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"gitlab.gutocarvalho.net/open/base/goweb/auth"
	"gitlab.gutocarvalho.net/open/vigia/rastreia/internal/store"
	"gitlab.gutocarvalho.net/open/vigia/rastreia/internal/watch"
)

// The products pages: everyone signed in sees the list; editors (and admins) add, change,
// pause and delete products made on the web. Products from the config file are read-only here.

// productStore is what these pages need from the store.
type productStore interface {
	ProductList(since time.Time) ([]store.Product, error)
	GetProduct(name string) (store.Product, error)
	CreateProduct(p *watch.Product, note, by string, at time.Time) error
	UpdateProduct(p *watch.Product, note, by string, at time.Time) error
	SetPaused(name string, paused bool, by string, at time.Time) error
	DeleteProduct(name string) error
}

// tester runs the "Test" and "Find CPE" buttons (the network; replaced in tests).
type tester interface {
	Preview(ctx context.Context, p *watch.Product) (*watch.Preview, error)
	SearchCPE(ctx context.Context, keyword string) ([]watch.CPEHit, error)
}

type liveTester struct{ keys watch.Keys }

func (l liveTester) Preview(ctx context.Context, p *watch.Product) (*watch.Preview, error) {
	return watch.RunPreview(ctx, p, l.keys)
}

func (l liveTester) SearchCPE(ctx context.Context, keyword string) ([]watch.CPEHit, error) {
	return watch.SearchCPE(ctx, keyword, l.keys.NVD)
}

// testBudget keeps a test inside the server's WriteTimeout (30 s); what has not
// answered by then is reported as too slow.
const testBudget = 25 * time.Second

// form is the product form as typed, kept as text so a page with errors shows it back.
type form struct {
	Orig, Name, Note                                          string // Orig: the name being edited ("" = new)
	CPEs, Keywords, Repos, KEV, Include, Exclude, Debian, CNA string // one per line
	CPEQuery                                                  string
}

func readForm(r *http.Request) form {
	g := func(k string) string { return strings.ReplaceAll(r.PostFormValue(k), "\r", "") }
	return form{Orig: strings.TrimSpace(g("orig")), Name: strings.TrimSpace(g("name")), Note: strings.TrimSpace(g("note")),
		CPEs: g("cpes"), Keywords: g("keywords"), Repos: g("repos"), KEV: g("kev"), Include: g("include"),
		Exclude: g("exclude"), Debian: g("debian"), CNA: g("cna"), CPEQuery: strings.TrimSpace(g("cpe_query"))}
}

func formOf(p store.Product) form {
	j := func(xs []string) string { return strings.Join(xs, "\n") }
	return form{Orig: p.Name, Name: p.Name, Note: p.Note, CPEs: j(p.CPEs), Keywords: j(p.Keywords), Repos: j(p.GitHubRepos),
		KEV: j(p.KEV), Include: j(p.Include), Exclude: j(p.Exclude), Debian: j(p.DebianPackages), CNA: j(p.CNA)}
}

var (
	cpeRe    = regexp.MustCompile(`^cpe:2\.3:[aoh]:[^:\s*?]+:[^:\s*?]+$`)
	repoRe   = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$`)
	debianRe = regexp.MustCompile(`^[a-z0-9][a-z0-9.+-]{0,60}$`)
	// a CNA as NVD names it: an e-mail address or a UUID
	cnaRe = regexp.MustCompile(`^([A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,120}\.[A-Za-z]{2,}|[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12})$`)
)

const (
	maxItems   = 20
	maxItemLen = 200
)

// fieldErr is a validation error: the field and a text key.
type fieldErr struct{ Field, Key, Value string }

func lines(s string) []string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}

func printable(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
	}
	return utf8.ValidString(s)
}

// product checks the form and builds the product. Rules: a name (1-60 characters),
// something to search with (CPE, keyword, GitHub repo or KEV name), well-formed CPEs,
// repos and Debian packages, regexes that compile, at most 20 items of 200 characters each.
func (f form) product() (*watch.Product, []fieldErr) {
	p := &watch.Product{Name: f.Name, CPEs: lines(f.CPEs), Keywords: lines(f.Keywords), GitHubRepos: lines(f.Repos),
		KEV: lines(f.KEV), Include: lines(f.Include), Exclude: lines(f.Exclude), DebianPackages: lines(f.Debian),
		CNA: lines(f.CNA)}
	return p, checkProduct(p, f.Note)
}

// checkProduct holds the rules for a product made on the panel or through the API (one set
// of rules for both). Fields are named as on the form (repos, debian).
func checkProduct(p *watch.Product, note string) []fieldErr {
	var errs []fieldErr
	bad := func(field, key, v string) { errs = append(errs, fieldErr{field, key, v}) }
	if n := utf8.RuneCountInString(p.Name); n == 0 || n > 60 || !printable(p.Name) || strings.TrimSpace(p.Name) != p.Name {
		bad("name", "e_name", "")
	}
	if utf8.RuneCountInString(note) > 200 || !printable(note) {
		bad("note", "e_note", "")
	}
	check := func(field string, vals []string, ok func(string) bool, key string) {
		if len(vals) > maxItems {
			bad(field, "e_too_many", "")
			return
		}
		for _, v := range vals {
			if v == "" || strings.TrimSpace(v) != v || utf8.RuneCountInString(v) > maxItemLen || !printable(v) || (ok != nil && !ok(v)) {
				bad(field, key, v)
			}
		}
	}
	check("cpes", p.CPEs, cpeRe.MatchString, "e_cpe")
	check("keywords", p.Keywords, nil, "e_text")
	check("repos", p.GitHubRepos, func(v string) bool { return repoRe.MatchString(v) && watch.GitHubRepo(v) }, "e_repo")
	check("debian", p.DebianPackages, debianRe.MatchString, "e_debian")
	check("cna", p.CNA, cnaRe.MatchString, "e_cna")
	compiles := func(v string) bool { _, err := watch.CompilePattern(v); return err == nil }
	check("kev", p.KEV, compiles, "e_regex")
	check("include", p.Include, compiles, "e_regex")
	check("exclude", p.Exclude, compiles, "e_regex")
	if len(p.CPEs)+len(p.Keywords)+len(p.GitHubRepos)+len(p.KEV) == 0 {
		bad("cpes", "e_nothing", "")
	}
	return errs
}

// sourcesLine says briefly how a product is searched: "1 CPE · 2 keywords · GH x/y · KEV".
func sourcesLine(p watch.Product, kw, before string) string {
	var parts []string
	if n := len(p.CPEs); n > 0 {
		parts = append(parts, strconv.Itoa(n)+" CPE")
	}
	if n := len(p.Keywords); n > 0 {
		parts = append(parts, strconv.Itoa(n)+" "+kw)
	}
	for _, r := range p.GitHubRepos {
		parts = append(parts, "GH "+r)
	}
	if len(p.KEV) > 0 {
		parts = append(parts, "KEV")
	}
	if len(p.DebianPackages) > 0 {
		parts = append(parts, "debian "+strings.Join(p.DebianPackages, ", "))
	}
	if len(p.CNA) > 0 {
		parts = append(parts, "CNA "+strings.Join(p.CNA, ", "))
	}
	if p.MinScore > 0 {
		parts = append(parts, fmt.Sprintf("CVSS ≥ %g", p.MinScore))
	}
	if p.BeforeAnalysis {
		parts = append(parts, before)
	}
	if n := len(p.Exclude); n > 0 {
		parts = append(parts, strconv.Itoa(n)+" exclude")
	}
	return strings.Join(parts, " · ")
}

type productRow struct {
	store.Product
	Web bool
}

type productsPage struct {
	Products []productRow
	Editor   bool
	Msg      string // a done-message key
	Files    int
	Webs     int
}

type formPage struct {
	F        form
	Edit     bool
	Errs     []fieldErr
	ErrKey   string // a page-level error key
	Preview  *watch.Preview
	TOML     string
	CPEHits  []watch.CPEHit
	CPEEmpty bool
	Days     int
	ReadOnly bool   // viewing: a config file product, or a viewer looking at any product
	Origin   string // file | web, when viewing an existing product
	CanEdit  bool   // the person may add products (editor and up): "use as template"
}

func (s *server) user(r *http.Request) auth.User {
	u, _ := s.auth.User(r)
	return u
}

func (s *server) handleProducts(w http.ResponseWriter, r *http.Request) {
	p := s.newPage(w, r)
	p.Nav = "products"
	prods, err := s.products.ProductList(s.since(365))
	if err != nil {
		s.fail(w, r, "products", err)
		return
	}
	d := productsPage{Editor: s.user(r).Level >= auth.Editor, Msg: r.URL.Query().Get("done")}
	for _, pr := range prods {
		web := pr.Origin == "web"
		if web {
			d.Webs++
		} else {
			d.Files++
		}
		d.Products = append(d.Products, productRow{pr, web})
	}
	if _, ok := p.T["done_"+d.Msg]; !ok {
		d.Msg = ""
	}
	p.Data = d
	s.render(w, http.StatusOK, "products.html", p)
}

// handleProductForm shows the form. ?name= opens a product: editable for an editor when it
// was made on the web, read-only otherwise (the config file's products, or a viewer) as an
// example of how one is filled in. ?from= starts a new product from another one's
// settings (a template). Without either, a blank new product (editors only).
func (s *server) handleProductForm(w http.ResponseWriter, r *http.Request) {
	editor := s.user(r).Level >= auth.Editor
	d := formPage{Days: watch.PreviewDays, CanEdit: editor}
	q := r.URL.Query()
	switch {
	case q.Get("name") != "":
		pr, err := s.products.GetProduct(q.Get("name"))
		if err != nil {
			s.renderError(w, r, http.StatusNotFound)
			return
		}
		d.F, d.Origin = formOf(pr), pr.Origin
		d.ReadOnly = pr.Origin != "web" || !editor
		d.Edit = !d.ReadOnly
	case q.Get("from") != "":
		pr, err := s.products.GetProduct(q.Get("from"))
		if !editor {
			s.renderError(w, r, http.StatusForbidden)
			return
		}
		if err != nil {
			s.renderError(w, r, http.StatusNotFound)
			return
		}
		d.F = formOf(pr)
		d.F.Orig, d.F.Name, d.F.Note = "", "", ""
	default:
		if !editor {
			s.renderError(w, r, http.StatusForbidden)
			return
		}
	}
	s.renderForm(w, r, http.StatusOK, d)
}

func (s *server) renderForm(w http.ResponseWriter, r *http.Request, status int, d formPage) {
	p := s.newPage(w, r)
	p.Nav = "products"
	if pr, errs := d.F.product(); len(errs) == 0 {
		d.TOML = watch.YAMLItem(pr)
	}
	p.Data = d
	s.render(w, status, "product_form.html", p)
}

// handleProductSave is the form's POST: action=save, test (run the sources now) or cpe
// (search the CPE dictionary). Only save writes anything.
func (s *server) handleProductSave(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := r.ParseForm(); err != nil {
		s.renderError(w, r, http.StatusBadRequest)
		return
	}
	f := readForm(r)
	d := formPage{F: f, Edit: f.Orig != "", Days: watch.PreviewDays}
	if d.Edit && f.Name != f.Orig {
		d.F.Name = f.Orig // the name is the key; it does not change on edit
	}
	ctx, cancel := context.WithTimeout(r.Context(), testBudget)
	defer cancel()
	// "use" on a CPE found by the search: add it to the list, keep the results on the page
	if add := strings.TrimSpace(r.PostFormValue("add_cpe")); add != "" {
		d.CPEHits = readHits(r)
		if cpeRe.MatchString(add) && !slices.Contains(lines(d.F.CPEs), add) && len(lines(d.F.CPEs)) < maxItems {
			d.F.CPEs = strings.TrimRight(d.F.CPEs, "\n ")
			if d.F.CPEs != "" {
				d.F.CPEs += "\n"
			}
			d.F.CPEs += add
		}
		s.renderForm(w, r, http.StatusOK, d)
		return
	}
	switch r.PostFormValue("action") {
	case "cpe":
		q := f.CPEQuery
		if q == "" { // no search text: look the product's name up
			q = f.Name
			d.F.CPEQuery = q
		}
		hits, err := s.tester.SearchCPE(ctx, q)
		if err != nil {
			log.Printf("cpe search: %v", err)
			d.ErrKey = "e_upstream"
		}
		d.CPEHits, d.CPEEmpty = hits, err == nil && len(hits) == 0
		s.renderForm(w, r, http.StatusOK, d)
		return
	case "test":
		pr, errs := d.F.product()
		if len(errs) > 0 {
			d.Errs = errs
			s.renderForm(w, r, http.StatusUnprocessableEntity, d)
			return
		}
		pv, err := s.tester.Preview(ctx, pr)
		status := http.StatusOK
		if err != nil {
			log.Printf("product test %q: %v", pr.Name, err)
			d.ErrKey = "e_upstream"
			switch {
			case errors.Is(err, watch.ErrTooSlow):
				d.ErrKey = "e_slow"
			case errors.Is(err, watch.ErrBusy): // one test at a time per process
				d.ErrKey, status = "e_busy", http.StatusTooManyRequests
			}
		}
		d.Preview = pv
		s.renderForm(w, r, status, d)
		return
	case "save":
	default:
		s.renderError(w, r, http.StatusBadRequest)
		return
	}
	pr, errs := d.F.product()
	if len(errs) > 0 {
		d.Errs = errs
		s.renderForm(w, r, http.StatusUnprocessableEntity, d)
		return
	}
	u := s.user(r)
	now := s.now()
	var err error
	if d.Edit {
		err = s.products.UpdateProduct(pr, d.F.Note, u.Name, now)
	} else {
		err = s.nameFree(pr.Name)
		if err == nil {
			err = s.products.CreateProduct(pr, d.F.Note, u.Name, now)
		}
	}
	switch {
	case errors.Is(err, store.ErrNameTaken):
		d.Errs = []fieldErr{{"name", "e_taken", ""}}
		s.renderForm(w, r, http.StatusConflict, d)
		return
	case errors.Is(err, store.ErrTooManyProducts):
		d.Errs = []fieldErr{{"name", "e_products_full", ""}}
		s.renderForm(w, r, http.StatusUnprocessableEntity, d)
		return
	case errors.Is(err, store.ErrNotWeb):
		s.renderError(w, r, http.StatusNotFound)
		return
	case err != nil:
		s.fail(w, r, "product save", err)
		return
	}
	op := "created"
	if d.Edit {
		op = "updated"
	}
	log.Printf("product: %s %q by %q", op, pr.Name, u.Name)
	http.Redirect(w, r, "/products?done="+op, http.StatusSeeOther)
}

// readHits brings back the CPE search results the page carried in hidden fields, so
// "use" does not search again. Only well-formed CPEs come back.
func readHits(r *http.Request) []watch.CPEHit {
	ps, ts, vs := r.PostForm["hit_prefix"], r.PostForm["hit_title"], r.PostForm["hit_versions"]
	var out []watch.CPEHit
	for i := 0; i < len(ps) && i < len(ts) && i < len(vs) && len(out) < 8; i++ {
		n, err := strconv.Atoi(vs[i])
		if err != nil || !cpeRe.MatchString(ps[i]) || utf8.RuneCountInString(ts[i]) > maxItemLen || !printable(ts[i]) {
			continue
		}
		out = append(out, watch.CPEHit{Prefix: ps[i], Title: ts[i], Versions: n})
	}
	return out
}

// nameFree: names are unique across the config file and the web.
func (s *server) nameFree(name string) error {
	all, err := s.products.ProductList(s.since(1))
	if err != nil {
		return err
	}
	for _, p := range all {
		if strings.EqualFold(p.Name, name) {
			return store.ErrNameTaken
		}
	}
	return nil
}

// handleProductState pauses, resumes or deletes a web product.
func (s *server) handleProductState(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	if err := r.ParseForm(); err != nil {
		s.renderError(w, r, http.StatusBadRequest)
		return
	}
	name, op := r.PostFormValue("name"), r.PostFormValue("op")
	u := s.user(r)
	var err error
	switch op {
	case "pause":
		err = s.products.SetPaused(name, true, u.Name, s.now())
	case "resume":
		err = s.products.SetPaused(name, false, u.Name, s.now())
	case "delete": // only a paused product: pause, then delete (no script to confirm with)
		var pr store.Product
		if pr, err = s.products.GetProduct(name); err == nil && pr.Origin == "web" && !pr.Paused {
			s.renderError(w, r, http.StatusConflict)
			return
		}
		if err == nil {
			err = s.products.DeleteProduct(name)
		}
	default:
		s.renderError(w, r, http.StatusBadRequest)
		return
	}
	if errors.Is(err, store.ErrNotWeb) {
		s.renderError(w, r, http.StatusNotFound)
		return
	}
	if err != nil {
		s.fail(w, r, "product "+op, err)
		return
	}
	log.Printf("product: %s %q by %q", op, name, u.Name)
	http.Redirect(w, r, "/products?done="+url.QueryEscape(op), http.StatusSeeOther)
}
