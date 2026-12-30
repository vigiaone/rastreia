package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"time"

	"gitlab.gutocarvalho.net/open/base/goweb/api"
	"gitlab.gutocarvalho.net/open/base/goweb/auth"
	"gitlab.gutocarvalho.net/open/base/goweb/jobs"
	"gitlab.gutocarvalho.net/open/vigia/rastreia/internal/store"
	"gitlab.gutocarvalho.net/open/vigia/rastreia/internal/watch"
)

// The write API (decision 0011): products made through the API (and so by the CLI, the MCP
// server and Terraform, which use it) and "check now". Writes need a Bearer token with the
// route's scope, never a browser session (goweb RequireScope: the API has no CSRF). What
// the config file sets is read-only here: 409 managed_by_file. The rules are the panel's
// (checkProduct), and what is made here is a "web" product like the panel's: stored with
// who (token:<name>) and when, silent on its first run.

const (
	scopeProducts = "products:write"
	scopeChecks   = "checks:write"
	maxBody       = 64 << 10
)

// writeRoutes registers the write routes on the API's router.
func (s *server) writeRoutes(r *api.Router) {
	need := func(scope string, h http.HandlerFunc) http.Handler { return s.auth.RequireScope(s.tokens, scope, h) }
	r.Handle("POST /products", need(scopeProducts, s.apiProductCreate))
	r.Handle("PUT /products/{name}", need(scopeProducts, s.apiProductPut))
	r.Handle("DELETE /products/{name}", need(scopeProducts, s.apiProductDelete))
	r.Handle("POST /checks", need(scopeChecks, s.apiCheckNow))
}

// apiProduct is a product as the API reads and writes it: every field, so a client that
// writes what it read changes nothing.
type apiProduct struct {
	Name      string   `json:"name"`
	Origin    string   `json:"origin"` // file | web; file ones are read-only here
	Paused    bool     `json:"paused"`
	Note      string   `json:"note"`
	Findings  int      `json:"findings"`
	CPEs      []string `json:"cpes"`
	Keywords  []string `json:"keywords"`
	Repos     []string `json:"github_repos"`
	KEV       []string `json:"kev"`
	Include   []string `json:"include"`
	Exclude   []string `json:"exclude"`
	Debian    []string `json:"debian_packages"`
	CNA       []string `json:"cna"`
	MinScore  float64  `json:"min_score"`       // only from the config file (decision 0017)
	Before    bool     `json:"before_analysis"` // the same
	CreatedBy string   `json:"created_by"`
	CreatedAt *string  `json:"created_at"`
	UpdatedBy string   `json:"updated_by"`
	UpdatedAt *string  `json:"updated_at"`
}

func nz(xs []string) []string {
	if xs == nil {
		return []string{}
	}
	return xs
}

func minScore(p store.Product) float64 {
	if p.MinScore == 0 {
		return watch.CriticalScore
	}
	return p.MinScore
}

func apiProductOf(p store.Product) apiProduct {
	return apiProduct{Name: p.Name, Origin: p.Origin, Paused: p.Paused, Note: p.Note, Findings: p.Count,
		CPEs: nz(p.CPEs), Keywords: nz(p.Keywords), Repos: nz(p.GitHubRepos), KEV: nz(p.KEV), Include: nz(p.Include),
		Exclude: nz(p.Exclude), Debian: nz(p.DebianPackages), CNA: nz(p.CNA),
		MinScore: minScore(p), Before: p.BeforeAnalysis,
		CreatedBy: p.CreatedBy, CreatedAt: api.Time(p.CreatedAt), UpdatedBy: p.UpdatedBy, UpdatedAt: api.Time(p.UpdatedAt)}
}

// productBody is what POST and PUT take. Unknown fields are refused; name is required on
// POST and, on PUT, must be absent or the same as the path's.
type productBody struct {
	Name     string   `json:"name"`
	Note     string   `json:"note"`
	Paused   bool     `json:"paused"`
	CPEs     []string `json:"cpes"`
	Keywords []string `json:"keywords"`
	Repos    []string `json:"github_repos"`
	KEV      []string `json:"kev"`
	Include  []string `json:"include"`
	Exclude  []string `json:"exclude"`
	Debian   []string `json:"debian_packages"`
	CNA      []string `json:"cna"`
}

func (b productBody) product() *watch.Product {
	return &watch.Product{Name: b.Name, CPEs: b.CPEs, Keywords: b.Keywords, GitHubRepos: b.Repos, KEV: b.KEV,
		Include: b.Include, Exclude: b.Exclude, DebianPackages: b.Debian, CNA: b.CNA}
}

// apiField names a form field as the API does.
var apiField = map[string]string{"repos": "github_repos", "debian": "debian_packages"}

// decodeBody reads exactly one JSON object with known fields only into v (capped);
// false means the answer was written.
func decodeBody(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
	dec.DisallowUnknownFields()
	var raw json.RawMessage
	if err := dec.Decode(&raw); err != nil || len(raw) == 0 || raw[0] != '{' {
		badParameter(w, "the body must be a JSON product with known fields only")
		return false
	}
	if dec.Decode(&struct{}{}) != io.EOF {
		badParameter(w, "one JSON object only")
		return false
	}
	strict := json.NewDecoder(bytes.NewReader(raw))
	strict.DisallowUnknownFields()
	if err := strict.Decode(v); err != nil {
		badParameter(w, "the body must be a JSON product with known fields only")
		return false
	}
	return true
}

// readProduct decodes and checks a POST body; false means the answer was written.
func readProduct(w http.ResponseWriter, r *http.Request) (productBody, *watch.Product, bool) {
	var b productBody
	if !decodeBody(w, r, &b) {
		return b, nil, false
	}
	return b, b.product(), checkBody(w, b)
}

// checkBody applies the panel's rules; false means the answer (422) was written.
func checkBody(w http.ResponseWriter, b productBody) bool {
	p := b.product()
	if errs := checkProduct(p, b.Note); len(errs) > 0 {
		var fields []api.FieldError
		for _, e := range errs {
			f := e.Field
			if n, ok := apiField[f]; ok {
				f = n
			}
			fields = append(fields, api.FieldError{Field: f, Code: strings.TrimPrefix(e.Key, "e_")})
		}
		api.Fail(w, http.StatusUnprocessableEntity, api.Problem{Error: api.CodeInvalid, Message: "the product did not pass the checks", Fields: fields})
		return false
	}
	return true
}

// findProduct looks a name up among file and web products, case-insensitively (names are
// unique that way, as on the panel).
func (s *server) findProduct(name string) (store.Product, bool, error) {
	all, err := s.products.ProductList(s.since(1))
	if err != nil {
		return store.Product{}, false, err
	}
	for _, p := range all {
		if strings.EqualFold(p.Name, name) {
			return p, true, nil
		}
	}
	return store.Product{}, false, nil
}

// who is the token that wrote, as the panel shows it.
func who(r *http.Request) string {
	if tok, ok := auth.TokenFrom(r); ok {
		return "token:" + tok.Name
	}
	return "token"
}

// answerProduct writes the product as stored now.
func (s *server) answerProduct(w http.ResponseWriter, status int, name string) {
	p, ok, err := s.findProduct(name)
	if err != nil || !ok {
		s.apiFail(w, "product read back", errors.Join(err, errors.New("not found after the write")))
		return
	}
	api.JSON(w, status, map[string]any{"version": version, "product": apiProductOf(p)})
}

// GET /api/v1/products/{name}
func (s *server) apiProduct(w http.ResponseWriter, r *http.Request) {
	p, ok, err := s.findProduct(r.PathValue("name"))
	switch {
	case err != nil:
		s.apiFail(w, "product", err)
	case !ok:
		api.Error(w, http.StatusNotFound, api.CodeNotFound, "no such product")
	default:
		api.JSON(w, http.StatusOK, map[string]any{"version": version, "product": apiProductOf(p)})
	}
}

// POST /api/v1/products: a new web product (201). A name the file has: 409 managed_by_file;
// a web one: 409 name_taken.
func (s *server) apiProductCreate(w http.ResponseWriter, r *http.Request) {
	b, p, ok := readProduct(w, r)
	if !ok {
		return
	}
	if cur, found, err := s.findProduct(p.Name); err != nil {
		s.apiFail(w, "product create", err)
		return
	} else if found {
		s.taken(w, cur)
		return
	}
	now := s.now()
	err := s.products.CreateProduct(p, b.Note, who(r), now)
	if err == nil && b.Paused {
		err = s.products.SetPaused(p.Name, true, who(r), now)
	}
	if errors.Is(err, store.ErrNameTaken) {
		api.Error(w, http.StatusConflict, "name_taken", "a product with this name already exists")
		return
	}
	if errors.Is(err, store.ErrTooManyProducts) {
		api.Fail(w, http.StatusUnprocessableEntity, api.Problem{Error: api.CodeInvalid,
			Message: fmt.Sprintf("there are already %d products made on the web, the most allowed", store.MaxWebProducts),
			Fields:  []api.FieldError{{Field: "name", Code: "products_full"}}})
		return
	}
	if err != nil {
		s.apiFail(w, "product create", err)
		return
	}
	log.Printf("product: created %q by %q (api)", p.Name, who(r))
	s.answerProduct(w, http.StatusCreated, p.Name)
}

func (s *server) taken(w http.ResponseWriter, cur store.Product) {
	if cur.Origin == "file" {
		api.ManagedByFile(w, "product "+cur.Name)
		return
	}
	api.Error(w, http.StatusConflict, "name_taken", "a product with this name already exists")
}

// PUT /api/v1/products/{name}: replaces a web product's settings, paused included (200). The
// name is the key and does not change.
func (s *server) apiProductPut(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	cur, found, err := s.findProduct(name)
	if err != nil {
		s.apiFail(w, "product put", err)
		return
	}
	if !found {
		api.Error(w, http.StatusNotFound, api.CodeNotFound, "no such product (create it with POST /products)")
		return
	}
	if cur.Origin == "file" {
		api.ManagedByFile(w, "product "+cur.Name)
		return
	}
	// the name may be left out of the body; when given, it must be this one
	b, p, ok := readProductNamed(w, r, cur.Name)
	if !ok {
		return
	}
	now := s.now()
	if err = s.products.UpdateProduct(p, b.Note, who(r), now); err == nil && b.Paused != cur.Paused {
		err = s.products.SetPaused(cur.Name, b.Paused, who(r), now)
	}
	if errors.Is(err, store.ErrNotWeb) {
		api.Error(w, http.StatusNotFound, api.CodeNotFound, "no such product")
		return
	}
	if err != nil {
		s.apiFail(w, "product put", err)
		return
	}
	log.Printf("product: updated %q by %q (api)", cur.Name, who(r))
	s.answerProduct(w, http.StatusOK, cur.Name)
}

// readProductNamed is readProduct for PUT: the name may be left out, or given in any case;
// another name is a rename, refused (the name is the key).
func readProductNamed(w http.ResponseWriter, r *http.Request, name string) (productBody, *watch.Product, bool) {
	var b struct {
		productBody
		Name *string `json:"name"`
	}
	if !decodeBody(w, r, &b) {
		return productBody{}, nil, false
	}
	if b.Name != nil && !strings.EqualFold(*b.Name, name) {
		api.Fail(w, http.StatusUnprocessableEntity, api.Problem{Error: api.CodeInvalid, Message: "the name is the key: it cannot change",
			Fields: []api.FieldError{{Field: "name", Code: "immutable"}}})
		return productBody{}, nil, false
	}
	pb := b.productBody
	pb.Name = name
	if !checkBody(w, pb) {
		return pb, nil, false
	}
	return pb, pb.product(), true
}

// DELETE /api/v1/products/{name}: removes a web product (204), paused or not (the panel's
// pause-first step guards a click, not a program). A file product: 409 managed_by_file.
func (s *server) apiProductDelete(w http.ResponseWriter, r *http.Request) {
	cur, found, err := s.findProduct(r.PathValue("name"))
	switch {
	case err != nil:
		s.apiFail(w, "product delete", err)
		return
	case !found:
		api.Error(w, http.StatusNotFound, api.CodeNotFound, "no such product")
		return
	case cur.Origin == "file":
		api.ManagedByFile(w, "product "+cur.Name)
		return
	}
	if err := s.products.DeleteProduct(cur.Name); errors.Is(err, store.ErrNotWeb) {
		api.Error(w, http.StatusNotFound, api.CodeNotFound, "no such product")
		return
	} else if err != nil {
		s.apiFail(w, "product delete", err)
		return
	}
	log.Printf("product: delete %q by %q (api)", cur.Name, who(r))
	w.WriteHeader(http.StatusNoContent)
}

// POST /api/v1/checks: queues a check now (202), as the panel's button does; the worker runs
// it (rule 9). One manual check at a time: 409 already_queued.
func (s *server) apiCheckNow(w http.ResponseWriter, r *http.Request) {
	now := s.now().UTC()
	err := s.sched.Enqueue("check", jobs.ManualKey("check"), who(r), now, now)
	if errors.Is(err, store.ErrQueued) {
		api.Error(w, http.StatusConflict, "already_queued", "a check asked for by hand is already waiting or running")
		return
	}
	if err != nil {
		s.apiFail(w, "check now", err)
		return
	}
	log.Printf("check: queued by %q (api)", who(r))
	api.JSON(w, http.StatusAccepted, map[string]any{"version": version, "queued": true, "at": api.Time(now)})
}

// GET /api/v1/config: the config file as the worker last saw it (the panel reads only its panel: section).
func (s *server) apiConfig(w http.ResponseWriter, _ *http.Request) {
	cs, ok, err := s.db.GetConfigStatus()
	if err != nil {
		s.apiFail(w, "config", err)
		return
	}
	out := map[string]any{"version": version, "reported": ok}
	if ok {
		out["config"] = cs
		out["stale"] = s.now().Sub(cs.SeenAt) > 5*time.Minute // the worker stopped reporting
	}
	api.JSON(w, http.StatusOK, out)
}
