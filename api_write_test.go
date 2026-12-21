package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"gitlab.gutocarvalho.net/open/base/goweb/auth"
	"gitlab.gutocarvalho.net/open/vigia/rastreia/internal/store"
	"gitlab.gutocarvalho.net/open/vigia/rastreia/internal/watch"
)

// scopedToken makes a token holding the given scopes (none = read only).
func scopedToken(t *testing.T, name string, scopes ...string) string {
	t.Helper()
	args := []string{"add", name}
	for _, s := range scopes {
		args = append(args, "--scope", s)
	}
	var out bytes.Buffer
	if err := auth.RunTokenCLI(lastTokens, args, &out); err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(out.String())
}

// apiDo sends a JSON body ("" = none) with a token ("" = none) through the anonymous client,
// or through the signed-in one when session is true.
func apiDo(t *testing.T, method, u, token, body string, session bool) (int, map[string]any) {
	t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, _ := http.NewRequest(method, u, rd)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	c := anon
	if session {
		c = testClient
	}
	res, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var v map[string]any
	_ = json.NewDecoder(res.Body).Decode(&v)
	return res.StatusCode, v
}

func productOf(v map[string]any) map[string]any {
	p, _ := v["product"].(map[string]any)
	return p
}

const forgejoJSON = `{"name":"Forgejo","note":"git forge","keywords":["Forgejo"],"github_repos":["forgejo/forgejo"],
 "kev":["^Forgejo","a|b"],"exclude":["Gitea Cloud"],"cna":["security@forgejo.org"]}`

// Products through the API: created as "web" by the token, read back with every field,
// replaced, paused, deleted; the panel's rules apply.
func TestAPIProductsWrite(t *testing.T) {
	ts := testServerAs(t, "gcn", "admin")
	tok := scopedToken(t, "terraform", auth.ScopeRead, scopeProducts)
	base := ts.URL + "/api/v1/products"

	code, v := apiDo(t, "POST", base, tok, forgejoJSON, false)
	p := productOf(v)
	if code != 201 || p["origin"] != "web" || p["created_by"] != "token:terraform" || p["note"] != "git forge" || p["created_at"] == nil {
		t.Fatalf("create: %d %v", code, v)
	}
	if kev, _ := p["kev"].([]any); len(kev) != 2 {
		t.Fatalf("kev not stored: %v", p["kev"])
	}
	// the first run of an API product is silent, as on the panel
	if ps, _ := lastDB.WebProducts(); len(ps) != 1 || !ps[0].Silent {
		t.Fatalf("web products after create: %+v", ps)
	}
	// read back: what was written, case-insensitive name
	if code, v := apiGet(t, base+"/forgejo", tok); code != 200 || productOf(v)["name"] != "Forgejo" {
		t.Fatalf("get: %d %v", code, v)
	}
	// the same name again, in another case
	if code, v := apiDo(t, "POST", base, tok, strings.Replace(forgejoJSON, `"Forgejo",`, `"FORGEJO",`, 1), false); code != 409 || v["error"] != "name_taken" {
		t.Fatalf("duplicate: %d %v", code, v)
	}
	// PUT replaces, paused included; the name may be left out
	code, v = apiDo(t, "PUT", base+"/Forgejo", tok, `{"keywords":["Forgejo"],"paused":true}`, false)
	if p := productOf(v); code != 200 || p["paused"] != true || p["note"] != "" || len(p["kev"].([]any)) != 0 || p["updated_by"] != "token:terraform" {
		t.Fatalf("put: %d %v", code, v)
	}
	if code, v := apiDo(t, "PUT", base+"/Forgejo", tok, `{"name":"Gitea","keywords":["x"]}`, false); code != 422 || !strings.Contains(asText(v), "immutable") {
		t.Fatalf("rename: %d %v", code, v)
	}
	if code, _ := apiDo(t, "PUT", base+"/Nope", tok, `{"keywords":["x"]}`, false); code != 404 {
		t.Fatalf("put unknown: %d", code)
	}
	// DELETE needs no pause first
	if code, _ := apiDo(t, "PUT", base+"/Forgejo", tok, `{"keywords":["Forgejo"]}`, false); code != 200 {
		t.Fatal("resume")
	}
	if code, _ := apiDo(t, "DELETE", base+"/Forgejo", tok, "", false); code != 204 {
		t.Fatalf("delete: %d", code)
	}
	if code, _ := apiGet(t, base+"/Forgejo", tok); code != 404 {
		t.Fatalf("get after delete: %d", code)
	}
}

func asText(v any) string { b, _ := json.Marshal(v); return string(b) }

// What the config file sets cannot be written: 409 managed_by_file, for create, put and delete.
func TestAPIFileProductsLocked(t *testing.T) {
	ts := testServerAs(t, "gcn", "admin")
	tok := scopedToken(t, "terraform", auth.ScopeRead, scopeProducts)
	base := ts.URL + "/api/v1/products"
	for _, c := range []struct{ method, path, body string }{
		{"POST", "", `{"name":"rancher","keywords":["Rancher"]}`},
		{"PUT", "/Rancher", `{"keywords":["Rancher"]}`},
		{"DELETE", "/Linux%20kernel", ""},
	} {
		if code, v := apiDo(t, c.method, base+c.path, tok, c.body, false); code != 409 || v["error"] != "managed_by_file" {
			t.Errorf("%s %s: %d %v", c.method, c.path, code, v)
		}
	}
	if pr, err := lastDB.GetProduct("Rancher"); err != nil || pr.Origin != "file" {
		t.Fatalf("Rancher changed: %+v %v", pr, err)
	}
}

// A name with a slash and spaces works in the path when encoded.
func TestAPIProductNameInPath(t *testing.T) {
	ts := testServerAs(t, "gcn", "admin")
	tok := scopedToken(t, "terraform", auth.ScopeRead, scopeProducts)
	if code, v := apiDo(t, "POST", ts.URL+"/api/v1/products", tok, `{"name":"QEMU / KVM","keywords":["QEMU"]}`, false); code != 201 {
		t.Fatalf("create: %d %v", code, v)
	}
	u := ts.URL + "/api/v1/products/" + url.PathEscape("QEMU / KVM")
	if code, v := apiGet(t, u, tok); code != 200 || productOf(v)["name"] != "QEMU / KVM" {
		t.Fatalf("get %s: %d %v", u, code, v)
	}
	if code, _ := apiDo(t, "DELETE", u, tok, "", false); code != 204 {
		t.Fatalf("delete: %d", code)
	}
}

// Bodies: strict JSON, the panel's rules, fields named as the API names them.
func TestAPIProductValidation(t *testing.T) {
	ts := testServerAs(t, "gcn", "admin")
	tok := scopedToken(t, "terraform", auth.ScopeRead, scopeProducts)
	base := ts.URL + "/api/v1/products"
	for body, want := range map[string]string{
		`{"name":"X","keywords":["x"],"owner":"me"}`: "bad_parameter", // unknown field
		`{"name":"X","keywords":["x"]}{"name":"Y"}`:  "bad_parameter", // two objects
		`not json`:                                "bad_parameter",
		`{"name":"","keywords":["x"]}`:            `"field":"name"`,
		`{"name":"X"}`:                            `"code":"nothing"`,
		`{"name":"X","kev":["("]}`:                `"code":"regex"`,
		`{"name":"X","cpes":["nope"]}`:            `"code":"cpe"`,
		`{"name":"X","github_repos":["a b"]}`:     `"field":"github_repos"`,
		`{"name":"X","github_repos":["../orgs"]}`: `"field":"github_repos"`,
		`{"name":"X","github_repos":["a/."]}`:     `"field":"github_repos"`,
		`{"name":"X","debian_packages":["A"]}`:    `"field":"debian_packages"`,
		`{"name":"X","keywords":[" padded"]}`:     `"code":"text"`,
		`{"name":"X","keywords":[""]}`:            `"code":"text"`,
	} {
		code, v := apiDo(t, "POST", base, tok, body, false)
		if (code != 400 && code != 422) || !strings.Contains(asText(v), want) {
			t.Errorf("%s: %d %s (want %s)", body, code, asText(v), want)
		}
	}
	big := `{"name":"X","keywords":["` + strings.Repeat("a", 70<<10) + `"]}`
	if code, _ := apiDo(t, "POST", base, tok, big, false); code != 400 {
		t.Errorf("a body over the cap: %d", code)
	}
	if ps, _ := lastDB.WebProducts(); len(ps) != 0 {
		t.Fatalf("a refused body stored something: %+v", ps)
	}
}

// Writes need a Bearer token with the route's scope: no token 401, a read token or the
// other scope 403, a signed-in browser (even an admin) 403.
func TestAPIWritesNeedScope(t *testing.T) {
	ts := testServerAs(t, "gcn", "admin")
	read := scopedToken(t, "reader")
	checks := scopedToken(t, "cron", scopeChecks)
	base := ts.URL + "/api/v1/products"
	body := `{"name":"X","keywords":["x"]}`
	if code, _ := apiDo(t, "POST", base, "", body, false); code != 401 {
		t.Errorf("no token: %d", code)
	}
	for name, tok := range map[string]string{"read": read, "checks": checks} {
		if code, _ := apiDo(t, "POST", base, tok, body, false); code != 403 {
			t.Errorf("%s token: %d", name, code)
		}
	}
	if code, _ := apiDo(t, "POST", base, "", body, true); code != 401 && code != 403 {
		t.Errorf("session: %d", code)
	}
	if code, _ := apiDo(t, "POST", ts.URL+"/api/v1/checks", "", "", true); code != 401 && code != 403 {
		t.Errorf("session check now: %d", code)
	}
	if ps, _ := lastDB.WebProducts(); len(ps) != 0 {
		t.Fatal("an unscoped request wrote")
	}
	// the read token still reads
	if code, _ := apiGet(t, base, read); code != 200 {
		t.Errorf("read token reading: %d", code)
	}
}

// "Check now" only queues (the worker runs it), once at a time.
func TestAPICheckNow(t *testing.T) {
	ts := testServerAs(t, "gcn", "admin")
	tok := scopedToken(t, "cron", scopeChecks)
	if code, v := apiDo(t, "POST", ts.URL+"/api/v1/checks", tok, "", false); code != 202 || v["queued"] != true {
		t.Fatalf("queue: %d %v", code, v)
	}
	if code, v := apiDo(t, "POST", ts.URL+"/api/v1/checks", tok, "", false); code != 409 || v["error"] != "already_queued" {
		t.Fatalf("again: %d %v", code, v)
	}
	jobs, err := lastDB.Jobs(5)
	if err != nil || len(jobs) != 1 || jobs[0].Kind != "check" || jobs[0].CreatedBy != "token:cron" {
		t.Fatalf("jobs: %+v %v", jobs, err)
	}
}

// GET /config: what the worker reported about the file.
func TestAPIConfigStatus(t *testing.T) {
	ts := testServerAs(t, "gcn", "viewer")
	tok := apiToken(t)
	if code, v := apiGet(t, ts.URL+"/api/v1/config", tok); code != 200 || v["reported"] != false {
		t.Fatalf("before a report: %d %v", code, v)
	}
	if err := lastDB.SetConfigStatus(store.ConfigStatus{Path: "/etc/rastreia/rastreia.yaml", Format: "yaml", Products: 3,
		Error: "refused", SeenAt: lastServer.now().UTC()}); err != nil {
		t.Fatal(err)
	}
	code, v := apiGet(t, ts.URL+"/api/v1/config", tok)
	c, _ := v["config"].(map[string]any)
	if code != 200 || v["reported"] != true || v["stale"] != false || c["error"] != "refused" || c["products"] != float64(3) {
		t.Fatalf("after a report: %d %v", code, v)
	}
}

// The settings page shows the file's state; the refusal's text only to administrators.
func TestSettingsShowConfigStatus(t *testing.T) {
	for _, level := range []string{"admin", "viewer"} {
		ts := testServerAs(t, "gcn", level)
		at := lastServer.now().UTC()
		if err := lastDB.SetConfigStatus(store.ConfigStatus{Path: "/etc/rastreia/rastreia.yaml", Format: "yaml", Products: 33,
			Error: "line 289: field databse not found", ErrorAt: &at, SeenAt: at}); err != nil {
			t.Fatal(err)
		}
		_, body := get(t, ts.URL+"/settings")
		if !strings.Contains(body, "refused") && !strings.Contains(body, "recusado") {
			t.Errorf("%s: no refusal banner", level)
		}
		if shown := strings.Contains(body, "field databse not found"); shown != (level == "admin") {
			t.Errorf("%s: error text shown=%v", level, shown)
		}
		if err := lastDB.SetConfigStatus(store.ConfigStatus{Path: "/etc/rastreia/rastreia.yaml", Products: 33, LoadedAt: &at, SeenAt: at}); err != nil {
			t.Fatal(err)
		}
		if _, body := get(t, ts.URL+"/settings"); !strings.Contains(body, "<code>rastreia.yaml</code> · 33") {
			t.Errorf("%s: no file line", level)
		}
	}
}

// PUT bodies: strict like POST (no null, nothing after the object), the name in any case.
func TestAPIProductPutBodies(t *testing.T) {
	ts := testServerAs(t, "gcn", "admin")
	tok := scopedToken(t, "tf", auth.ScopeRead, scopeProducts)
	u := ts.URL + "/api/v1/products/Forgejo"
	if code, _ := apiDo(t, "POST", ts.URL+"/api/v1/products", tok, `{"name":"Forgejo","keywords":["x"]}`, false); code != 201 {
		t.Fatal("create")
	}
	for body, want := range map[string]int{
		`null`:                                400,
		`[]`:                                  400,
		`{"keywords":["y"]} trailing`:         400,
		`{"keywords":["y"],"owner":"me"}`:     400,
		`{"name":"forgejo","keywords":["z"]}`: 200,
		`{"name":"Gitea","keywords":["z"]}`:   422,
	} {
		if code, v := apiDo(t, "PUT", u, tok, body, false); code != want {
			t.Errorf("%s: %d %v (want %d)", body, code, v, want)
		}
	}
	if code, v := apiGet(t, u, tok); code != 200 || productOf(v)["name"] != "Forgejo" {
		t.Fatalf("name changed: %v", v)
	}
}

// The API refuses a product past the cap on web products: 422, field name, code products_full.
func TestAPIProductsCap(t *testing.T) {
	ts := testServerAs(t, "gcn", "admin")
	tok := scopedToken(t, "terraform", auth.ScopeRead, scopeProducts)
	for i := range store.MaxWebProducts {
		if err := lastDB.CreateProduct(&watch.Product{Name: fmt.Sprintf("p%03d", i), Keywords: []string{"x"}}, "", "g", time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	code, v := apiDo(t, "POST", ts.URL+"/api/v1/products", tok, forgejoJSON, false)
	if code != 422 || !strings.Contains(asText(v), `"code":"products_full"`) || !strings.Contains(asText(v), `"field":"name"`) {
		t.Fatalf("past the cap: %d %s", code, asText(v))
	}
}
