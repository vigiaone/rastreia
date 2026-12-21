package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"gitlab.gutocarvalho.net/open/base/goweb/api"
	"gitlab.gutocarvalho.net/open/base/goweb/auth"
	"gitlab.gutocarvalho.net/open/vigia/rastreia/internal/watch"
)

func apiToken(t *testing.T) string {
	t.Helper()
	var out bytes.Buffer
	if err := auth.RunTokenCLI(lastTokens, []string{"add", "claude"}, &out); err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(out.String())
}

// apiGet calls the API with a token ("" = none) and no session; it decodes the JSON.
func apiGet(t *testing.T, url, token string) (int, map[string]any) {
	t.Helper()
	req, _ := http.NewRequest("GET", url, nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	res, err := anon.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if ct := res.Header.Get("Content-Type"); ct != "application/json; charset=utf-8" {
		t.Errorf("%s: content type %q", url, ct)
	}
	if res.Header.Get("Content-Security-Policy") == "" || res.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("%s: security headers and no-store", url)
	}
	var v map[string]any
	_ = json.NewDecoder(res.Body).Decode(&v)
	return res.StatusCode, v
}

var lastServer *server

var apiPaths = []string{"/api/v1/findings", "/api/v1/pending", "/api/v1/products", "/api/v1/health", "/api/v1/runs", "/api/v1/cve/CVE-2026-0001", "/api/v1/nothing"}

// Every API route needs a token or a session; without one it is a JSON 401, never a
// redirect to the sign-in page.
func TestAPINeedsToken(t *testing.T) {
	ts := testServer(t)
	for i, p := range apiPaths {
		if code, v := apiGet(t, ts.URL+p, ""); code != 401 || v["error"] != "unauthorized" {
			t.Errorf("%s without a token: %d %v", p, code, v)
		}
		if i < 3 { // a few: more bad tokens from one address are slowed down (429), by design
			if code, _ := apiGet(t, ts.URL+p, "rastreia_0123456789abcdef_wrong"); code != 401 {
				t.Errorf("%s with a bad token: %d", p, code)
			}
		}
	}
	// a signed-in browser reads it too
	if res, body := get(t, ts.URL+"/api/v1/health"); res.StatusCode != 200 || !strings.Contains(body, `"last_check"`) {
		t.Errorf("session: %d", res.StatusCode)
	}
	// and a token never opens a page
	req, _ := http.NewRequest("GET", ts.URL+"/", nil)
	req.Header.Set("Authorization", "Bearer "+apiToken(t))
	if res, _ := anon.Do(req); res.StatusCode != http.StatusFound {
		t.Errorf("a token must not open the panel: %d", res.StatusCode)
	}
	req, _ = http.NewRequest("POST", ts.URL+"/settings/run", nil)
	req.Header.Set("Authorization", "Bearer "+apiToken(t))
	if res, _ := anon.Do(req); res.StatusCode == 200 || res.StatusCode == http.StatusSeeOther {
		t.Errorf("a token must not write: %d", res.StatusCode)
	}
}

func TestAPIReads(t *testing.T) {
	ts := testServer(t)
	tok := apiToken(t)
	now := time.Now().UTC()
	if err := lastDB.Record(&watch.RunResult{At: now, PendingAt: now, Pending: []*watch.Pending{
		{ID: "CVE-2026-123007", Products: []string{"nginx"}, Summary: "HTTP/2", Score: 9.2, Status: "Received", Published: now},
		{ID: "CVE-2026-99310", Products: []string{"Linux kernel"}, Summary: "nfsd", Score: 0, Status: "Received", Published: now},
	}}); err != nil {
		t.Fatal(err)
	}
	code, v := apiGet(t, ts.URL+"/api/v1/findings?kev=1", tok)
	fs, _ := v["findings"].([]any)
	if code != 200 || v["total"] != 1.0 || len(fs) != 1 || fs[0].(map[string]any)["id"] != "CVE-2026-0002" || v["version"] == nil {
		t.Fatalf("findings: %d %v", code, v)
	}
	if code, v = apiGet(t, ts.URL+"/api/v1/findings?days=365&limit=1&offset=1", tok); code != 200 || v["total"] != 3.0 || len(v["findings"].([]any)) != 1 {
		t.Fatalf("paging: %v", v)
	}
	code, v = apiGet(t, ts.URL+"/api/v1/pending", tok)
	ps, _ := v["pending"].([]any)
	if code != 200 || v["total"] != 2.0 || len(ps) != 2 || ps[0].(map[string]any)["id"] != "CVE-2026-123007" ||
		v["per_product"].(map[string]any)["nginx"] != 1.0 || v["read_from_nvd"] == nil {
		t.Fatalf("pending: %d %v", code, v)
	}
	if _, v = apiGet(t, ts.URL+"/api/v1/pending?product=nginx", tok); v["total"] != 1.0 {
		t.Fatalf("pending by product: %v", v)
	}
	if code, v = apiGet(t, ts.URL+"/api/v1/products", tok); code != 200 || len(v["products"].([]any)) < 3 {
		t.Fatalf("products: %v", v)
	}
	if code, v = apiGet(t, ts.URL+"/api/v1/health", tok); code != 200 || v["last_check"] == nil {
		t.Fatalf("health: %v", v)
	}
	// the run log, newest first, errors as a count, with the schedule
	if err := lastDB.Record(&watch.RunResult{At: now.Add(time.Minute), OK: false, Errors: []string{"nvd: HTTP 503 from https://x"}, Sources: []string{"nvd", "kev"}, Matched: 4}); err != nil {
		t.Fatal(err)
	}
	code, v = apiGet(t, ts.URL+"/api/v1/runs?limit=1", tok)
	rs, _ := v["runs"].([]any)
	if code != 200 || len(rs) != 1 || v["every_hours"] == nil {
		t.Fatalf("runs: %d %v", code, v)
	}
	if r := rs[0].(map[string]any); r["ok"] != false || r["errors"] != 1.0 || r["matched"] != 4.0 || len(r["sources"].([]any)) != 2 {
		t.Fatalf("run: %v", r)
	}
	if code, _ = apiGet(t, ts.URL+"/api/v1/runs?offset=1", tok); code != 400 {
		t.Fatalf("runs with an offset: %d", code)
	}
	if code, v = apiGet(t, ts.URL+"/api/v1/cve/cve-2026-123007", tok); code != 200 || v["pending"] == nil || v["id"] != "CVE-2026-123007" {
		t.Fatalf("cve (pending, lower case id): %d %v", code, v)
	}
	if code, v = apiGet(t, ts.URL+"/api/v1/cve/CVE-2026-0001", tok); code != 200 || len(v["findings"].([]any)) != 1 {
		t.Fatalf("cve (finding): %d %v", code, v)
	}
	if code, _ = apiGet(t, ts.URL+"/api/v1/cve/CVE-2099-9999", tok); code != 404 {
		t.Fatalf("unknown cve: %d", code)
	}
	for _, bad := range []string{"/api/v1/cve/x;drop", "/api/v1/findings?days=999", "/api/v1/findings?limit=500", "/api/v1/pending?offset=-1"} {
		if code, v := apiGet(t, ts.URL+bad, tok); code != 400 {
			t.Errorf("%s: %d %v", bad, code, v)
		}
	}
	if code, v = apiGet(t, ts.URL+"/api/v1/nothing", tok); code != 404 || v["error"] != "not_found" {
		t.Fatalf("unknown route: %d %v", code, v)
	}
}

// Third-party text comes out as JSON data, escaped by the encoder.
func TestAPIEscapes(t *testing.T) {
	ts := testServer(t)
	req, _ := http.NewRequest("GET", ts.URL+"/api/v1/findings?days=30", nil)
	req.Header.Set("Authorization", "Bearer "+apiToken(t))
	res, err := anon.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	buf.ReadFrom(res.Body)
	res.Body.Close()
	if strings.Contains(buf.String(), "<script>") || !strings.Contains(buf.String(), `\u003cscript\u003e`) {
		t.Fatalf("summary must be JSON-escaped: %s", buf.String())
	}
}

// The OpenAPI document lists exactly the routes served, and it is public JSON.
func TestAPIContract(t *testing.T) {
	ts := testServer(t)
	if d := api.CheckSpec(openapiDoc, lastServer.apiRoutes(http.NewServeMux()).Routes()); len(d) > 0 {
		t.Fatalf("openapi.yaml and the routes differ:\n%s", strings.Join(d, "\n"))
	}
	res, err := anon.Get(ts.URL + "/api/v1/openapi.json")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var doc map[string]any
	if err := json.NewDecoder(res.Body).Decode(&doc); err != nil || res.StatusCode != 200 || doc["openapi"] != "3.1.0" {
		t.Fatalf("openapi.json: %d %v", res.StatusCode, err)
	}
	if code, v := apiGet(t, ts.URL+"/api/v2/x", ""); code != 401 || v["error"] != "unauthorized" {
		t.Fatalf("any /api/ path is JSON and needs a token: %d %v", code, v)
	}
}
