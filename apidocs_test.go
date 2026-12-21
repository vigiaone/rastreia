package main

import (
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"gitlab.gutocarvalho.net/open/base/goweb/api"
	"gitlab.gutocarvalho.net/open/base/goweb/apidocs"
)

// TestAPIDocsPage: the API page shows the documentation to everyone; signed in, a viewer
// makes a read token there that reads the API and nothing more (goweb 0014).
func TestAPIDocsPage(t *testing.T) {
	ts := testServerAs(t, "gcn", "viewer")
	res, body := getWith(t, anon, ts.URL+"/api-docs")
	if res.StatusCode != 200 || !strings.Contains(body, `href="/login?next=/api-docs"`) || strings.Contains(body, "<form method") {
		t.Fatalf("signed out: %d", res.StatusCode)
	}
	d, err := api.ReadDocs(openapiDoc)
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range d.Operations {
		if !strings.Contains(body, string(apidocs.Path(o.Path))) {
			t.Errorf("the page misses %s %s", o.Method, o.Path)
		}
	}
	if !strings.Contains(body, `<span class="scope w">products:write</span>`) {
		t.Error("a write route shows its scope")
	}
	if _, body := get(t, ts.URL+"/"); !strings.Contains(body, `href="/api-docs"`) {
		t.Error("the menu has no API link")
	}
	form := url.Values{"action": {"create"}, "name": {"script"}, "days": {"7"}}
	req, _ := http.NewRequest("POST", ts.URL+"/api-docs", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	res, err = testClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(res.Body)
	res.Body.Close()
	b := string(raw)
	tok := regexp.MustCompile(`cve-watch_[0-9a-f]{16}_[A-Za-z0-9_-]+`).FindString(b)
	if tok == "" || res.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("no token, or cacheable: %q", res.Header.Get("Cache-Control"))
	}
	if code, _ := apiGet(t, ts.URL+"/api/v1/findings", tok); code != 200 {
		t.Fatalf("the token reads: %d", code)
	}
	toks, _ := lastTokens.List()
	if len(toks) != 1 || toks[0].Owner == "" || lastTokens.Has(toks[0], "products:write") {
		t.Fatalf("owned, read only: %+v", toks)
	}
}
