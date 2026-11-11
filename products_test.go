package main

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"gitlab.gutocarvalho.net/open/gcn/cve-watch/internal/watch"
)

// fakeTester answers the "Test" and "Find" buttons without the network.
type fakeTester struct{}

func (fakeTester) Preview(_ context.Context, p *watch.Product) (*watch.Preview, error) {
	return &watch.Preview{Days: watch.PreviewDays, Matched: 7, KEV: 1, Critical: []*watch.Finding{
		{ID: "CVE-2026-7777", Product: p.Name, Score: 9.8, KEV: true, Published: time.Now()}}}, nil
}

func (fakeTester) SearchCPE(_ context.Context, kw string) ([]watch.CPEHit, error) {
	return []watch.CPEHit{{Prefix: "cpe:2.3:a:" + kw + ":" + kw, Title: "Fake " + kw, Versions: 12}}, nil
}

// post sends a form like a browser on the same site would.
func post(t *testing.T, path string, v url.Values) (*http.Response, string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, path, strings.NewReader(v.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	c := *testClient
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	res, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res, string(b)
}

func forgejo() url.Values {
	return url.Values{"action": {"save"}, "name": {"Forgejo"}, "note": {"bolha.dev"},
		"cpes": {"cpe:2.3:a:forgejo:forgejo\r\n"}, "keywords": {"Forgejo"}, "exclude": {"Gitea Cloud"}}
}

// A viewer sees the list but cannot add or change anything.
func TestProductsViewerCannotWrite(t *testing.T) {
	ts := testServerAs(t, "gcn", "viewer")
	if _, body := get(t, ts.URL+"/products"); strings.Contains(body, `href="/products/form"`) {
		t.Error("a viewer must not see the new-product button")
	}
	if res, _ := get(t, ts.URL+"/products/form"); res.StatusCode != http.StatusForbidden {
		t.Errorf("form for a viewer: %d", res.StatusCode)
	}
	if res, _ := post(t, ts.URL+"/products/save", forgejo()); res.StatusCode != http.StatusForbidden {
		t.Errorf("save by a viewer: %d", res.StatusCode)
	}
	if ps, _ := lastDB.WebProducts(); len(ps) != 0 {
		t.Fatal("a viewer saved a product")
	}
}

func TestProductsCreateEditPauseDelete(t *testing.T) {
	ts := testServerAs(t, "gcn", "editor")
	if _, body := get(t, ts.URL+"/products"); !strings.Contains(body, `href="/products/form"`) {
		t.Fatal("an editor sees the new-product button")
	}
	res, _ := post(t, ts.URL+"/products/save", forgejo())
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/products?done=created" {
		t.Fatalf("create: %d %s", res.StatusCode, res.Header.Get("Location"))
	}
	ps, _ := lastDB.WebProducts()
	if len(ps) != 1 || ps[0].Name != "Forgejo" || !ps[0].Silent || ps[0].CPEs[0] != "cpe:2.3:a:forgejo:forgejo" || ps[0].Exclude[0] != "Gitea Cloud" {
		t.Fatalf("stored: %+v", ps)
	}
	_, body := get(t, ts.URL+"/products?done=created")
	for _, want := range []string{"Forgejo", "bolha.dev", "1st run", `href="/products/form?name=Forgejo"`, "Rancher"} {
		if !strings.Contains(body, want) {
			t.Errorf("list lacks %q", want)
		}
	}
	// the name is the key: an edit keeps it, whatever the form says
	v := forgejo()
	v.Set("orig", "Forgejo")
	v.Set("name", "Renamed")
	v.Set("keywords", "Forgejo\nCodeberg")
	if res, _ := post(t, ts.URL+"/products/save", v); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("edit: %d", res.StatusCode)
	}
	if ps, _ := lastDB.WebProducts(); len(ps) != 1 || ps[0].Name != "Forgejo" || len(ps[0].Keywords) != 2 {
		t.Fatalf("after edit: %+v", ps)
	}
	if res, _ := post(t, ts.URL+"/products/state", url.Values{"name": {"Forgejo"}, "op": {"pause"}}); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("pause: %d", res.StatusCode)
	}
	if ps, _ := lastDB.WebProducts(); len(ps) != 0 {
		t.Fatal("a paused product must not run")
	}
	post(t, ts.URL+"/products/state", url.Values{"name": {"Forgejo"}, "op": {"resume"}})
	if ps, _ := lastDB.WebProducts(); len(ps) != 1 {
		t.Fatal("resume")
	}
	// products from config.toml are not editable here
	if res, _ := post(t, ts.URL+"/products/state", url.Values{"name": {"Rancher"}, "op": {"delete"}}); res.StatusCode != http.StatusNotFound {
		t.Errorf("deleting a file product: %d", res.StatusCode)
	}
	if res, _ := get(t, ts.URL+"/products/form?name=Rancher"); res.StatusCode != http.StatusNotFound {
		t.Errorf("editing a file product: %d", res.StatusCode)
	}
	if res, _ := post(t, ts.URL+"/products/state", url.Values{"name": {"Forgejo"}, "op": {"delete"}}); res.StatusCode != http.StatusConflict {
		t.Fatalf("deleting an active product must be refused: %d", res.StatusCode)
	}
	post(t, ts.URL+"/products/state", url.Values{"name": {"Forgejo"}, "op": {"pause"}})
	post(t, ts.URL+"/products/state", url.Values{"name": {"Forgejo"}, "op": {"delete"}})
	if all, _ := lastDB.ProductList(time.Now()); len(all) != 3 {
		t.Fatalf("delete: %d products left", len(all))
	}
}

func TestProductsValidation(t *testing.T) {
	ts := testServerAs(t, "gcn", "editor")
	cases := []struct {
		change func(url.Values)
		want   string
		code   int
	}{
		{func(v url.Values) { v.Set("cpes", "forgejo") }, "not a cpe:2.3", 422},
		{func(v url.Values) { v.Set("exclude", "(unclosed") }, "not a valid regular expression", 422},
		{func(v url.Values) { v.Set("repos", "../../etc/passwd") }, "use owner/repo", 422},
		{func(v url.Values) { v.Set("debian", "Bad Name") }, "not a valid source package", 422},
		{func(v url.Values) { v.Del("cpes"); v.Del("keywords") }, "give at least one", 422},
		{func(v url.Values) { v.Set("name", "") }, "1 to 60 characters", 422},
		{func(v url.Values) { v.Set("name", "rancher") }, "already exists", 409}, // config.toml has "Rancher"
	}
	for i, c := range cases {
		v := forgejo()
		c.change(v)
		res, body := post(t, ts.URL+"/products/save", v)
		if res.StatusCode != c.code || !strings.Contains(body, c.want) {
			t.Errorf("case %d: %d, want %d and %q", i, res.StatusCode, c.code, c.want)
		}
		if !strings.Contains(body, `value="Gitea Cloud"`) && !strings.Contains(body, ">Gitea Cloud<") && c.code == 422 && i != 1 {
			t.Errorf("case %d: the form must come back filled", i)
		}
	}
	if ps, _ := lastDB.WebProducts(); len(ps) != 0 {
		t.Fatalf("an invalid product was saved: %+v", ps)
	}
}

// A form posted from another site is refused (goweb's CSRF check).
func TestProductsCSRF(t *testing.T) {
	ts := testServerAs(t, "gcn", "editor")
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/products/save", strings.NewReader(forgejo().Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	res, err := testClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-site post: %d", res.StatusCode)
	}
	if ps, _ := lastDB.WebProducts(); len(ps) != 0 {
		t.Fatal("saved from another site")
	}
}

// "Test" and "Find" answer on the same page and store nothing.
func TestProductsTestAndFind(t *testing.T) {
	ts := testServerAs(t, "gcn", "editor")
	v := forgejo()
	v.Set("action", "test")
	res, body := post(t, ts.URL+"/products/save", v)
	for _, want := range []string{"CVE-2026-7777", "Test: last 119 days", "[[products]]", `name = &#34;Forgejo&#34;`, `exclude = [&#34;Gitea Cloud&#34;]`} {
		if res.StatusCode != 200 || !strings.Contains(body, want) {
			t.Errorf("test: %d, lacks %q", res.StatusCode, want)
		}
	}
	v.Set("action", "cpe")
	v.Set("cpe_query", "forgejo")
	if _, body := post(t, ts.URL+"/products/save", v); !strings.Contains(body, "cpe:2.3:a:forgejo:forgejo") || !strings.Contains(body, "12 versions") {
		t.Error("cpe search result missing")
	}
	if ps, _ := lastDB.WebProducts(); len(ps) != 0 {
		t.Fatal("test or find stored a product")
	}
}
