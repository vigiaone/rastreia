package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"gitlab.gutocarvalho.net/open/vigia/rastreia/internal/store"
	"gitlab.gutocarvalho.net/open/vigia/rastreia/internal/watch"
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
		t.Errorf("new-product form for a viewer: %d", res.StatusCode)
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
	// products from the config file are not editable here
	if res, _ := post(t, ts.URL+"/products/state", url.Values{"name": {"Rancher"}, "op": {"delete"}}); res.StatusCode != http.StatusNotFound {
		t.Errorf("deleting a file product: %d", res.StatusCode)
	}
	v2 := forgejo()
	v2.Set("orig", "Rancher")
	v2.Set("name", "Rancher")
	if res, _ := post(t, ts.URL+"/products/save", v2); res.StatusCode != http.StatusNotFound {
		t.Errorf("saving over a file product: %d", res.StatusCode)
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
		{func(v url.Values) { v.Set("include", `\pL{1000}x`) }, "not a valid regular expression", 422}, // linear but huge: hours per round
		{func(v url.Values) { v.Set("repos", "../../etc/passwd") }, "use owner/repo", 422},
		{func(v url.Values) { v.Set("repos", "../orgs") }, "use owner/repo", 422}, // the API host would resolve it with the token
		{func(v url.Values) { v.Set("repos", "owner/..") }, "use owner/repo", 422},
		{func(v url.Values) { v.Set("debian", "Bad Name") }, "not a valid source package", 422},
		{func(v url.Values) { v.Set("cna", "golang team") }, "neither an e-mail address nor a UUID", 422},
		{func(v url.Values) { v.Del("cpes"); v.Del("keywords") }, "give at least one", 422},
		{func(v url.Values) { v.Set("name", "") }, "1 to 60 characters", 422},
		{func(v url.Values) { v.Set("name", "rancher") }, "already exists", 409}, // the config file has "Rancher"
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
	for _, want := range []string{"CVE-2026-7777", "Test: last 119 days", "- name: Forgejo", "exclude:\n", "- Gitea Cloud"} {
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

// Any product opens filled in; the config file's ones (and everything, for a viewer) read-only,
// as an example. "Use as template" starts a new product from its settings.
func TestProductsViewAndTemplate(t *testing.T) {
	ts := testServerAs(t, "gcn", "editor")
	res, body := get(t, ts.URL+"/products/form?name=Rancher")
	if res.StatusCode != 200 {
		t.Fatalf("view: %d", res.StatusCode)
	}
	for _, want := range []string{"comes from the config file", "form readonly", `href="/products/form?from=Rancher"`, "readonly>"} {
		if !strings.Contains(body, want) {
			t.Errorf("read-only view lacks %q", want)
		}
	}
	for _, bad := range []string{`value="save"`, `value="test"`, `name="cpe_query"`} {
		if strings.Contains(body, bad) {
			t.Errorf("read-only view must not have %q", bad)
		}
	}
	if _, body := get(t, ts.URL+"/products"); !strings.Contains(body, `href="/products/form?name=Rancher"`) {
		t.Error("the list links every product to its view")
	}
	_, body = get(t, ts.URL+"/products/form?from=Rancher")
	if !strings.Contains(body, `value="save"`) || !strings.Contains(body, `<input id="name" name="name" value=""`) || strings.Contains(body, `name="orig"`) {
		t.Error("template: a new, editable form without a name")
	}
	if res, _ := get(t, ts.URL+"/products/form?name=Nope"); res.StatusCode != http.StatusNotFound {
		t.Errorf("unknown product: %d", res.StatusCode)
	}

	vs := testServerAs(t, "gcn", "viewer")
	if res, body := get(t, vs.URL+"/products/form?name=Rancher"); res.StatusCode != 200 || strings.Contains(body, "from=Rancher") {
		t.Errorf("a viewer sees the product read-only, without the template button: %d", res.StatusCode)
	}
	for _, path := range []string{"/products/form", "/products/form?from=Rancher"} {
		if res, _ := get(t, vs.URL+path); res.StatusCode != http.StatusForbidden {
			t.Errorf("%s for a viewer: %d", path, res.StatusCode)
		}
	}
}

// The CPE search uses the product's name when the search box is empty, and "use" adds a
// found CPE to the list without searching again.
func TestProductsCPEUse(t *testing.T) {
	ts := testServerAs(t, "gcn", "editor")
	v := url.Values{"action": {"cpe"}, "name": {"netbox"}}
	_, body := post(t, ts.URL+"/products/save", v)
	if !strings.Contains(body, `name="add_cpe" value="cpe:2.3:a:netbox:netbox"`) || !strings.Contains(body, `value="netbox"`) {
		t.Fatal("empty search box: search by the name, offer a use button")
	}
	v = url.Values{"name": {"netbox"}, "cpes": {"cpe:2.3:a:x:y"}, "add_cpe": {"cpe:2.3:a:netbox:netbox"},
		"hit_prefix": {"cpe:2.3:a:netbox:netbox"}, "hit_title": {"NetBox"}, "hit_versions": {"40"}}
	_, body = post(t, ts.URL+"/products/save", v)
	if !strings.Contains(body, "cpe:2.3:a:x:y\ncpe:2.3:a:netbox:netbox</textarea>") || !strings.Contains(body, ">added<") {
		t.Fatalf("use: the CPE goes into the list and the hit shows as added:\n%s", body)
	}
	v.Set("add_cpe", "not a cpe")
	if _, body = post(t, ts.URL+"/products/save", v); strings.Contains(body, "not a cpe</textarea>") {
		t.Fatal("only well-formed CPEs are added")
	}
	if ps, _ := lastDB.WebProducts(); len(ps) != 0 {
		t.Fatal("use must not save")
	}
}

// A web product keeps its CNAs (they tie unanalysed CVEs to it) and shows them back.
func TestProductCNARoundTrip(t *testing.T) {
	ts := testServerAs(t, "gcn", "editor")
	v := forgejo()
	v.Set("cna", "security@golang.org\n36c7be3b-2937-45df-85ea-ca7133ea542c")
	if res, body := post(t, ts.URL+"/products/save", v); res.StatusCode >= 400 {
		t.Fatalf("save: %d %s", res.StatusCode, body)
	}
	ps, _ := lastDB.WebProducts()
	if len(ps) != 1 || strings.Join(ps[0].CNA, ",") != "security@golang.org,36c7be3b-2937-45df-85ea-ca7133ea542c" {
		t.Fatalf("%+v", ps)
	}
	if _, body := get(t, ts.URL+"/products/form?name="+url.QueryEscape(ps[0].Name)); !strings.Contains(body, "security@golang.org") {
		t.Error("the form shows the CNAs back")
	}
}

// busyTester answers like a process where another test is running.
type busyTester struct{ fakeTester }

func (busyTester) Preview(context.Context, *watch.Product) (*watch.Preview, error) {
	return nil, watch.ErrBusy
}

// A second "Test" while one runs is told to wait, in the page's language.
func TestProductsTestBusy(t *testing.T) {
	ts := testServerAs(t, "gcn", "editor")
	lastServer.tester = busyTester{}
	v := forgejo()
	v.Set("action", "test")
	res, body := post(t, ts.URL+"/products/save", v)
	if res.StatusCode != http.StatusTooManyRequests || !strings.Contains(body, translations["en"]["e_busy"]) {
		t.Fatalf("busy: %d", res.StatusCode)
	}
}

// The panel refuses a product past the cap on web products, saying why.
func TestProductsCapOnPanel(t *testing.T) {
	ts := testServerAs(t, "gcn", "editor")
	for i := range store.MaxWebProducts {
		if err := lastDB.CreateProduct(&watch.Product{Name: fmt.Sprintf("p%03d", i), Keywords: []string{"x"}}, "", "g", time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	res, body := post(t, ts.URL+"/products/save", forgejo())
	if res.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(body, translations["en"]["e_products_full"]) {
		t.Fatalf("past the cap: %d", res.StatusCode)
	}
	if ps, _ := lastDB.WebProducts(); len(ps) != store.MaxWebProducts {
		t.Fatalf("%d web products", len(ps))
	}
	for _, lang := range []string{"pt", "en"} { // the text names the real number
		if !strings.Contains(translations[lang]["e_products_full"], strconv.Itoa(store.MaxWebProducts)) {
			t.Errorf("%s: e_products_full does not say %d", lang, store.MaxWebProducts)
		}
	}
}
