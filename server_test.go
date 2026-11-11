package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"gitlab.gutocarvalho.net/open/gcn/cve-watch/internal/relnotes"
)

// testServer runs the real routes, with the real templates, on a local listener.
func testServer(t *testing.T) *httptest.Server {
	t.Helper()
	tmpl, err := parseTemplates()
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(newServer(config{listen: ":0", lang: "en", family: "bolha", tz: time.UTC}, tmpl, testDB(t)).routes())
	t.Cleanup(ts.Close)
	return ts
}

func get(t *testing.T, url string, header ...string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i+1 < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	return res, string(body)
}

// Every response carries the security headers, errors and assets included.
func TestSecurityHeadersEverywhere(t *testing.T) {
	ts := testServer(t)
	for _, path := range []string{"/", "/release-notes", "/release-notes.json", "/healthz", "/assets/style.css", "/nope"} {
		res, _ := get(t, ts.URL+path)
		h := res.Header
		if h.Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("%s: no nosniff", path)
		}
		csp := h.Get("Content-Security-Policy")
		if !strings.Contains(csp, "default-src 'none'") || !strings.Contains(csp, "frame-ancestors 'none'") || strings.Contains(csp, "unsafe-inline") {
			t.Errorf("%s: weak CSP %q", path, csp)
		}
		if h.Get("Referrer-Policy") != "no-referrer" {
			t.Errorf("%s: no Referrer-Policy", path)
		}
	}
}

// The strict CSP only works if no page has inline scripts, styles or event handlers.
func TestPagesHaveNothingInline(t *testing.T) {
	ts := testServer(t)
	for _, path := range []string{"/", "/release-notes", "/nope"} {
		_, body := get(t, ts.URL+path)
		for _, bad := range []string{"<script>", "<style", " style=", " onclick=", " onload="} {
			if strings.Contains(body, bad) {
				t.Errorf("%s has inline %q, which the CSP blocks", path, bad)
			}
		}
	}
}

func TestPages(t *testing.T) {
	ts := testServer(t)
	if res, body := get(t, ts.URL+"/"); res.StatusCode != 200 || !strings.Contains(body, `href="/release-notes"`) {
		t.Fatalf("/: %d", res.StatusCode)
	}
	if res, body := get(t, ts.URL+"/healthz"); res.StatusCode != 200 || strings.TrimSpace(body) != "ok" {
		t.Fatalf("/healthz: %d %q", res.StatusCode, body)
	}
	if res, body := get(t, ts.URL+"/robots.txt"); res.StatusCode != 200 || !strings.Contains(body, "Disallow: /") {
		t.Fatalf("/robots.txt: %d", res.StatusCode)
	}
	if res, body := get(t, ts.URL+"/no/such/page"); res.StatusCode != 404 || !strings.Contains(body, "Page not found") {
		t.Fatalf("404 page: %d", res.StatusCode)
	}
}

func TestReleaseNotes(t *testing.T) {
	ts := testServer(t)
	if res, body := get(t, ts.URL+"/release-notes"); res.StatusCode != 200 || !strings.Contains(body, `id="v`+releases[0].Version+`"`) {
		t.Fatalf("/release-notes: %d", res.StatusCode)
	}
	if res, body := get(t, ts.URL+"/release-notes.json"); res.StatusCode != 200 || !strings.Contains(body, `"app": "cve-watch"`) {
		t.Fatalf("/release-notes.json: %d %s", res.StatusCode, body)
	}
}

// Every VERSION needs its CHANGELOG.md entry: the release notes page is built from it.
func TestChangelogHasVersion(t *testing.T) {
	if err := relnotes.Check(changelog, versionFile); err != nil {
		t.Fatal(err)
	}
}

func TestLanguage(t *testing.T) {
	ts := testServer(t)
	if _, body := get(t, ts.URL+"/", "Accept-Language", "pt-BR,pt;q=0.9"); !strings.Contains(body, `lang="pt"`) || !strings.Contains(body, "Novidades") {
		t.Fatal("Accept-Language pt-BR did not give Portuguese")
	}
	if _, body := get(t, ts.URL+"/", "Accept-Language", "de"); !strings.Contains(body, `lang="en"`) {
		t.Fatal("unknown language did not fall back to CVE_WATCH_LANG")
	}
	res, body := get(t, ts.URL+"/?lang=pt", "Accept-Language", "en")
	if !strings.Contains(body, `lang="pt"`) {
		t.Fatal("?lang=pt ignored")
	}
	var cookie *http.Cookie
	for _, c := range res.Cookies() {
		if c.Name == langCookie {
			cookie = c
		}
	}
	if cookie == nil || cookie.Value != "pt" || !cookie.HttpOnly || !cookie.Secure {
		t.Fatalf("language cookie: %+v", cookie)
	}
	if _, body := get(t, ts.URL+"/", "Cookie", langCookie+"=pt", "Accept-Language", "en"); !strings.Contains(body, `lang="pt"`) {
		t.Fatal("cookie ignored")
	}
}

func TestTextsInBothLanguages(t *testing.T) {
	for key := range translations["en"] {
		if translations["pt"][key] == "" {
			t.Errorf("%q missing in pt", key)
		}
	}
	for key := range translations["pt"] {
		if translations["en"][key] == "" {
			t.Errorf("%q missing in en", key)
		}
	}
}

// A panic costs one request a 500 and never shows its text.
func TestPanicIsContained(t *testing.T) {
	h := recoverPanics(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic("secret detail") }))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
	if rec.Code != 500 || strings.Contains(rec.Body.String(), "secret") {
		t.Fatalf("panic: %d %q", rec.Code, rec.Body.String())
	}
}

// The container healthcheck must follow CVE_WATCH_LISTEN, whatever form it takes.
func TestHealthURL(t *testing.T) {
	for listen, want := range map[string]string{
		":8080":          "http://127.0.0.1:8080/healthz",
		"0.0.0.0:9000":   "http://127.0.0.1:9000/healthz",
		"[::]:9000":      "http://127.0.0.1:9000/healthz",
		"127.0.0.1:7000": "http://127.0.0.1:7000/healthz",
		"[::1]:7000":     "http://[::1]:7000/healthz",
	} {
		got, err := healthURL(listen)
		if err != nil || got != want {
			t.Errorf("healthURL(%q) = %q, %v; want %q", listen, got, err, want)
		}
	}
	if _, err := healthURL("8080"); err == nil {
		t.Error("a bare port without ':' must be rejected")
	}
}

func TestConfig(t *testing.T) {
	t.Setenv("CVE_WATCH_AUTH", "")
	if _, err := loadConfig(); err == nil {
		t.Fatal("starting without CVE_WATCH_AUTH must fail: there is no sign-in yet")
	}
	t.Setenv("CVE_WATCH_AUTH", "none")
	t.Setenv("CVE_WATCH_LISTEN", "")
	t.Setenv("CVE_WATCH_LANG", "")
	if c, err := loadConfig(); err != nil || c.listen != ":8080" || c.lang != "en" {
		t.Fatalf("defaults: %+v %v", c, err)
	}
	t.Setenv("CVE_WATCH_LISTEN", "8080")
	if _, err := loadConfig(); err == nil {
		t.Fatal("bad CVE_WATCH_LISTEN accepted")
	}
	t.Setenv("CVE_WATCH_LISTEN", ":8080")
	t.Setenv("CVE_WATCH_LANG", "fr")
	if _, err := loadConfig(); err == nil {
		t.Fatal("bad CVE_WATCH_LANG accepted")
	}
}

// TestFamily: the look follows CVE_WATCH_FAMILY (VISUAL.md): the accent and the "part of" link.
func TestFamily(t *testing.T) {
	t.Setenv("CVE_WATCH_AUTH", "none")
	t.Setenv("CVE_WATCH_FAMILY", "")
	if c, err := loadConfig(); err != nil || c.family != "gcn" {
		t.Fatalf("cve-watch is a gcn app: the default look must be gcn (red), got %q %v", c.family, err)
	}
	tmpl, err := parseTemplates()
	if err != nil {
		t.Fatal(err)
	}
	for fam, link := range map[string]string{"bolha": "https://bolha.io", "gcn": "https://gutocarvalho.net"} {
		ts := httptest.NewServer(newServer(config{listen: ":0", lang: "en", family: fam, tz: time.UTC}, tmpl, testDB(t)).routes())
		_, body := get(t, ts.URL+"/")
		ts.Close()
		for _, want := range []string{`data-family="` + fam + `"`, `href="` + link + `"`, `class="bubble"`, `class="kicker"`, "<em>"} {
			if !strings.Contains(body, want) {
				t.Errorf("%s: page lacks %q", fam, want)
			}
		}
	}
	for _, v := range []string{"bolha", "gcn"} {
		t.Setenv("CVE_WATCH_FAMILY", v)
		if _, err := loadConfig(); err != nil {
			t.Errorf("CVE_WATCH_FAMILY=%s: %v", v, err)
		}
	}
	t.Setenv("CVE_WATCH_FAMILY", "blue")
	if _, err := loadConfig(); err == nil {
		t.Error("CVE_WATCH_FAMILY=blue should fail")
	}
}
