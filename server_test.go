package main

import (
	"crypto/hmac"
	"crypto/sha1" // #nosec G505 -- TOTP is defined over HMAC-SHA1
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"gitlab.gutocarvalho.net/open/base/goweb/auth"
	"gitlab.gutocarvalho.net/open/vigia/rastreia/internal/relnotes"
	"gitlab.gutocarvalho.net/open/vigia/rastreia/internal/store"
)

// testServer runs the real routes, with the real templates and a real local sign-in
// (open/base/goweb), over TLS (the cookies are __Host-, so Secure), and signs in as a
// viewer. get() then uses that session.
func testServer(t *testing.T) *httptest.Server { return testServerFamily(t, "bolha") }

var testClient *http.Client

func testServerFamily(t *testing.T, family string) *httptest.Server {
	t.Helper()
	return testServerAs(t, family, "viewer")
}

// lastTokens is the API token file of the last test server.
var lastTokens *auth.Tokens

// lastDB is the store behind the last test server (to check what the pages wrote).
var lastDB *store.Store

// testServerAs signs in with an account at the given level; the network-facing "Test"
// and "Find" buttons use fakeTester.
func testServerAs(t *testing.T, family, level string) *httptest.Server {
	t.Helper()
	dir := t.TempDir()
	// the panel's view (fileSettings.over): panel.sign_in.type local and the two secrets
	view := map[string]string{"RASTREIA_AUTH": "local", "RASTREIA_BASE_URL": "https://x.example",
		"RASTREIA_SECRET": strings.Repeat("s", 32), "RASTREIA_AUTH_KEY": strings.Repeat("k", 32)}
	get := func(k string) string { return view[k] }
	l, err := auth.LocalFromEnv("RASTREIA", get, dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := auth.RunCLI(l.Store, []string{"add", "ana", level, "--password-stdin"}, strings.NewReader("a good long password\n"), io.Discard); err != nil {
		t.Fatal(err)
	}
	ac, err := auth.FromEnv("RASTREIA", get, dir)
	if err != nil {
		t.Fatal(err)
	}
	tmpl, err := parseTemplates()
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewUnstartedServer(nil)
	ts.StartTLS()
	t.Cleanup(ts.Close)
	ac.BaseURL = ts.URL
	lastDB = testDB(t)
	lastTokens = &auth.Tokens{Path: filepath.Join(dir, "tokens.json"), Prefix: "cve-watch"}
	s, err := newServer(config{listen: ":0", lang: "en", family: family, tz: time.UTC, auth: ac, tokens: lastTokens}, tmpl, lastDB)
	if err != nil {
		t.Fatal(err)
	}
	s.tester = fakeTester{}
	lastServer = s
	ts.Config.Handler = s.routes()
	jar, _ := cookiejar.New(nil)
	testClient = ts.Client()
	testClient.Jar = jar
	anon = &http.Client{Transport: ts.Client().Transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/login", strings.NewReader(url.Values{"name": {"ana"}, "password": {"a good long password"}, "next": {"/"}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	res, err := testClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if level == "admin" { // administrators set up TOTP at the first sign-in, as a person would
		m := regexp.MustCompile(`class="mono">([A-Z2-7 ]+)<`).FindSubmatch(body)
		if m == nil {
			t.Fatalf("no TOTP setup page for the admin:\n%s", body)
		}
		v := url.Values{"code": {totp(t, strings.ReplaceAll(string(m[1]), " ", ""), time.Now())}, "next": {"/"}}
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/login/totp", strings.NewReader(v.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		res, err := testClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
	}
	return ts
}

// totp is RFC 6238 (HMAC-SHA1, 30 s, 6 digits), as an authenticator app computes it.
func totp(t *testing.T, secret string, at time.Time) string {
	t.Helper()
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	if err != nil {
		t.Fatal(err)
	}
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(at.Unix()/30))
	mac := hmac.New(sha1.New, key)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	o := sum[len(sum)-1] & 0x0f
	n := (binary.BigEndian.Uint32(sum[o:o+4]) & 0x7fffffff) % 1000000
	return fmt.Sprintf("%06d", n)
}

// anon is a client with no session that does not follow redirects.
var anon *http.Client

func get(t *testing.T, url string, header ...string) (*http.Response, string) {
	t.Helper()
	return getWith(t, testClient, url, header...)
}

func getWith(t *testing.T, c *http.Client, url string, header ...string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i+1 < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	res, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	return res, string(body)
}

// Every response carries the security headers, errors and assets included.
func TestSecurityHeadersEverywhere(t *testing.T) {
	ts := testServerAs(t, "gcn", "editor")
	for _, path := range []string{"/", "/products", "/products/form", "/settings", "/settings/credentials", "/settings/notifications", "/settings/notifications/form?kind=mastodon", "/login", "/release-notes", "/release-notes.json", "/healthz", "/assets/style.css", "/nope"} {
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
	ts := testServerAs(t, "gcn", "editor")
	for _, path := range []string{"/", "/products", "/products/form", "/settings", "/settings/credentials", "/settings/notifications", "/settings/notifications/form?kind=mastodon", "/release-notes", "/api-docs", "/nope"} {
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
	if res, body := get(t, ts.URL+"/release-notes.json"); res.StatusCode != 200 || !strings.Contains(body, `"app": "rastreia"`) {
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
		t.Fatal("unknown language did not fall back to panel.lang")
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

// Without a session the pages send you to sign in; health, assets and release notes stay open.
func TestPagesNeedSignIn(t *testing.T) {
	ts := testServer(t)
	for _, path := range []string{"/", "/products", "/?days=365"} {
		res, _ := getWith(t, anon, ts.URL+path)
		if res.StatusCode != http.StatusFound || !strings.HasPrefix(res.Header.Get("Location"), "/login") {
			t.Errorf("%s without a session: %d %s", path, res.StatusCode, res.Header.Get("Location"))
		}
	}
	for _, path := range []string{"/healthz", "/assets/style.css", "/release-notes", "/robots.txt"} {
		if res, _ := getWith(t, anon, ts.URL+path); res.StatusCode != 200 {
			t.Errorf("%s must stay public: %d", path, res.StatusCode)
		}
	}
	if res, body := getWith(t, anon, ts.URL+"/login"); res.StatusCode != 200 || !strings.Contains(body, `name="password"`) {
		t.Errorf("login form: %d", res.StatusCode)
	}
	if _, body := get(t, ts.URL+"/"); !strings.Contains(body, `href="/account"`) || !strings.Contains(body, `action="/logout"`) {
		t.Error("a signed-in page shows the account and the sign-out form")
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

// The container healthcheck must follow RASTREIA_LISTEN, whatever form it takes.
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

// panelView is a complete local sign-in as loadConfigFrom reads it: the panel section's keys
// under their variables' names (fileSettings.over), with the secrets.
func panelView(t *testing.T, extra map[string]string) func(string) string {
	m := map[string]string{"RASTREIA_AUTH": "local", "RASTREIA_BASE_URL": "https://cve.example",
		"RASTREIA_SECRET": strings.Repeat("s", 32), "RASTREIA_AUTH_KEY": strings.Repeat("k", 32), "RASTREIA_DATA": t.TempDir()}
	for k, v := range extra {
		m[k] = v
	}
	return func(k string) string { return m[k] }
}

func TestConfig(t *testing.T) {
	if _, err := loadConfigFrom(panelView(t, map[string]string{"RASTREIA_SECRET": ""})); err == nil {
		t.Fatal("starting without a sign-in secret must fail")
	}
	if _, err := loadConfigFrom(panelView(t, map[string]string{"RASTREIA_AUTH": "none"})); err == nil {
		t.Fatal("there is no unauthenticated mode")
	}
	if c, err := loadConfigFrom(panelView(t, nil)); err != nil || c.listen != ":8080" || c.lang != "en" {
		t.Fatalf("defaults: %+v %v", c, err)
	}
	if _, err := loadConfigFrom(panelView(t, map[string]string{"RASTREIA_LISTEN": "8080"})); err == nil {
		t.Fatal("bad RASTREIA_LISTEN accepted")
	}
	if _, err := loadConfigFrom(panelView(t, map[string]string{"RASTREIA_LANG": "fr"})); err == nil {
		t.Fatal("bad panel.lang accepted")
	}
}

// TestFamily: the look follows panel.family (VISUAL.md): the accent and the "part of" link.
func TestFamily(t *testing.T) {
	if c, err := loadConfigFrom(panelView(t, nil)); err != nil || c.family != "gcn" {
		t.Fatalf("rastreia is a gcn app: the default look must be gcn (red), got %q %v", c.family, err)
	}
	for fam, link := range map[string]string{"bolha": "https://bolha.io", "gcn": "https://gutocarvalho.net"} {
		ts := testServerFamily(t, fam)
		_, body := get(t, ts.URL+"/")
		for _, want := range []string{`data-family="` + fam + `"`, `href="` + link + `"`, `class="bubble"`, `class="kicker"`, "<em>"} {
			if !strings.Contains(body, want) {
				t.Errorf("%s: page lacks %q", fam, want)
			}
		}
	}
	for _, v := range []string{"bolha", "gcn"} {
		if _, err := loadConfigFrom(panelView(t, map[string]string{"RASTREIA_FAMILY": v})); err != nil {
			t.Errorf("family %s: %v", v, err)
		}
	}
	if _, err := loadConfigFrom(panelView(t, map[string]string{"RASTREIA_FAMILY": "blue"})); err == nil {
		t.Error("family blue should fail")
	}
}

// The Ubuntu font (open/base/ui 0.2+) is served from the image and the CSP lets it load.
func TestFontsServed(t *testing.T) {
	ts := testServer(t)
	res, err := ts.Client().Get(ts.URL + "/assets/fonts/ubuntu-latin-400-normal.woff2")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != 200 || res.Header.Get("Content-Type") != "font/woff2" {
		t.Fatalf("font: %d %q", res.StatusCode, res.Header.Get("Content-Type"))
	}
	if !strings.Contains(res.Header.Get("Content-Security-Policy"), "font-src 'self'") {
		t.Error("CSP without font-src 'self'")
	}
}
