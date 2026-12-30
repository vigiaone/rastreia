package watch

// These began as the Python version's tests (tests/test_core.py, gone since 0.24.2)
// translated one to one, plus the
// cases the port needs: character counts with accents, date formats, KEV/GHSA parsing.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func mustProduct(t *testing.T, p *Product) *Product {
	t.Helper()
	if err := p.compile(); err != nil {
		t.Fatal(err)
	}
	return p
}

func f(id, product, summary string) *Finding {
	return &Finding{ID: id, Product: product, Summary: summary}
}

func TestIncludeExclude(t *testing.T) {
	p := mustProduct(t, &Product{Name: "x", Include: []string{"harvester"}, Exclude: []string{"farm"}})
	if !p.Accepts("SUSE Harvester HCI flaw") || p.Accepts("Harvester farm machine") || p.Accepts("unrelated") {
		t.Fatal("include/exclude")
	}
}

func TestBadRegexNamesProduct(t *testing.T) {
	err := (&Product{Name: "Broken", Exclude: []string{"("}}).compile()
	if err == nil || !strings.Contains(err.Error(), "Broken") {
		t.Fatalf("got %v", err)
	}
}

func TestExampleConfigLoads(t *testing.T) {
	cfg, err := LoadConfig("../../config.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Products) == 0 {
		t.Fatal("no products")
	}
	if got := cfg.EnabledSources(); strings.Join(got, ",") != "nvd,kev,ghsa" {
		t.Fatalf("sources %v", got)
	}
	if len(cfg.BuildNotifiers()) == 0 {
		t.Fatal("no notifiers")
	}
}

func TestUnknownKeyFails(t *testing.T) {
	p := filepath.Join(t.TempDir(), "c.yaml")
	os.WriteFile(p, []byte("products:\n  - name: x\n    cpe: [typo]\n"), 0o600)
	if _, err := LoadConfig(p); err == nil || !strings.Contains(err.Error(), "cpe") {
		t.Fatalf("got %v", err)
	}
}

func TestHeartbeatOptional(t *testing.T) {
	var log bytes.Buffer
	if HeartbeatURL(&Config{}, &log) != "" {
		t.Fatal("no heartbeat configured")
	}
	if HeartbeatURL(&Config{Heartbeat: Table{"url_env": "RASTREIA_TEST_UNSET_VAR"}}, &log) != "" || !strings.Contains(log.String(), "empty") {
		t.Fatal("unset env should warn and return nothing")
	}
	t.Setenv("RASTREIA_TEST_HB", "http://kuma/api/push/x")
	if HeartbeatURL(&Config{Heartbeat: Table{"url_env": "RASTREIA_TEST_HB"}}, &log) != "http://kuma/api/push/x" {
		t.Fatal("present")
	}
}

func TestDailySummaryTexts(t *testing.T) {
	d := dailyConfig(nil)
	if s := SummaryText(DayReport{Runs: 3, Failed: 0}, "2026-10-26", d); !strings.Contains(s, "No critical") {
		t.Fatal(s)
	}
	if s := SummaryText(DayReport{Alerts: 1, Runs: 1}, "2026-10-26", d); s != "" {
		t.Fatal("alerts sent: no summary")
	}
	if s := SummaryText(DayReport{Runs: 2, Failed: 1}, "2026-10-26", d); !strings.Contains(s, "1 of 2 checks failed") {
		t.Fatal(s)
	}
	if s := SummaryText(DayReport{}, "2026-10-26", d); !strings.Contains(s, "did not run") {
		t.Fatal(s)
	}
	if strftime(time.Date(2026, 10, 26, 0, 0, 0, 0, time.UTC), "%d/%m/%Y") != "26/10/2026" {
		t.Fatal("strftime")
	}
	if _, err := time.LoadLocation("America/Campo_Grande"); err != nil {
		t.Fatal("tzdata must be embedded:", err)
	}
}

func TestCritical(t *testing.T) {
	cases := []struct {
		f    *Finding
		want bool
	}{
		{&Finding{Score: 9.0}, true}, {&Finding{KEV: true}, true}, {&Finding{Severity: "critical"}, true}, {&Finding{Score: 8.9}, false},
	}
	for _, c := range cases {
		if c.f.Critical() != c.want {
			t.Fatalf("%+v", c.f)
		}
	}
}

func TestMerge(t *testing.T) {
	old := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	a := &Finding{ID: "CVE-1", Summary: "short", Score: 7.5, Fixed: []string{"1.0"}, URLs: []string{"u1"}}
	b := &Finding{ID: "CVE-1", Summary: "a longer summary", Score: 9.8, KEV: true, Fixed: []string{"1.0", "2.0"},
		URLs: []string{"u2"}, Published: old}
	a.Merge(b)
	if a.Score != 9.8 || !a.KEV || a.Summary != "a longer summary" || strings.Join(a.Fixed, ",") != "1.0,2.0" ||
		strings.Join(a.URLs, ",") != "u1,u2" || !a.Published.Equal(old) {
		t.Fatalf("%+v", a)
	}
}

func TestWhy(t *testing.T) {
	x := &Finding{ID: "CVE-1", Score: 9.5}
	if Why(x, nil) != "new" {
		t.Fatal("new")
	}
	seen := map[string]Seen{"CVE-1": {KEV: false, Critical: true}}
	if Why(x, seen) != "" {
		t.Fatal("already sent")
	}
	x.KEV = true
	if Why(x, seen) != "kev" {
		t.Fatal("kev")
	}
	if Why(&Finding{ID: "CVE-1", Score: 9.5}, map[string]Seen{"CVE-1": {}}) != "critical" {
		t.Fatal("critical")
	}
}

func TestLabel(t *testing.T) {
	if Label(&Finding{Score: 9.1}) != "CVSS 9.1" {
		t.Fatal(Label(&Finding{Score: 9.1}))
	}
	if !strings.Contains(Label(&Finding{Score: 7.8, Severity: "CRITICAL"}), "vendor rates it CRITICAL") {
		t.Fatal("vendor")
	}
	if !strings.Contains(Label(&Finding{KEV: true}), "KEV") {
		t.Fatal("kev")
	}
}

func TestFixLine(t *testing.T) {
	if FixLine(&Finding{}, 5) != "fix: unknown, check the advisory" {
		t.Fatal("unknown")
	}
	if FixLine(&Finding{Unfixed: true}, 5) != "fix: no upstream fix yet" {
		t.Fatal("unfixed")
	}
	got := FixLine(&Finding{Fixed: []string{"2.2.7"}, Debian: []string{"trixie not yet"}}, 5)
	if got != "fix: upstream 2.2.7 · debian trixie not yet" {
		t.Fatal(got)
	}
}

func TestItem(t *testing.T) {
	pub := time.Now().UTC().AddDate(0, 0, -30)
	x := &Finding{ID: "CVE-1", Product: "Rancher", Summary: strings.Repeat("x", 500), Score: 9.6, Published: pub,
		URLs: []string{"https://example.org/a"}}
	lines := strings.Split(FormatItem(x, 280, 0), "\n")
	if lines[0] != "Rancher: CVE-1 (CVSS 9.6)" || utf8.RuneCountInString(lines[1]) > 280 ||
		!strings.HasSuffix(lines[2], "30 days ago") || lines[len(lines)-1] != "https://example.org/a" {
		t.Fatal(lines)
	}
}

func TestItemFitsWithLink(t *testing.T) {
	for _, filler := range []string{"x", "ç", "ã"} { // accents: characters, not bytes
		x := &Finding{ID: "CVE-2026-46300", Product: "Linux kernel", Summary: strings.Repeat(filler, 600), Score: 7.8, KEV: true,
			Published: time.Now().UTC().AddDate(0, 0, -158), KEVAdded: time.Now().UTC(), Fixed: []string{"6.12.95"},
			URLs: []string{"https://nvd.nist.gov/vuln/detail/CVE-2026-46300"}}
		text := FormatItem(x, 500, 440)
		if utf8.RuneCountInString(text) > 440 || !strings.HasSuffix(text, "https://nvd.nist.gov/vuln/detail/CVE-2026-46300") ||
			!strings.Contains(text, "fix: upstream 6.12.95") {
			t.Fatalf("%q (%d chars)", text, utf8.RuneCountInString(text))
		}
		if utf8.RuneCountInString(text) < 400 {
			t.Fatalf("summary cut too much with %q: %d chars", filler, utf8.RuneCountInString(text))
		}
	}
}

func TestHeadline(t *testing.T) {
	n := time.Now().UTC()
	if !strings.Contains(Headline(&Finding{KEV: true, Published: n.AddDate(0, 0, -158), KEVAdded: n}), "just added to CISA KEV") {
		t.Fatal("old+kev")
	}
	if Headline(&Finding{Score: 9.8, Published: n}) != "🚨 critical vulnerability" {
		t.Fatal("new")
	}
	if !strings.Contains(Headline(&Finding{Score: 9.8, Published: n.AddDate(0, 0, -60), Updated: n}), "recently updated") {
		t.Fatal("old")
	}
	if !strings.Contains(Headline(&Finding{KEV: true, Reason: "kev"}), "update, now exploited") {
		t.Fatal("kev")
	}
	if !strings.Contains(Headline(&Finding{Score: 9.1, Reason: "critical"}), "update, now rated critical") {
		t.Fatal("critical")
	}
}

func TestMarkdown(t *testing.T) {
	n := time.Now().UTC()
	for _, filler := range []string{"x", "é"} {
		x := &Finding{ID: "CVE-1", Product: "Linux kernel", Summary: "a *b* [c](http://x) # d " + strings.Repeat(filler, 1600),
			Score: 7.8, KEV: true, Published: n.AddDate(0, 0, -158), Updated: n.AddDate(0, 0, -2), KEVAdded: n, Unfixed: true,
			URLs: []string{"https://nvd.nist.gov/vuln/detail/CVE-1"}}
		text := FormatMarkdown(x, 1180)
		checks := []bool{
			utf8.RuneCountInString(text) <= 1180,
			utf8.RuneCountInString(text) > 1100,
			strings.HasPrefix(text, "## Event\n\n🚨 old vulnerability\n\nLinux kernel · just added to CISA KEV"),
			strings.Contains(text, "## DESC\n\na"),
			strings.Contains(text, "## IDs\n\n- CVE-1\n- CVSS 7.8\n- CISA KEV (exploited in the wild)\n"),
			strings.Contains(text, "## timeline\n\n- published"),
			strings.Contains(text, "## status\n\n- no upstream fix yet"),
			strings.HasSuffix(text, "## ref\n\n- https://nvd.nist.gov/vuln/detail/CVE-1"),
			strings.Contains(text, `\*b\*`),
			!strings.Contains(text, "[c]("),
		}
		for i, ok := range checks {
			if !ok {
				t.Fatalf("check %d failed (%q):\n%s", i, filler, text)
			}
		}
	}
}

func TestUpdatedInDateLine(t *testing.T) {
	n := time.Now().UTC()
	if !strings.Contains(FormatItem(&Finding{ID: "CVE-1", Product: "p", Summary: "s", Score: 9.8, Published: n.AddDate(0, 0, -60), Updated: n}, 280, 0), "updated") {
		t.Fatal("updated missing")
	}
	if strings.Contains(FormatItem(&Finding{ID: "CVE-1", Product: "p", Summary: "s", Score: 9.8, Published: n, Updated: n}, 280, 0), "updated") {
		t.Fatal("updated shown for same day")
	}
}

func TestMentionsDefanged(t *testing.T) {
	text := FormatItem(&Finding{ID: "CVE-1", Product: "p", Summary: "ping @admin and @channel", Score: 9.9}, 280, 0)
	if strings.Contains(text, "@admin") || strings.Contains(text, "@channel") {
		t.Fatal(text)
	}
	x := &Finding{ID: "CVE-1", Product: "p", Summary: "s", Score: 9.9, Fixed: []string{"1.2 @admin"}, URLs: []string{"https://x"}}
	if strings.Contains(FormatItem(x, 280, 0), "@admin") || strings.Contains(FormatMarkdown(x, 1000), "@admin") {
		t.Fatal("fix versions not defanged")
	}
}

func TestMattermostEscape(t *testing.T) {
	if got := MMEscape("[x](http://evil)"); got != `\[x\]\(http://evil\)` {
		t.Fatal(got)
	}
	if got := MMEscape("https://nvd.nist.gov/vuln/detail/CVE-1"); got != "https://nvd.nist.gov/vuln/detail/CVE-1" {
		t.Fatal("bare link must stay clickable:", got)
	}
	if got := MMEscape("https://x)[click](https://evil"); !strings.Contains(got, `\[click\]`) {
		t.Fatal("a source line that looks like a link but carries markdown must be escaped:", got)
	}
}

func TestURLRedacted(t *testing.T) {
	if Where("https://chat.example/hooks/SECRET?x=1") != "https://chat.example" {
		t.Fatal(Where("https://chat.example/hooks/SECRET?x=1"))
	}
}

func TestNVDHelpers(t *testing.T) {
	c := nvdCVE{}
	raw := `{"configurations":[{"nodes":[{"cpeMatch":[
	 {"vulnerable":false,"criteria":"cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*"},
	 {"vulnerable":true,"criteria":"cpe:2.3:a:qemu:qemu:*:*:*:*:*:*:*:*","versionEndExcluding":"9.1.2"}]}]}],
	 "metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":9.8,"baseSeverity":"CRITICAL"}}],
	            "cvssMetricV40":[{"cvssData":{"baseScore":9.3,"baseSeverity":"CRITICAL"}}]}}`
	if err := jsonUnmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	if c.vulnerable("cpe:2.3:o:linux:linux_kernel") || !c.vulnerable("cpe:2.3:a:qemu:qemu") {
		t.Fatal("platform-only CPE must be ignored")
	}
	if got := c.fixedIn("cpe:2.3:a:qemu:qemu"); strings.Join(got, ",") != "9.1.2" {
		t.Fatal(got)
	}
	if s, sev := c.score(); s != 9.8 || sev != "CRITICAL" {
		t.Fatal(s, sev)
	}
}

func TestParseTime(t *testing.T) {
	for in, want := range map[string]string{
		"2026-10-01":                "2026-10-01T00:00:00Z", // KEV
		"2026-10-01T12:30:00Z":      "2026-10-01T12:30:00Z", // GitHub
		"2026-10-01T12:30:00.123":   "2026-10-01T12:30:00Z", // NVD, no zone = UTC
		"2026-10-01T09:30:00-03:00": "2026-10-01T12:30:00Z",
	} {
		got, err := parseTime(in)
		if err != nil || got.Truncate(time.Second).Format(time.RFC3339) != want {
			t.Fatalf("%s: %v %v", in, got, err)
		}
	}
}

// fake upstreams for KEV and GHSA
func TestKEVAndGHSA(t *testing.T) {
	sleep = func(time.Duration) {}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/kev":
			w.Write([]byte(`{"vulnerabilities":[
			 {"cveID":"CVE-2026-1","vendorProject":"Linux","product":"Kernel","vulnerabilityName":"Linux Kernel UAF","shortDescription":"bad","dateAdded":"2026-10-10"},
			 {"cveID":"CVE-2020-1","vendorProject":"Linux","product":"Kernel","vulnerabilityName":"old","shortDescription":"","dateAdded":"2020-01-01"},
			 {"cveID":"CVE-2026-2","vendorProject":"Acme","product":"Thing","vulnerabilityName":"x","shortDescription":"","dateAdded":"2026-10-10"}]}`))
		case strings.HasPrefix(r.URL.Path, "/repos/rancher/rancher/"):
			w.Write([]byte(`[
			 {"ghsa_id":"GHSA-aaaa","cve_id":"CVE-2026-9","html_url":"https://github.com/x","summary":"proxy leak","severity":"critical",
			  "updated_at":"2026-10-11T00:00:00Z","published_at":"2026-10-09T00:00:00Z","cvss_severities":{"cvss_v3":{"score":9.1}},
			  "vulnerabilities":[{"patched_versions":">= 2.12.4"},{"patched_versions":""}]},
			 {"ghsa_id":"GHSA-old","updated_at":"2020-01-01T00:00:00Z","summary":"old"}]`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	oldKEV, oldGHSA := kevFeed, ghsaAPI
	kevFeed, ghsaAPI = srv.URL+"/kev", srv.URL+"/repos/%s/security-advisories"
	defer func() { kevFeed, ghsaAPI = oldKEV, oldGHSA }()

	since := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	linux := mustProduct(t, &Product{Name: "Linux kernel", KEV: []string{"^Linux Kernel"}})
	got, err := fetchKEV([]*Product{linux}, since, Table{})
	if err != nil || len(got) != 1 || got[0].ID != "CVE-2026-1" || !got[0].KEV || got[0].KEVAdded.Day() != 10 {
		t.Fatalf("kev: %v %+v", err, got)
	}
	rancher := mustProduct(t, &Product{Name: "Rancher", GitHubRepos: []string{"rancher/rancher"}})
	got, err = fetchGHSA([]*Product{rancher}, since, Table{})
	if err != nil || len(got) != 1 {
		t.Fatalf("ghsa: %v %+v", err, got)
	}
	g := got[0]
	if g.ID != "CVE-2026-9" || !g.Aliases["GHSA-aaaa"] || g.Score != 9.1 || !g.Unfixed || strings.Join(g.Fixed, ",") != "2.12.4" {
		t.Fatalf("%+v", g)
	}
	bad := mustProduct(t, &Product{Name: "Bad", GitHubRepos: []string{"../../etc"}})
	if _, err := fetchGHSA([]*Product{bad}, since, Table{}); err == nil {
		t.Fatal("repo path must be owner/repo")
	}
}

func TestRetryThenHTTPError(t *testing.T) {
	sleep = func(time.Duration) {}
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		http.Error(w, "busy", 503)
	}))
	defer srv.Close()
	_, _, err := do(srv.URL+"/hooks/SECRET", req{})
	if calls != 3 || err == nil || strings.Contains(err.Error(), "SECRET") || !strings.Contains(err.Error(), "HTTP 503") {
		t.Fatalf("calls=%d err=%v", calls, err)
	}
}

// memState is an in-memory State for the run tests.
type memState struct {
	pend  time.Time // last read of CVEs not analysed yet
	last  time.Time
	seen  map[string]Seen
	rules map[string]string
	runs  []*RunResult
}

func (m *memState) LastRun() (time.Time, error)                 { return m.last, nil }
func (m *memState) AlertRules() (map[string]string, error)      { return m.rules, nil }
func (m *memState) PendingRun() (time.Time, error)              { return m.pend, nil }
func (m *memState) Seen() (map[string]Seen, error)              { return m.seen, nil }
func (m *memState) DayReport(a, b time.Time) (DayReport, error) { return DayReport{}, nil }
func (m *memState) Record(r *RunResult) error {
	m.runs = append(m.runs, r)
	for _, f := range r.Marked {
		silent := r.Silent || f.Reason == "init"
		m.seen[f.ID] = Seen{KEV: f.KEV, Critical: MarkCritical(f, silent), Silent: silent}
	}
	if r.Rules != nil {
		m.rules = r.Rules
	}
	if r.SetLastRun {
		m.last = r.At
	}
	return nil
}

func TestCheckSendsOnceAndRetriesWhenAllNotifiersFail(t *testing.T) {
	sleep = func(time.Duration) {}
	posts, fail := 0, true
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/kev":
			w.Write([]byte(`{"vulnerabilities":[{"cveID":"CVE-2026-1","vendorProject":"Linux","product":"Kernel","vulnerabilityName":"UAF","shortDescription":"x","dateAdded":"` +
				time.Now().UTC().Format("2006-01-02") + `"}]}`))
		case "/api/v1/statuses":
			posts++
			if fail {
				http.Error(w, "no", 422)
				return
			}
			w.Write([]byte(`{}`))
		}
	}))
	defer srv.Close()
	oldKEV := kevFeed
	kevFeed = srv.URL + "/kev"
	defer func() { kevFeed = oldKEV }()
	t.Setenv("TEST_MASTO_TOKEN", "t")
	cfg := &Config{FirstRunDays: 30, Sources: map[string]Table{"kev": {}, "nvd": {"enabled": false}},
		Enrich:    map[string]Table{"debian": {"enabled": false}},
		Notifiers: map[string]Table{"mastodon": {"instance": srv.URL, "token_env": "TEST_MASTO_TOKEN"}},
		Products:  []*Product{mustProduct(t, &Product{Name: "Linux kernel", KEV: []string{"^Linux Kernel"}})}}
	st := &memState{seen: map[string]Seen{}}
	var out, log bytes.Buffer

	if code := Check(cfg, st, Options{}, &out, &log); code != 1 || len(st.seen) != 0 {
		t.Fatalf("all notifiers failed: code %d, seen %v", code, st.seen)
	}
	if len(st.runs[0].Critical) != 1 || len(st.runs[0].Marked) != 0 {
		t.Fatal("the finding must be stored for the panel but not marked as sent")
	}
	fail = false
	if code := Check(cfg, st, Options{}, &out, &log); code != 0 || len(st.seen) != 1 {
		t.Fatalf("retry: code %d, seen %v, log %s", code, st.seen, log.String())
	}
	before := posts
	Check(cfg, st, Options{}, &out, &log)
	if posts != before {
		t.Fatal("sent twice")
	}
	if !strings.Contains(out.String(), "1 matched, 1 critical, 0 new") {
		t.Fatal(out.String())
	}
}

func jsonUnmarshal(s string, v any) error { return json.Unmarshal([]byte(s), v) }

// A product added on the web records what exists on its first run (no alert), and
// alerts like any other afterwards.
func TestWebProductFirstRunIsSilent(t *testing.T) {
	sleep = func(time.Duration) {}
	posts := 0
	today := time.Now().UTC().Format("2006-01-02")
	kev := `{"vulnerabilities":[{"cveID":"CVE-2026-1","vendorProject":"Forgejo","product":"Forgejo","vulnerabilityName":"x","shortDescription":"x","dateAdded":"` + today + `"}]}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/kev":
			w.Write([]byte(kev))
		case "/api/v1/statuses":
			posts++
			w.Write([]byte(`{}`))
		}
	}))
	defer srv.Close()
	oldKEV := kevFeed
	kevFeed = srv.URL + "/kev"
	defer func() { kevFeed = oldKEV }()
	t.Setenv("TEST_MASTO_TOKEN", "t")
	cfg := &Config{FirstRunDays: 30, Sources: map[string]Table{"kev": {}, "nvd": {"enabled": false}},
		Enrich:    map[string]Table{"debian": {"enabled": false}},
		Notifiers: map[string]Table{"mastodon": {"instance": srv.URL, "token_env": "TEST_MASTO_TOKEN"}},
		Products:  []*Product{mustProduct(t, &Product{Name: "Rancher", KEV: []string{"Rancher"}})}}
	st := &memState{seen: map[string]Seen{}}
	var out, log bytes.Buffer
	web := &Product{Name: "Forgejo", KEV: []string{"Forgejo"}, Silent: true}
	if code := Check(cfg, st, Options{Extra: []*Product{web}}, &out, &log); code != 0 {
		t.Fatalf("code %d: %s", code, log.String())
	}
	r := st.runs[0]
	if posts != 0 || len(r.Marked) != 1 || r.Marked[0].Reason != "init" || strings.Join(r.Seeded, ",") != "Forgejo" {
		t.Fatalf("first run: posts=%d marked=%v seeded=%v", posts, r.Marked, r.Seeded)
	}
	// second run: seeded now; a new CVE for it alerts
	kev = `{"vulnerabilities":[{"cveID":"CVE-2026-2","vendorProject":"Forgejo","product":"Forgejo","vulnerabilityName":"y","shortDescription":"y","dateAdded":"` + today + `"}]}`
	web.Silent = false
	Check(cfg, st, Options{Extra: []*Product{web}}, &out, &log)
	if posts != 1 {
		t.Fatalf("second run must alert once, posts=%d", posts)
	}
	// a web product with a name already in the config file is skipped
	clash := &Product{Name: "Rancher", KEV: []string{"Forgejo"}}
	Check(cfg, st, Options{Extra: []*Product{clash}}, &out, &log)
	if !strings.Contains(log.String(), `web product "Rancher" skipped`) {
		t.Fatal("name clash with the config file must be skipped")
	}
}

// A slow NVD search is reported as too slow; the searches that answered still count.
func TestPreviewPartialWhenOneSearchIsSlow(t *testing.T) {
	defer NoRetryWaits()() // the test's waits stop with its context: stub those too
	pub := time.Now().UTC().AddDate(0, 0, -3).Format("2006-01-02T15:04:05.000")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("virtualMatchString") != "" {
			time.Sleep(2 * time.Second)
		}
		w.Write([]byte(`{"resultsPerPage":1,"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2026-5","published":"` + pub +
			`","descriptions":[{"lang":"en","value":"Forgejo bug"}],"metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":9.1,"baseSeverity":"CRITICAL"}}]}}}]}`))
	}))
	defer srv.Close()
	old := nvdAPI
	nvdAPI = srv.URL
	defer func() { nvdAPI = old }()
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	pv, err := RunPreview(ctx, &Product{Name: "Forgejo", CPEs: []string{"cpe:2.3:a:forgejo:forgejo"}, Keywords: []string{"Forgejo"}}, Keys{})
	if err != nil || pv.Matched != 1 || len(pv.Critical) != 1 || len(pv.Errors) != 1 || !strings.Contains(pv.Errors[0], "too long") {
		t.Fatalf("%v %+v", err, pv)
	}
}

// A CVE that a seeded product also matches is sent even while a new web product that
// matched it too is on its first run; a broken web product fails alone and stays unseeded.
func TestWebProductsSharedFindingAndBrokenRepo(t *testing.T) {
	sleep = func(time.Duration) {}
	posts := 0
	today := time.Now().UTC().Format("2006-01-02")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/kev":
			w.Write([]byte(`{"vulnerabilities":[{"cveID":"CVE-2026-9","vendorProject":"Acme","product":"Gate","vulnerabilityName":"x","shortDescription":"x","dateAdded":"` + today + `"}]}`))
		case strings.HasPrefix(r.URL.Path, "/repos/nobody/"):
			http.NotFound(w, r)
		case strings.HasPrefix(r.URL.Path, "/repos/"):
			w.Write([]byte(`[]`))
		case r.URL.Path == "/api/v1/statuses":
			posts++
			w.Write([]byte(`{}`))
		}
	}))
	defer srv.Close()
	oldKEV, oldGHSA := kevFeed, ghsaAPI
	kevFeed, ghsaAPI = srv.URL+"/kev", srv.URL+"/repos/%s/security-advisories"
	defer func() { kevFeed, ghsaAPI = oldKEV, oldGHSA }()
	t.Setenv("TEST_MASTO_TOKEN", "t")
	cfg := &Config{FirstRunDays: 30, Sources: map[string]Table{"kev": {}, "ghsa": {}, "nvd": {"enabled": false}},
		Enrich:    map[string]Table{"debian": {"enabled": false}},
		Notifiers: map[string]Table{"mastodon": {"instance": srv.URL, "token_env": "TEST_MASTO_TOKEN"}},
		Products:  []*Product{mustProduct(t, &Product{Name: "Gate", KEV: []string{"Acme"}, GitHubRepos: []string{"acme/gate"}})}}
	st := &memState{seen: map[string]Seen{}}
	var out, log bytes.Buffer
	newWeb := &Product{Name: "Gate too", KEV: []string{"Gate"}, Silent: true}
	broken := &Product{Name: "Broken", GitHubRepos: []string{"nobody/nothing"}, Silent: true}
	Check(cfg, st, Options{Extra: []*Product{newWeb, broken}}, &out, &log)
	r := st.runs[0]
	if posts != 1 {
		t.Fatalf("the shared CVE must be sent once (a seeded product found it): posts=%d", posts)
	}
	if !strings.Contains(strings.Join(r.Errors, "|"), `web product "Broken": ghsa`) {
		t.Fatalf("the broken product's error: %v", r.Errors)
	}
	if !r.SetLastRun {
		t.Fatal("a broken web product must not stop the window from advancing")
	}
	if strings.Join(r.Seeded, ",") != "Gate too" {
		t.Fatalf("only the product whose searches answered is seeded: %v", r.Seeded)
	}
}

func TestSearchCPERanksExactName(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var items []string
		for i := 0; i < 5; i++ {
			items = append(items, `{"cpe":{"cpeName":"cpe:2.3:a:acme:forgejo_helper:`+strconv.Itoa(i)+`:*:*:*:*:*:*:*","titles":[{"title":"Helper","lang":"en"}]}}`)
		}
		items = append(items, `{"cpe":{"cpeName":"cpe:2.3:a:forgejo:forgejo:1.0:*:*:*:*:*:*:*","titles":[{"title":"Forgejo 1.0","lang":"en"}]}}`)
		w.Write([]byte(`{"products":[` + strings.Join(items, ",") + `]}`))
	}))
	defer srv.Close()
	old := nvdCPEAPI
	nvdCPEAPI = srv.URL
	defer func() { nvdCPEAPI = old }()
	hits, err := SearchCPE(context.Background(), "Forgejo", "")
	if err != nil || len(hits) != 2 || hits[0].Prefix != "cpe:2.3:a:forgejo:forgejo" || hits[0].Title != "Forgejo" || hits[1].Versions != 5 {
		t.Fatalf("%v %+v", err, hits)
	}
}

// Muted: the run records and advances, sends nothing and marks nothing; the next run
// (not muted) sends what was held.
func TestMuteHoldsThenSends(t *testing.T) {
	sleep = func(time.Duration) {}
	posts := 0
	today := time.Now().UTC().Format("2006-01-02")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/kev":
			w.Write([]byte(`{"vulnerabilities":[{"cveID":"CVE-2026-3","vendorProject":"Linux","product":"Kernel","vulnerabilityName":"x","shortDescription":"x","dateAdded":"` + today + `"}]}`))
		case "/api/v1/statuses":
			posts++
			w.Write([]byte(`{}`))
		}
	}))
	defer srv.Close()
	t.Setenv("TEST_MASTO_TOKEN", "t")
	cfg := &Config{FirstRunDays: 30, Sources: map[string]Table{"kev": {"url": srv.URL + "/kev"}, "nvd": {"enabled": false}},
		Enrich:    map[string]Table{"debian": {"enabled": false}},
		Notifiers: map[string]Table{"mastodon": {"instance": srv.URL, "token_env": "TEST_MASTO_TOKEN"}},
		Products:  []*Product{mustProduct(t, &Product{Name: "Linux kernel", KEV: []string{"^Linux Kernel"}})}}
	st := &memState{seen: map[string]Seen{}}
	var out, log bytes.Buffer
	if code := Check(cfg, st, Options{Mute: true}, &out, &log); code != 0 || posts != 0 || len(st.seen) != 0 || !st.runs[0].SetLastRun {
		t.Fatalf("muted: code %d posts %d seen %v", code, posts, st.seen)
	}
	if !strings.Contains(out.String(), "alerts held") {
		t.Error("the run says alerts were held")
	}
	Check(cfg, st, Options{}, &out, &log)
	if posts != 1 || len(st.seen) != 1 {
		t.Fatalf("after the mute: posts %d", posts)
	}
}

// A source that is down for now (5xx, timeout) does not fail the run: the heartbeat says
// up, the outage is logged and kept in the run log, and the window is re-scanned next
// time. A mistake of ours (a 404) still fails it.
func TestCheckSourceUnavailableIsNotAFailure(t *testing.T) {
	sleep = func(time.Duration) {}
	status, beats := http.StatusServiceUnavailable, []string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/kev":
			http.Error(w, "down", status)
		case "/push":
			beats = append(beats, r.URL.Query().Get("status")+" "+r.URL.Query().Get("msg"))
		}
	}))
	defer srv.Close()
	oldKEV := kevFeed
	kevFeed = srv.URL + "/kev"
	defer func() { kevFeed = oldKEV }()
	t.Setenv("TEST_PUSH_URL", srv.URL+"/push")
	cfg := &Config{FirstRunDays: 30, Sources: map[string]Table{"kev": {}, "nvd": {"enabled": false}},
		Enrich:    map[string]Table{"debian": {"enabled": false}},
		Heartbeat: Table{"url_env": "TEST_PUSH_URL"},
		Products:  []*Product{mustProduct(t, &Product{Name: "Linux kernel", KEV: []string{"^Linux Kernel"}})}}
	st := &memState{seen: map[string]Seen{}}
	var out, log bytes.Buffer

	if code := Check(cfg, st, Options{}, &out, &log); code != 0 {
		t.Fatalf("503 must not fail the run: code %d, log %s", code, log.String())
	}
	r := st.runs[0]
	if !r.OK || r.SetLastRun || len(r.Errors) != 1 || !strings.HasPrefix(r.Errors[0], "kev: HTTP 503") {
		t.Fatalf("run: ok %v, set last run %v, errors %v", r.OK, r.SetLastRun, r.Errors)
	}
	if !strings.Contains(log.String(), "source kev unavailable (re-scanned next run): HTTP 503") {
		t.Fatal(log.String())
	}
	if len(beats) != 1 || !strings.HasPrefix(beats[0], "up ok: 0 new; unavailable") {
		t.Fatalf("heartbeat: %v", beats)
	}

	status = http.StatusNotFound
	log.Reset()
	if code := Check(cfg, st, Options{}, &out, &log); code != 1 || st.runs[1].OK {
		t.Fatalf("404 is ours to fix and fails the run: code %d", code)
	}
	if !strings.Contains(log.String(), "source kev failed: HTTP 404") || !strings.HasPrefix(beats[1], "down ") {
		t.Fatalf("log %s, beats %v", log.String(), beats)
	}
}

func TestUnavailable(t *testing.T) {
	for _, c := range []struct {
		err  error
		want bool
	}{
		{&errHTTP{503, "x"}, true}, {&errHTTP{500, "x"}, true}, {&errHTTP{429, "x"}, true},
		{&errHTTP{401, "x"}, false}, {&errHTTP{404, "x"}, false},
		{&errUnreachable{"x: timeout"}, true}, {errors.New("bad JSON"), false},
	} {
		if got := Unavailable(c.err); got != c.want {
			t.Errorf("Unavailable(%v) = %v", c.err, got)
		}
	}
	// the network giving up after the retries is an outage too
	sleep = func(time.Duration) {}
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	addr := srv.URL
	srv.Close()
	if _, _, err := do(addr, req{retries: 1}); !Unavailable(err) {
		t.Fatalf("refused connection: %v", err)
	}
}

// The source answers for the file products and is down when asked for a web product:
// the run still ends well, but the window is held and the web product is not seeded.
func TestCheckWebProductUnavailableHoldsTheWindow(t *testing.T) {
	sleep = func(time.Duration) {}
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls > 1 {
			http.Error(w, "down", http.StatusBadGateway)
			return
		}
		w.Write([]byte(`{"vulnerabilities":[]}`))
	}))
	defer srv.Close()
	oldKEV := kevFeed
	kevFeed = srv.URL + "/kev"
	defer func() { kevFeed = oldKEV }()
	cfg := &Config{FirstRunDays: 30, Sources: map[string]Table{"kev": {}, "nvd": {"enabled": false}},
		Enrich:   map[string]Table{"debian": {"enabled": false}},
		Products: []*Product{mustProduct(t, &Product{Name: "Rancher", KEV: []string{"Rancher"}})}}
	st := &memState{seen: map[string]Seen{}}
	var out, log bytes.Buffer
	web := &Product{Name: "Forgejo", KEV: []string{"Forgejo"}, Silent: true}
	if code := Check(cfg, st, Options{Extra: []*Product{web}}, &out, &log); code != 0 {
		t.Fatalf("code %d: %s", code, log.String())
	}
	r := st.runs[0]
	if !r.OK || r.SetLastRun || len(r.Seeded) != 0 {
		t.Fatalf("ok %v, set last run %v, seeded %v", r.OK, r.SetLastRun, r.Seeded)
	}
	if !strings.Contains(log.String(), `web product "Forgejo": source kev unavailable (re-scanned next run)`) {
		t.Fatal(log.String())
	}
}

func TestSlackEscape(t *testing.T) {
	if got := SlackEscape("<!channel> a & <https://evil|x>"); got != "&lt;!channel&gt; a &amp; &lt;https://evil|x&gt;" {
		t.Fatal(got)
	}
}

// TestFeedLinksFiltered: a feed's links reach an alert only as plain https URLs, so a
// hostile feed cannot mention someone, label a link or add lines.
func TestFeedLinksFiltered(t *testing.T) {
	n := time.Now()
	f := &Finding{ID: "CVE-2026-1", Product: "p", Summary: "s", Score: 9.8, Published: n, Updated: n,
		URLs: []string{"https://evil.example/@everyone", "https://x.example/a b\n## injected", "javascript:alert(1)", "https://ok.example/advisory/1"}}
	for name, out := range map[string]string{"text": FormatItem(f, 280, 0), "markdown": FormatMarkdown(f, 2000)} {
		if !strings.Contains(out, "https://ok.example/advisory/1") {
			t.Errorf("%s: the good link is missing", name)
		}
		for _, bad := range []string{"@everyone", "injected", "javascript:"} {
			if strings.Contains(out, bad) {
				t.Errorf("%s: %q reached the alert", name, bad)
			}
		}
	}
}
