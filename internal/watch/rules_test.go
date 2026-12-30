package watch

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const glibcCNA = "3ff69d7a-14f2-4f67-a097-88dee7810d18"

// ruleCVE is a CVE as NVD answers it; cpe "" = not analysed yet.
func ruleCVE(id, source, status, desc, cpe string, score float64) map[string]any {
	sev := "HIGH"
	if score >= 9 {
		sev = "CRITICAL"
	}
	c := map[string]any{"id": id, "sourceIdentifier": source, "vulnStatus": status,
		"published":    time.Now().UTC().AddDate(0, 0, -20).Format("2006-01-02T15:04:05.000"),
		"descriptions": []any{map[string]any{"lang": "en", "value": desc}},
		"metrics":      map[string]any{"cvssMetricV31": []any{map[string]any{"cvssData": map[string]any{"baseScore": score, "baseSeverity": sev}}}}}
	if cpe != "" {
		c["configurations"] = []any{map[string]any{"nodes": []any{map[string]any{"cpeMatch": []any{map[string]any{"vulnerable": true, "criteria": cpe + ":1:*:*:*:*:*:*:*"}}}}}}
	}
	return map[string]any{"cve": c}
}

// fakeNVD answers by the search used and keeps each query.
func fakeNVD(t *testing.T, answer map[string][]map[string]any) (*Config, *[]string, *[]string) {
	t.Helper()
	sleep = func(time.Duration) {}
	var queries, posts []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/statuses" {
			_ = r.ParseForm()
			b := new(bytes.Buffer)
			_, _ = b.ReadFrom(r.Body)
			posts = append(posts, b.String()+r.Form.Encode())
			_, _ = w.Write([]byte(`{}`))
			return
		}
		q := r.URL.Query()
		queries = append(queries, r.URL.RawQuery)
		var vs []map[string]any
		for _, k := range []string{"virtualMatchString", "keywordSearch", "sourceIdentifier"} {
			if q.Get(k) != "" {
				vs = answer[k+"="+q.Get(k)]
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"resultsPerPage": len(vs), "totalResults": len(vs), "vulnerabilities": vs})
	}))
	t.Cleanup(srv.Close)
	t.Setenv("TEST_MASTO_TOKEN", "t")
	return &Config{FirstRunDays: 30, Sources: map[string]Table{"nvd": {"url": srv.URL + "/nvd"}},
		Enrich:    map[string]Table{"debian": {"enabled": false}},
		Notifiers: map[string]Table{"mastodon": {"instance": srv.URL, "token_env": "TEST_MASTO_TOKEN"}}}, &queries, &posts
}

// The case that started it: a 7.8 of glibc's own CNA, not analysed by NVD. The rule's first run
// records it in silence; the next one after that alerts, as high, never as critical.
func TestAlertRule(t *testing.T) {
	src := "sourceIdentifier=" + glibcCNA
	answer := map[string][]map[string]any{src: {
		ruleCVE("CVE-2026-1", glibcCNA, "Awaiting Analysis", "The GNU C Library", "", 7.8),
		ruleCVE("CVE-2026-2", glibcCNA, "Awaiting Analysis", "The GNU C Library", "", 9.8),
		ruleCVE("CVE-2026-3", glibcCNA, "Awaiting Analysis", "The GNU C Library", "", 6.9),
		ruleCVE("CVE-2026-4", "someone@else.example", "Awaiting Analysis", "uses glibc", "", 9.9),
		ruleCVE("CVE-2026-5", glibcCNA, "Rejected", "The GNU C Library", "", 8),
	}}
	cfg, queries, posts := fakeNVD(t, answer)
	cfg.Products = []*Product{mustProduct(t, &Product{Name: "glibc", CPEs: []string{"cpe:2.3:a:gnu:glibc"},
		CNA: []string{glibcCNA}, MinScore: 7, BeforeAnalysis: true})}
	st := &memState{seen: map[string]Seen{}, last: time.Now().UTC().Add(-6 * time.Hour)}
	var out, log bytes.Buffer
	if code := Check(cfg, st, Options{}, &out, &log); code != 0 {
		t.Fatalf("code %d: %s", code, log.String())
	}
	r := st.runs[0]
	if len(*posts) != 0 || len(r.Critical) != 2 || r.Criticals() != 1 || len(r.Marked) != 2 || r.Marked[0].Reason != "init" {
		t.Fatalf("first run: posts=%d critical=%d marked=%v\n%s", len(*posts), len(r.Critical), r.Marked, out.String())
	}
	if len(st.rules) != 1 {
		t.Fatalf("the rule's first run is over: %v", st.rules)
	}
	for _, q := range *queries {
		if strings.Contains(q, "cvssV3Severity") {
			t.Fatalf("min_score 7 must not ask NVD for CRITICAL only: %s", q)
		}
	}
	first := time.Now().UTC().AddDate(0, 0, -90).Format("2006-01-02")
	if !strings.Contains((*queries)[0], "lastModStartDate="+first) {
		t.Fatalf("the first run reads max_age_days back: %s", (*queries)[0])
	}

	answer[src] = append(answer[src], ruleCVE("CVE-2026-6", glibcCNA, "Deferred", "The GNU C Library", "", 7.4))
	Check(cfg, st, Options{}, &out, &log)
	if len(*posts) != 1 || !strings.Contains((*posts)[0], "CVE-2026-6") || !strings.Contains((*posts)[0], "high-severity") ||
		strings.Contains((*posts)[0], "critical") {
		t.Fatalf("second run alerts the new one, as high: %v", *posts)
	}
	Check(cfg, st, Options{}, &out, &log)
	if len(*posts) != 1 {
		t.Fatalf("sent once: %d", len(*posts))
	}

	// recorded in silence as high, then rated 9.8 by its publisher, still not analysed: alerts
	answer[src][0] = ruleCVE("CVE-2026-1", glibcCNA, "Awaiting Analysis", "The GNU C Library", "", 9.8)
	Check(cfg, st, Options{}, &out, &log)
	Check(cfg, st, Options{}, &out, &log)
	if len(*posts) != 2 || !strings.Contains((*posts)[1], "CVE-2026-1") || !strings.Contains((*posts)[1], "critical") {
		t.Fatalf("a silent high that gets worse alerts, once: %v", *posts)
	}

	// recorded in silence as critical before the analysis: NVD's analysis still alerts
	answer["virtualMatchString=cpe:2.3:a:gnu:glibc"] = []map[string]any{
		ruleCVE("CVE-2026-2", glibcCNA, "Analyzed", "The GNU C Library", "cpe:2.3:a:gnu:glibc", 9.8)}
	Check(cfg, st, Options{}, &out, &log)
	Check(cfg, st, Options{}, &out, &log)
	if len(*posts) != 3 || !strings.Contains((*posts)[2], "CVE-2026-2") {
		t.Fatalf("a silent critical alerts once analysed, once: %v", *posts)
	}

	// now analysed, and worse: sent again as critical
	answer[src] = nil
	answer["virtualMatchString=cpe:2.3:a:gnu:glibc"] = []map[string]any{
		ruleCVE("CVE-2026-6", glibcCNA, "Analyzed", "The GNU C Library", "cpe:2.3:a:gnu:glibc", 9.1)}
	Check(cfg, st, Options{}, &out, &log)
	if len(*posts) != 4 || !strings.Contains((*posts)[3], "critical") {
		t.Fatalf("got worse: %v", *posts)
	}
}

// What the usual searches find critical is sent even on a rule's first run, and a failed source
// keeps the first run open.
func TestAlertRuleFirstRunKeepsCritical(t *testing.T) {
	cpe := "cpe:2.3:o:linux:linux_kernel"
	cfg, _, posts := fakeNVD(t, map[string][]map[string]any{"virtualMatchString=" + cpe: {
		ruleCVE("CVE-2026-1", "k", "Analyzed", "x", cpe, 9.8), ruleCVE("CVE-2026-2", "k", "Analyzed", "x", cpe, 7.1)}})
	cfg.Products = []*Product{mustProduct(t, &Product{Name: "Linux kernel", CPEs: []string{cpe}, MinScore: 7})}
	st := &memState{seen: map[string]Seen{}, last: time.Now().UTC().Add(-6 * time.Hour)}
	var out, log bytes.Buffer
	Check(cfg, st, Options{}, &out, &log)
	if len(*posts) != 1 || !strings.Contains((*posts)[0], "CVE-2026-1") || len(st.runs[0].Marked) != 2 {
		t.Fatalf("posts=%v marked=%d", *posts, len(st.runs[0].Marked))
	}

	bad := &memState{seen: map[string]Seen{}, last: time.Now().UTC()}
	cfg.Sources["nvd"]["url"] = "http://127.0.0.1:1/"
	Check(cfg, bad, Options{}, &out, &log)
	if bad.rules != nil {
		t.Fatal("NVD did not answer: the first run is not over")
	}
}

// Another source being down must not keep a rule in its silent first run.
func TestAlertRuleSettlesWithoutOtherSources(t *testing.T) {
	cfg, _, _ := fakeNVD(t, nil)
	oldKEV := kevFeed
	kevFeed = "http://127.0.0.1:1/"
	defer func() { kevFeed = oldKEV }()
	cfg.Sources["kev"] = Table{}
	cfg.Products = []*Product{mustProduct(t, &Product{Name: "glibc", CPEs: []string{"cpe:2.3:a:gnu:glibc"}, MinScore: 7})}
	st := &memState{seen: map[string]Seen{}, last: time.Now().UTC()}
	var out, log bytes.Buffer
	Check(cfg, st, Options{}, &out, &log)
	if st.runs[0].SetLastRun || st.rules["glibc"] != "7.0" {
		t.Fatalf("rules %v", st.rules)
	}
}

// Exploited in the wild is never recorded in silence.
func TestAlertRuleNeverSilencesKEV(t *testing.T) {
	p := mustProduct(t, &Product{Name: "glibc", MinScore: 7, BeforeAnalysis: true})
	by, first := map[string]*Product{"glibc": p}, []*Product{p}
	f := &Finding{ID: "x", Score: 7.8, Min: 7, Early: true, Matched: set("glibc")}
	if !firstOfRule(f, by, first) {
		t.Fatal("a high one is part of the backlog")
	}
	f.KEV = true
	if firstOfRule(f, by, first) {
		t.Fatal("KEV must alert")
	}
}

// Without cna the name decides, for CVEs still waiting for analysis only.
func TestBeforeAnalysisByName(t *testing.T) {
	cfg, _, _ := fakeNVD(t, map[string][]map[string]any{"keywordSearch=OpenSSH": {
		ruleCVE("CVE-2026-1", "cve@mitre.org", "Received", "sshd in OpenSSH before 10.7 allows", "", 8.2),
		ruleCVE("CVE-2026-2", "secure@example.com", "Received", "Double free in OpenSSH for Windows", "", 9.8),
		ruleCVE("CVE-2026-3", "x", "Deferred", "OpenSSH in some client", "", 8.9),
		ruleCVE("CVE-2026-4", "x", "Analyzed", "OpenSSH elsewhere", "cpe:2.3:a:other:thing", 9.9)}})
	p := mustProduct(t, &Product{Name: "OpenSSH", MinScore: 7, BeforeAnalysis: true, Exclude: []string{"OpenSSH for Windows"}})
	got, err := fetchNVD([]*Product{p}, time.Now().UTC().AddDate(0, 0, -30), cfg.Source("nvd"))
	if err != nil || len(got) != 1 || got[0].ID != "CVE-2026-1" || !strings.Contains(Label(got[0]), "not analysed by NVD yet") {
		t.Fatalf("%v %v", err, got)
	}
}

func TestMinScoreRange(t *testing.T) {
	for _, v := range []float64{-1, 0.5, 9.1} {
		if err := (&Product{Name: "x", MinScore: v}).compile(); err == nil {
			t.Errorf("min_score %g must be refused", v)
		}
	}
	for v, want := range map[float64]string{0: "", 9: "", 7: "7.0"} {
		if got := (&Product{Name: "x", MinScore: v}).rule(); got != want {
			t.Errorf("rule(%g) = %q", v, got)
		}
	}
	f := &Finding{Severity: "high", Min: 7}
	if !f.Alerts() || f.Critical() || (&Finding{Severity: "high"}).Alerts() || (&Finding{Score: 8.9}).Alerts() {
		t.Error("high alerts only for a product that asks for it")
	}
}

func TestCounts(t *testing.T) {
	c, h := &Finding{Score: 9}, &Finding{Score: 7, Min: 7}
	for want, fs := range map[string][]*Finding{"1 critical vulnerability": {c}, "1 high vulnerability": {h},
		"1 critical, 2 high vulnerabilities": {c, h, h}} {
		if got := vulnerabilities(fs); got != want {
			t.Errorf("%q, want %q", got, want)
		}
	}
	if tag([]*Finding{h}) != "warning" || tag([]*Finding{h, c}) != "rotating_light" {
		t.Error("the siren is for critical ones")
	}
}
