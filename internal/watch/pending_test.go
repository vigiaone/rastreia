package watch

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// nvdItem is one CVE as NVD's API returns it: status, score, CPE (when analysed).
func nvdItem(id, status, desc string, v4, v31 float64, cpe string) string {
	conf := `[]`
	if cpe != "" {
		conf = `[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"` + cpe + `:1.0:*:*:*:*:*:*:*"}]}]}]`
	}
	pub := time.Now().UTC().Add(-24 * time.Hour).Format("2006-01-02T15:04:05.000")
	return fmt.Sprintf(`{"cve":{"id":%q,"vulnStatus":%q,"published":%q,"lastModified":%q,
 "descriptions":[{"lang":"en","value":%q}],
 "metrics":{"cvssMetricV40":[{"cvssData":{"baseScore":%v,"baseSeverity":"CRITICAL"},"type":"Secondary"}],
            "cvssMetricV31":[{"cvssData":{"baseScore":%v,"baseSeverity":"HIGH"},"type":"Secondary"}]},
 "configurations":%s}}`, id, status, pub, pub, desc, v4, v31, conf)
}

// The 18/11/2026 nginx case: F5 published HTTP/2 and HTTP/3 CVEs rated 9.2 (CVSS v4),
// NVD had not analysed them, so neither the CPE search nor the severity filter returned
// them. They must reach the panel's list, and never a notifier.
func TestPendingListedNeverSent(t *testing.T) {
	sleep = func(time.Duration) {}
	posts, global := 0, 0
	globalFails := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		switch {
		case r.URL.Path == "/api/v1/statuses":
			posts++
			w.Write([]byte(`{}`))
		case r.URL.Path == "/nvd" && q.Get("virtualMatchString") == "" && q.Get("keywordSearch") == "" && q.Get("cveId") == "":
			global++
			if globalFails {
				http.Error(w, "bad request", 400)
				return
			}
			items := []string{
				nvdItem("CVE-2026-123007", "Received", "This issue affects NGINX Plus or NGINX Open Source configurations that use HTTP/2.", 9.2, 8.1, ""),
				nvdItem("CVE-2026-120967", "Awaiting Analysis", "When NGINX Open Source is configured with ssl_verify_client on, a remote attacker...", 6.3, 4.8, ""),
				nvdItem("CVE-2023-54419", "Received", "nginxWebUI 3.0.0 before 3.5.8 contains an authentication bypass", 9.3, 9.8, ""),
				nvdItem("CVE-2026-1111", "Deferred", "An old nginx module issue", 5.0, 5.0, ""),
				nvdItem("CVE-2026-2222", "Analyzed", "nginx resolver flaw", 9.8, 9.8, "cpe:2.3:a:f5:nginx"),
				nvdItem("CVE-2026-3333", "Rejected", "nginx rejected", 0, 0, ""),
				nvdItem("NOT-A-CVE", "Received", "nginx something", 1, 1, ""),
			}
			fmt.Fprintf(w, `{"resultsPerPage":%d,"totalResults":%d,"vulnerabilities":[%s]}`, len(items), len(items), strings.Join(items, ","))
		default: // the alert searches (CPE + CRITICAL) see none of them, as in production
			w.Write([]byte(`{"resultsPerPage":0,"totalResults":0,"vulnerabilities":[]}`))
		}
	}))
	defer srv.Close()
	t.Setenv("TEST_MASTO_TOKEN", "t")
	cfg := &Config{FirstRunDays: 30, Sources: map[string]Table{"nvd": {"url": srv.URL + "/nvd"}},
		Enrich:    map[string]Table{"debian": {"enabled": false}},
		Notifiers: map[string]Table{"mastodon": {"instance": srv.URL, "token_env": "TEST_MASTO_TOKEN"}},
		Products:  []*Product{mustProduct(t, &Product{Name: "nginx", CPEs: []string{"cpe:2.3:a:f5:nginx"}})}}
	st := &memState{seen: map[string]Seen{}}
	var out, log bytes.Buffer
	if code := Check(cfg, st, Options{}, &out, &log); code != 0 {
		t.Fatalf("code %d: %s", code, log.String())
	}
	r := st.runs[0]
	var ids []string
	for _, p := range r.Pending {
		ids = append(ids, p.ID)
	}
	if strings.Join(ids, ",") != "CVE-2026-123007,CVE-2026-120967" {
		t.Fatalf("pending: %v (nginxWebUI, Deferred, Analyzed, Rejected and a bad id stay out)", ids)
	}
	if p := r.Pending[0]; p.Score != 9.2 || p.Status != "Received" || p.Products[0] != "nginx" || p.Published.IsZero() {
		t.Fatalf("details: %+v", p)
	}
	var rev []string
	for _, v := range r.Reviewed {
		rev = append(rev, v.ID)
	}
	if strings.Join(rev, ",") != "CVE-2026-1111,CVE-2026-2222" {
		t.Fatalf("reviewed: %v", rev)
	}
	if r.PendingAt.IsZero() || posts != 0 || len(r.Marked) != 0 || len(r.Critical) != 0 {
		t.Fatalf("listed only: at=%v posts=%d marked=%d critical=%d", r.PendingAt, posts, len(r.Marked), len(r.Critical))
	}

	// a dry run shows them on the log; out stays what the Python version prints
	out.Reset()
	log.Reset()
	Check(cfg, st, Options{DryRun: true}, &out, &log)
	if strings.Contains(out.String(), "123007") || !strings.Contains(log.String(), "not analysed by NVD yet: CVE-2026-123007 9.2 Received [nginx]") {
		t.Fatalf("dry run: out %q log %q", out.String(), log.String())
	}

	// a failed read does not fail the run, nor hold the alert window
	globalFails = true
	log.Reset()
	if code := Check(cfg, st, Options{}, &out, &log); code != 0 {
		t.Fatalf("a failed read of CVEs not analysed yet must not fail the run: %s", log.String())
	}
	r = st.runs[len(st.runs)-1]
	if !r.PendingAt.IsZero() || !r.SetLastRun || !strings.Contains(log.String(), "read again next run") {
		t.Fatalf("failed read: at=%v setLastRun=%v log=%s", r.PendingAt, r.SetLastRun, log.String())
	}
}

func TestMentioned(t *testing.T) {
	p := mustProduct(t, &Product{Name: "QEMU / KVM", Keywords: []string{"virtio"}, Exclude: []string{"windows"}})
	for text, want := range map[string]bool{
		"A flaw in QEMU's block layer":    true,
		"KVM: x86: reset MMU context":     true,
		"virtio-net overflow":             true, // hyphen after the word is fine
		"qemuhelper tool":                 false,
		"KVM switch firmware for Windows": false, // exclude still applies
		"nothing here":                    false,
	} {
		if got := p.Mentioned(text); got != want {
			t.Errorf("%q: got %v", text, got)
		}
	}
	php := mustProduct(t, &Product{Name: "PHP"})
	if php.Mentioned("injection in interfaces_ppps_edit.php through a field") || php.Mentioned("remote.php/webdav") ||
		!php.Mentioned("In PHP 8.4 before 8.4.15, the SOAP extension") || !php.Mentioned("a flaw in PHP.") || !php.Mentioned("PHP-FPM status page") {
		t.Error("PHP: the language, not a file name")
	}
	goP := mustProduct(t, &Product{Name: "Go", CNA: []string{"security@golang.org"}})
	if !goP.Pending("building a malicious package that uses cgo", "security@golang.org") || !goP.Pending("x", "SECURITY@golang.org") {
		t.Error("Go: by its CNA, whatever the text says")
	}
	if goP.Pending("an attacker can go around the check", "cve@mitre.org") || !goP.Pending("a Go module proxy flaw", "") {
		t.Error("Go: short names match as written (\"go\" is not Go)")
	}
	n := mustProduct(t, &Product{Name: "nginx"})
	if n.Mentioned("nginxWebUI admin bypass") || !n.Mentioned("NGINX Open Source HTTP/2") || n.Mentioned("in ingress-nginx controller") {
		t.Error("whole words: nginx vs nginxWebUI / ingress-nginx")
	}
}

// The daily summary adds one line per product with CVEs NVD has not analysed yet, most
// first, linked to the panel filtered by the product; even on a day with alerts.
func TestSummaryPendingLines(t *testing.T) {
	d := dailyConfig(map[string]string{"panel_url": "https://cve.example/"})
	r := DayReport{Runs: 4, Pending: map[string]int{"nginx": 6, "Linux kernel": 9, "NetBox": 0}}
	s := SummaryText(r, "18/11/2026", d)
	parts := strings.Split(s, "\n\n")
	if len(parts) != 3 || !strings.Contains(parts[0], "No critical") ||
		parts[1] != "🔎 On 18/11/2026 we found 9 CVEs about Linux kernel that NVD has not analysed yet. Check on the panel whether they matter: https://cve.example/?product=Linux+kernel#pending" ||
		!strings.Contains(parts[2], "6 CVEs about nginx") || strings.Contains(s, "NetBox") {
		t.Fatalf("%q", s)
	}
	if s := SummaryText(DayReport{Alerts: 1, Runs: 1, Pending: map[string]int{"nginx": 2}}, "x", d); !strings.HasPrefix(s, "🔎") {
		t.Fatalf("a day with alerts still lists them: %q", s)
	}
	if s := SummaryText(DayReport{Alerts: 1, Runs: 1}, "x", d); s != "" {
		t.Fatal("alerts and nothing pending: no summary")
	}
	many := map[string]int{}
	for i := 0; i < pendingLines+3; i++ {
		many[fmt.Sprintf("p%02d", i)] = 1
	}
	lines := strings.Split(SummaryText(DayReport{Alerts: 1, Pending: many}, "x", d), "\n\n")
	if len(lines) != pendingLines+1 || lines[pendingLines] != "🔎 And CVEs not analysed yet about 3 more products: https://cve.example/#pending" {
		t.Fatalf("cap: %q", lines)
	}
	nolink := SummaryText(DayReport{Alerts: 1, Pending: map[string]int{"nginx": 1}}, "x", dailyConfig(nil))
	if strings.Contains(nolink, "http") || strings.HasSuffix(nolink, ":") {
		t.Fatalf("no panel_url: %q", nolink)
	}
}
