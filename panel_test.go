package main

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"gitlab.gutocarvalho.net/open/vigia/rastreia/internal/store"
	"gitlab.gutocarvalho.net/open/vigia/rastreia/internal/store/storetest"
	"gitlab.gutocarvalho.net/open/vigia/rastreia/internal/watch"
)

// testDB is a real SQLite store with a few findings, written the way the checker writes.
func testDB(t *testing.T) *store.Store {
	t.Helper()
	path := storetest.Target(t)
	w, err := store.Open(path, false)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	mk := func(id, product, summary string, score float64, kev bool, ago int) *watch.Finding {
		return &watch.Finding{ID: id, Product: product, Summary: summary, Score: score, KEV: kev,
			Published: now.AddDate(0, 0, -ago), URLs: []string{"https://nvd.nist.gov/vuln/detail/" + id},
			Sources: map[string]bool{"nvd": true}, Reason: "new"}
	}
	recent := []*watch.Finding{
		mk("CVE-2026-0001", "Rancher", "proxy leaks secrets", 9.1, false, 0),
		mk("CVE-2026-0002", "Linux kernel", `<script>alert(1)</script> netfilter`, 7.8, true, 0),
	}
	recent[1].Debian = []string{"trixie not yet"}
	products := []*watch.Product{{Name: "Rancher"}, {Name: "Linux kernel"}, {Name: "NetBox"}}
	if err := w.Record(&watch.RunResult{At: now, Critical: recent, Marked: recent, SetLastRun: true, OK: true,
		Sources: []string{"nvd", "kev", "ghsa"}, Products: products}); err != nil {
		t.Fatal(err)
	}
	old := []*watch.Finding{mk("CVE-2025-0003", "Rancher", "old one", 9.8, false, 200)}
	if err := w.Record(&watch.RunResult{At: now.AddDate(0, 0, -100), Critical: old, Marked: old, OK: false,
		Errors: []string{"nvd: HTTP 503 from https://services.nvd.nist.gov"}, Sources: []string{"nvd"}}); err != nil {
		t.Fatal(err)
	}
	// the server writes web products, so it gets the read-write store (as in production)
	t.Cleanup(func() { w.Close() })
	return w
}

func TestPanelPeriodsAndFilters(t *testing.T) {
	ts := testServer(t)
	_, body := get(t, ts.URL+"/")
	for _, want := range []string{"CVE-2026-0001", "CVE-2026-0002", `class="val">2</div>`, "2 / 3", "NetBox", `href="/?days=365"`} {
		if !strings.Contains(body, want) {
			t.Errorf("30 days: missing %q", want)
		}
	}
	if strings.Contains(body, "CVE-2025-0003") {
		t.Error("a 100-day-old finding is outside 30 days")
	}
	if _, body = get(t, ts.URL+"/?days=182"); !strings.Contains(body, "CVE-2025-0003") {
		t.Error("6 months must include it")
	}
	if _, body = get(t, ts.URL+"/?product=Rancher"); strings.Contains(body, "CVE-2026-0002") || !strings.Contains(body, "CVE-2026-0001") {
		t.Error("product filter")
	}
	if _, body = get(t, ts.URL+"/?kev=1"); strings.Contains(body, "CVE-2026-0001") || !strings.Contains(body, "CVE-2026-0002") {
		t.Error("KEV filter")
	}
	if _, body = get(t, ts.URL+"/?open=1"); strings.Contains(body, "CVE-2026-0001") || !strings.Contains(body, "CVE-2026-0002") {
		t.Error("no-fix filter (Debian not yet)")
	}
	if _, body = get(t, ts.URL+"/?q=netfilter"); strings.Contains(body, "CVE-2026-0001") || !strings.Contains(body, "CVE-2026-0002") {
		t.Error("search")
	}
	if _, body = get(t, ts.URL+"/?days=999"); !strings.Contains(body, `href="/" aria-current="page"`) {
		t.Error("an unknown period falls back to 30 days")
	}
}

// Text from the sources is data: it must come out escaped.
func TestPanelEscapesSourceText(t *testing.T) {
	ts := testServer(t)
	_, body := get(t, ts.URL+"/")
	if strings.Contains(body, "<script>alert(1)") || !strings.Contains(body, "&lt;script&gt;") {
		t.Fatal("summary not escaped")
	}
}

func TestProductsPage(t *testing.T) {
	ts := testServer(t)
	res, body := get(t, ts.URL+"/products")
	if res.StatusCode != 200 || !strings.Contains(body, "NetBox") || !strings.Contains(body, "product=Linux&#43;kernel") && !strings.Contains(body, "product=Linux+kernel") {
		t.Fatalf("%d %s", res.StatusCode, body)
	}
}

func TestHealthCountsFailures(t *testing.T) {
	h := health([]store.Run{{Sources: []string{"nvd", "kev"}, Errors: []string{"nvd: down", "notify mastodon: 422"}}, {Sources: []string{"nvd", "kev"}}})
	got := map[string]sourceHealth{}
	for _, x := range h {
		got[x.Name] = x
	}
	if got["nvd"].Runs != 2 || got["nvd"].Failed != 1 || got["kev"].Failed != 0 || got["notify mastodon"].Failed != 1 {
		t.Fatalf("%+v", h)
	}
	if _, ok := got["ghsa"]; ok {
		t.Fatal("a source that never ran is not shown")
	}
}

// The "not analysed by NVD yet" block: grouped by product, each one's 10 highest with a
// "see all" link; the product filter shows all of one product, 25 a page. Escaped.
func TestPanelPendingBlock(t *testing.T) {
	ts := testServer(t)
	now := time.Now().UTC()
	var list []*watch.Pending
	for i := 1; i <= 30; i++ {
		p := &watch.Pending{ID: fmt.Sprintf("CVE-2026-9%04d", i), Products: []string{"nginx"}, Summary: "flaw",
			Score: float64(i%10) + 0.2, Status: "Received", Published: now}
		if i == 30 {
			p.Products, p.Summary, p.Status = []string{"Rancher"}, `<script>alert(1)</script>`, "Awaiting Analysis"
		}
		list = append(list, p)
	}
	if err := lastDB.Record(&watch.RunResult{At: now, PendingAt: now, Pending: list}); err != nil {
		t.Fatal(err)
	}
	count := func(body string) int { return strings.Count(body, "nvd.nist.gov/vuln/detail/CVE-2026-9") }
	_, body := get(t, ts.URL+"/")
	for _, want := range []string{`id="pending"`, `<span class="pname">nginx</span><span class="n">29</span>`, `href="https://nvd.nist.gov/vuln/detail/CVE-2026-90009"`,
		`href="/?product=nginx#pending"`, "9.2", `<span class="pname">Rancher</span>`, "<details>"} {
		if !strings.Contains(body, want) {
			t.Errorf("groups: missing %q", want)
		}
	}
	if count(body) != 11 || strings.Contains(body, "<script>alert(1)") || strings.Contains(body, `class="pager"`) {
		t.Errorf("groups: 10 of nginx + 1 of Rancher, escaped, no pager (got %d)", count(body))
	}
	if strings.Contains(body, "<details open>") {
		t.Error("without a product filter every group starts closed")
	}
	if strings.Index(body, `"pname">nginx`) > strings.Index(body, `"pname">Rancher`) {
		t.Error("nginx (9.2) before Rancher (0.2)")
	}
	_, body = get(t, ts.URL+"/?product=nginx")
	if count(body) != 25 || !strings.Contains(body, `href="/?page=2&amp;product=nginx#pending"`) || !strings.Contains(body, "<details open>") {
		t.Errorf("one product, page 1: %d", count(body))
	}
	if _, body = get(t, ts.URL+"/?product=nginx&page=2"); count(body) != 4 || !strings.Contains(body, `href="/?product=nginx#pending"`) {
		t.Errorf("one product, page 2: the last 4 and a link back (%d)", count(body))
	}
	if _, body = get(t, ts.URL+"/?product=nginx&page=999"); count(body) != 4 {
		t.Error("a page past the end shows the last one")
	}
}
