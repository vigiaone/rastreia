package main

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gitlab.gutocarvalho.net/open/gcn/cve-watch/internal/store"
	"gitlab.gutocarvalho.net/open/gcn/cve-watch/internal/watch"
)

// testDB is a real SQLite store with a few findings, written the way the checker writes.
func testDB(t *testing.T) *store.Store {
	t.Helper()
	path := filepath.Join(t.TempDir(), "t.db")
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
