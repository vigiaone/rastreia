package store

import (
	"testing"
	"time"

	"gitlab.gutocarvalho.net/open/vigia/rastreia/internal/watch"
)

// The SQL that differs between SQLite and PostgreSQL, on whichever the test runs: upserts that
// keep the best value (score, KEV), the search (instr), the pending groups (json_each), the
// failed-run count and times read back.
func TestDialectSensitiveQueries(t *testing.T) {
	s, _ := open(t)
	now := time.Now().UTC().Truncate(time.Second)
	f := &watch.Finding{ID: "CVE-2026-0001", Product: "nginx", Summary: "Heap overflow in nginx", Score: 9.8, KEV: true, Published: now.AddDate(0, 0, -1)}
	if err := s.Record(&watch.RunResult{At: now, OK: true, SetLastRun: true, Critical: []*watch.Finding{f}, Marked: []*watch.Finding{f},
		Pending: []*watch.Pending{
			{ID: "CVE-2026-0002", Products: []string{"nginx", "php"}, Score: 9.1, Status: "Received", Published: now},
			{ID: "CVE-2026-0003", Products: []string{"php"}, Score: 5.0, Status: "Received", Published: now},
		}}); err != nil {
		t.Fatal(err)
	}
	// a weaker source later: score and KEV must not go down, the summary must not shrink
	weaker := *f
	weaker.Score, weaker.KEV, weaker.Summary = 7.0, false, "x"
	if err := s.Record(&watch.RunResult{At: now.Add(time.Minute), OK: false, Critical: []*watch.Finding{&weaker}}); err != nil {
		t.Fatal(err)
	}
	rows, err := s.Findings(Filter{Since: now.Add(-time.Hour), OnlyKEV: true, Query: "HEAP"})
	if err != nil || len(rows) != 1 {
		t.Fatalf("search: %+v %v", rows, err)
	}
	r := rows[0]
	if r.Score != 9.8 || !r.KEV || r.Summary != f.Summary || !r.Published.Equal(f.Published) || !r.When.Equal(now) {
		t.Fatalf("merged row: %+v", r)
	}
	groups, err := s.PendingGroups("", 5)
	if err != nil || len(groups) != 2 {
		t.Fatalf("groups: %+v %v", groups, err)
	}
	for _, g := range groups {
		want := map[string][2]int{"nginx": {1, 1}, "php": {2, 1}}[g.Product]
		if g.Total != want[0] || g.High != want[1] {
			t.Fatalf("group %s: total %d high %d", g.Product, g.Total, g.High)
		}
	}
	if list, total, err := s.PendingCVEs("php", "", 10, 0); err != nil || total != 2 || len(list) != 2 {
		t.Fatalf("pending for php: %d %v", total, err)
	}
	d, err := s.DayReport(now.Add(-time.Hour), now.Add(time.Hour))
	if err != nil || d.Runs != 2 || d.Failed != 1 || d.Alerts != 1 {
		t.Fatalf("day report: %+v %v", d, err)
	}
	if last, err := s.LastRun(); err != nil || !last.Equal(now) {
		t.Fatalf("last run: %v %v", last, err)
	}
}
