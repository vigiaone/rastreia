package store

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"gitlab.gutocarvalho.net/open/base/goweb/report"
	"gitlab.gutocarvalho.net/open/vigia/rastreia/internal/watch"
)

// queued reads the report queue: kind, key and data of each item.
func queued(t *testing.T, s *Store) map[string]report.RastreiaFinding {
	t.Helper()
	rows, err := s.db.Query(`SELECT kind, key, data FROM report_queue ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]report.RastreiaFinding{}
	for rows.Next() {
		var kind, key, data string
		if err := rows.Scan(&kind, &key, &data); err != nil {
			t.Fatal(err)
		}
		if kind != report.KindRastreiaFinding {
			t.Fatalf("kind %q", kind)
		}
		var f report.RastreiaFinding
		dec := json.NewDecoder(bytes.NewReader([]byte(data)))
		dec.DisallowUnknownFields() // what the platform does
		if err := dec.Decode(&f); err != nil {
			t.Fatalf("%s: %v", key, err)
		}
		out[key] = f
	}
	return out
}

// Record queues each critical finding as stored (merged), in its transaction, only when
// reporting is on; ReportAll queues every finding.
func TestRecordQueuesFindings(t *testing.T) {
	s, _ := open(t)
	now := time.Now().UTC().Truncate(time.Second)
	f := &watch.Finding{ID: "CVE-2026-0001", Product: "nginx", Summary: "Heap overflow in nginx", Score: 9.8, KEV: true,
		Published: now.AddDate(0, 0, -1), URLs: []string{"https://nvd.nist.gov/vuln/detail/CVE-2026-0001"},
		Sources: map[string]bool{"nvd": true, "kev": true}, Fixed: []string{"1.29.1"}}
	if err := s.Record(&watch.RunResult{At: now, OK: true, Critical: []*watch.Finding{f}}); err != nil {
		t.Fatal(err)
	}
	if q := queued(t, s); len(q) != 0 {
		t.Fatalf("queued with reporting off: %v", q)
	}
	kicks := 0
	s.EnableReporting(func() { kicks++ })
	weaker := *f
	weaker.Score, weaker.KEV, weaker.Summary = 7.0, false, "x"
	if err := s.Record(&watch.RunResult{At: now.Add(time.Minute), OK: true, Critical: []*watch.Finding{&weaker}}); err != nil {
		t.Fatal(err)
	}
	q := queued(t, s)
	got, ok := q["CVE-2026-0001"]
	if !ok || kicks != 1 {
		t.Fatalf("not queued (kicks %d): %v", kicks, q)
	}
	// the stored row, not the weaker run's view of it
	if got.Score != 9.8 || !got.KEV || got.Summary != f.Summary || got.Product != "nginx" || !got.Published.Equal(f.Published) ||
		!got.LastSeen.Equal(now.Add(time.Minute)) || !got.FirstSeen.Equal(now) || len(got.Fixed) != 1 || len(got.Sources) != 2 {
		t.Fatalf("queued data: %+v", got)
	}
	// a run with nothing critical queues nothing and wakes nobody
	if err := s.Record(&watch.RunResult{At: now.Add(2 * time.Minute), OK: true}); err != nil {
		t.Fatal(err)
	}
	if kicks != 1 {
		t.Fatalf("kicked without news: %d", kicks)
	}
	g := &watch.Finding{ID: "GHSA-aaaa-bbbb-cccc", Product: "php", Summary: "y", Score: 9.1}
	s.reporting = false
	if err := s.Record(&watch.RunResult{At: now, OK: true, Critical: []*watch.Finding{g}}); err != nil {
		t.Fatal(err)
	}
	if _, ok := queued(t, s)["GHSA-aaaa-bbbb-cccc"]; ok {
		t.Fatal("queued with reporting off")
	}
	n, err := s.ReportAll(context.Background())
	if err != nil || n != 2 {
		t.Fatalf("report-all: %d %v", n, err)
	}
	if q := queued(t, s); len(q) != 2 {
		t.Fatalf("after report-all: %v", q)
	}
	if s.reporting {
		t.Fatal("report-all left reporting on")
	}
}

func TestCut(t *testing.T) {
	if got := cut("aé", 2); got != "a" {
		t.Fatalf("cut in a rune: %q", got)
	}
	if got := cut("abc", 5); got != "abc" {
		t.Fatalf("short: %q", got)
	}
}

// A row the platform could not take never fails the run (Record comes after the alerts: a
// rolled back run would alert again); one past the platform's limits is cut to fit.
func TestQueueSkipsAndFits(t *testing.T) {
	s, _ := open(t)
	s.EnableReporting(nil)
	now := time.Now().UTC().Truncate(time.Second)
	long := &watch.Finding{ID: "CVE-2026-0009", Product: strings.Repeat("p", 300), Summary: strings.Repeat("é", 3000), Score: 9.9,
		URLs: append([]string{"javascript:alert(1)"}, make([]string, 30)...), Fixed: make([]string, 80)}
	for i := range long.URLs[1:] {
		long.URLs[i+1] = "https://example.org/" + strings.Repeat("x", i)
	}
	for i := range long.Fixed {
		long.Fixed[i] = "1." + strings.Repeat("9", i%120+1)
	}
	if err := s.Record(&watch.RunResult{At: now, OK: true, Critical: []*watch.Finding{long}}); err != nil {
		t.Fatal(err)
	}
	got := queued(t, s)["CVE-2026-0009"]
	if len(got.Product) != 200 || len(got.Summary) > 4000 || len(got.URLs) != 20 || strings.HasPrefix(got.URLs[0], "javascript") ||
		len(got.Fixed) != 50 {
		t.Fatalf("not cut to the platform's limits: product %d summary %d urls %d fixed %d", len(got.Product), len(got.Summary), len(got.URLs), len(got.Fixed))
	}
	for _, v := range got.Fixed {
		if len(v) > 100 {
			t.Fatalf("fixed %d bytes", len(v))
		}
	}
	// a damaged row (bad JSON) and an odd id: skipped, the run is recorded
	odd := &watch.Finding{ID: "CVE-2026-0010", Product: "php", Score: 9.1}
	weird := &watch.Finding{ID: "bad id\twith tab", Product: "php", Score: 9.1}
	if err := s.Record(&watch.RunResult{At: now, OK: true, Critical: []*watch.Finding{odd}}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`UPDATE findings SET urls = 'not json' WHERE id = ?`, "CVE-2026-0010"); err != nil {
		t.Fatal(err)
	}
	later := now.Add(time.Hour)
	if err := s.Record(&watch.RunResult{At: later, OK: true, SetLastRun: true, Critical: []*watch.Finding{odd, weird}}); err != nil {
		t.Fatalf("a bad row failed the run: %v", err)
	}
	if last, err := s.LastCheck(); err != nil || !last.At.Equal(later) {
		t.Fatalf("run not recorded: %v %v", last, err)
	}
	if n, err := s.ReportAll(context.Background()); err != nil || n != 3 {
		t.Fatalf("report-all with a bad row: %d %v", n, err)
	}
}
