package store

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"gitlab.gutocarvalho.net/open/gcn/cve-watch/internal/watch"
)

func open(t *testing.T) (*Store, string) {
	t.Helper()
	dir := t.TempDir()
	s, err := Open(filepath.Join(dir, "t.db"), false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s, dir
}

// The Python state.json is imported once: sent ids stay sent, and the run log counts.
func TestImportPythonState(t *testing.T) {
	s, dir := open(t)
	p := filepath.Join(dir, "state.json")
	os.WriteFile(p, []byte(`{"last_run":"2026-11-10T09:17:01+00:00",
	 "seen":{"CVE-2026-1":{"kev":true,"critical":true,"score":7.8,"product":"Linux kernel","at":"2026-11-09T15:17:03+00:00"},
	         "GHSA-x":{"kev":false,"critical":true,"score":null,"at":"2026-10-20T03:17:00+00:00"}},
	 "runs":[{"at":"2026-11-09T15:17:03+00:00","ok":true},{"at":"2026-11-09T21:17:03+00:00","ok":false}]}`), 0o600)
	n, err := s.ImportPythonState(p)
	if err != nil || n != 2 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	if n, _ := s.ImportPythonState(p); n != 0 {
		t.Fatal("imported twice")
	}
	seen, _ := s.Seen()
	if !seen["CVE-2026-1"].KEV || !seen["GHSA-x"].Critical {
		t.Fatalf("%+v", seen)
	}
	last, _ := s.LastRun()
	if last.Format(time.RFC3339) != "2026-11-10T09:17:01Z" {
		t.Fatal(last)
	}
	day := time.Date(2026, 11, 9, 0, 0, 0, 0, time.UTC)
	r, _ := s.DayReport(day, day.AddDate(0, 0, 1))
	if r.Alerts != 1 || r.Runs != 2 || r.Failed != 1 {
		t.Fatalf("%+v", r)
	}
	rows, _ := s.Findings(Filter{Since: day.AddDate(0, -1, 0)})
	if len(rows) != 2 || !rows[0].Imported {
		t.Fatalf("%+v", rows)
	}
}

func TestMissingStateIsFine(t *testing.T) {
	s, dir := open(t)
	if n, err := s.ImportPythonState(filepath.Join(dir, "nope.json")); n != 0 || err != nil {
		t.Fatal(n, err)
	}
}

// A finding the checker saw but could not send is stored for the panel and not marked:
// the next run must still send it. A later source that knows less must not wipe details.
func TestRecordKeepsDetailsAndSentState(t *testing.T) {
	s, _ := open(t)
	t0 := time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC)
	f := &watch.Finding{ID: "CVE-1", Product: "p", Summary: "long summary here", Score: 9.8,
		Debian: []string{"trixie 1.0-1"}, Published: t0.AddDate(0, 0, -2), Reason: "new"}
	if err := s.Record(&watch.RunResult{At: t0, Critical: []*watch.Finding{f}}); err != nil {
		t.Fatal(err)
	}
	if seen, _ := s.Seen(); len(seen) != 0 {
		t.Fatal("not sent yet, must not count as seen")
	}
	less := &watch.Finding{ID: "CVE-1", Product: "p", Summary: "short", Score: 9.8, KEV: true, Reason: "new"}
	if err := s.Record(&watch.RunResult{At: t0.Add(time.Hour), Critical: []*watch.Finding{less}, Marked: []*watch.Finding{less}}); err != nil {
		t.Fatal(err)
	}
	rows, _ := s.Findings(Filter{Since: t0.AddDate(0, 0, -1)})
	r := rows[0]
	if r.Summary != "long summary here" || len(r.Debian) != 1 || !r.KEV || r.Published.IsZero() || r.Reason != "new" {
		t.Fatalf("%+v", r)
	}
	if seen, _ := s.Seen(); !seen["CVE-1"].KEV {
		t.Fatal("sent state")
	}
}

func TestReadOnlyCannotWrite(t *testing.T) {
	s, dir := open(t)
	s.Close()
	ro, err := Open(filepath.Join(dir, "t.db"), true)
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	if err := ro.Record(&watch.RunResult{At: time.Now()}); err == nil {
		t.Fatal("the web server's connection must be read-only")
	}
}
