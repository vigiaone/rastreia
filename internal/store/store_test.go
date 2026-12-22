package store

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"gitlab.gutocarvalho.net/open/vigia/rastreia/internal/store/storetest"
	"gitlab.gutocarvalho.net/open/vigia/rastreia/internal/watch"
)

// open returns a store on the test's database (SQLite or PostgreSQL), and a scratch dir.
func open(t *testing.T) (*Store, string) {
	t.Helper()
	s, _ := openAt(t)
	return s, t.TempDir()
}

func openAt(t *testing.T) (*Store, string) {
	t.Helper()
	target := storetest.Target(t)
	s, err := Open(target, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s, target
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
	s, target := openAt(t)
	s.Close()
	ro, err := Open(target, true)
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	if err := ro.Record(&watch.RunResult{At: time.Now()}); err == nil {
		t.Fatal("the web server's connection must be read-only")
	}
}

func TestWebProductsSeedAndFileWins(t *testing.T) {
	s, _ := open(t)
	at := time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC)
	if err := s.CreateProduct(&watch.Product{Name: "Forgejo", CPEs: []string{"cpe:2.3:a:forgejo:forgejo"}}, "bolha.dev", "guto", at); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateProduct(&watch.Product{Name: "Forgejo"}, "", "guto", at); err != ErrNameTaken {
		t.Fatalf("duplicate: %v", err)
	}
	ps, _ := s.WebProducts()
	if len(ps) != 1 || !ps[0].Silent {
		t.Fatalf("new product must be silent: %+v", ps)
	}
	if err := s.Record(&watch.RunResult{At: at, Seeded: []string{"Forgejo"}}); err != nil {
		t.Fatal(err)
	}
	if ps, _ := s.WebProducts(); ps[0].Silent {
		t.Fatal("seeded after its first run")
	}
	// the config file gains a product with the same name: the file wins, the web one is gone
	if err := s.Record(&watch.RunResult{At: at, Products: []*watch.Product{{Name: "Forgejo"}}}); err != nil {
		t.Fatal(err)
	}
	if ps, _ := s.WebProducts(); len(ps) != 0 {
		t.Fatalf("file must win: %+v", ps)
	}
	if err := s.DeleteProduct("Forgejo"); err != ErrNotWeb {
		t.Fatalf("a file product is not deletable here: %v", err)
	}
}

// A database from 0.3.0 (products without the web columns) is migrated on open.
func TestMigrateOldProducts(t *testing.T) {
	if storetest.Postgres() {
		t.Skip("SQLite only: PostgreSQL databases start at rastreia-1, with every column")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "old.db")
	s, err := Open(path, false)
	if err != nil {
		t.Fatal(err)
	}
	// back to the 0.3.0 table: rebuild it with only the old columns
	for _, q := range []string{
		`CREATE TABLE p_old (name TEXT PRIMARY KEY, position INTEGER NOT NULL, origin TEXT NOT NULL DEFAULT 'file', detail TEXT NOT NULL DEFAULT '{}')`,
		`DROP TABLE products`,
		`ALTER TABLE p_old RENAME TO products`,
	} {
		if _, err := s.db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	s.Close()
	ro, _ := Open(path, true)
	if ps, err := ro.WebProducts(); err != nil || len(ps) != 0 {
		t.Fatalf("read-only on an old database: %v %v", ps, err)
	}
	ro.Close()
	s, err = Open(path, false)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.CreateProduct(&watch.Product{Name: "X", Keywords: []string{"x"}}, "", "g", time.Now()); err != nil {
		t.Fatal("after migration:", err)
	}
}

func TestQueue(t *testing.T) {
	s, _ := open(t)
	t0 := time.Date(2026, 11, 11, 10, 0, 0, 0, time.UTC)
	if err := s.Enqueue("check", "check@slot1", "schedule", t0, t0); err != nil {
		t.Fatal(err)
	}
	if err := s.Enqueue("check", "check@slot1", "schedule", t0, t0); err != ErrQueued {
		t.Fatalf("same slot twice: %v", err)
	}
	if j, _ := s.Claim(t0.Add(-time.Minute), time.Hour); j != nil {
		t.Fatal("a job is not claimed before its time")
	}
	j, err := s.Claim(t0, time.Hour)
	if err != nil || j == nil || j.Kind != "check" || j.Attempts != 1 {
		t.Fatalf("claim: %+v %v", j, err)
	}
	if j2, _ := s.Claim(t0, time.Hour); j2 != nil {
		t.Fatal("a running job is not claimed twice")
	}
	// the worker died: after the lease the job comes back, up to 3 tries
	if n, _ := s.Requeue(t0.Add(2 * time.Hour)); n != 1 {
		t.Fatal("requeue after the lease")
	}
	for i := 0; i < 2; i++ {
		s.Claim(t0.Add(3*time.Hour), time.Hour)
		s.Requeue(t0.Add(5 * time.Hour))
	}
	jobs, _ := s.Jobs(10)
	if jobs[0].State != "failed" || jobs[0].Attempts != 3 {
		t.Fatalf("gives up after 3 tries: %+v", jobs[0])
	}
	// a manual check frees its key when done, so another can be asked for
	if err := s.Enqueue("check", "check@manual", "ana", t0, t0); err != nil {
		t.Fatal(err)
	}
	if err := s.Enqueue("check", "check@manual", "ana", t0, t0); err != ErrQueued {
		t.Fatal("one manual check at a time")
	}
	m, _ := s.Claim(t0.Add(10*time.Hour), time.Hour)
	if err := s.Finish(m.ID, true, "since …: 1 matched", t0.Add(10*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := s.Enqueue("check", "check@manual", "ana", t0, t0); err != nil {
		t.Fatalf("manual key freed: %v", err)
	}
	if p, _ := s.Pending(); !p {
		t.Fatal("pending")
	}
}

func TestScheduleStore(t *testing.T) {
	s, _ := open(t)
	if _, ok, err := s.Schedule(); ok || err != nil {
		t.Fatal("no schedule yet")
	}
	sc := watch.Schedule{EveryHours: 3, Minute: 5, Daily: true, DailyHour: 9, TZ: "UTC"}
	at := time.Date(2026, 11, 11, 1, 0, 0, 0, time.UTC)
	if err := s.SaveSchedule(sc, "guto", sc.Describe("summary"), at); err != nil {
		t.Fatal(err)
	}
	got, ok, _ := s.Schedule()
	if !ok || got != sc {
		t.Fatalf("%+v", got)
	}
	log, _ := s.ScheduleLog(5)
	if len(log) != 1 || log[0].By != "guto" || log[0].Change != "every 3 h at minute 05 · summary 09:00 · UTC" {
		t.Fatalf("%+v", log)
	}
	if err := s.WorkerSeen(at); err != nil {
		t.Fatal(err)
	}
	if seen, _ := s.WorkerLastSeen(); !seen.Equal(at) {
		t.Fatal(seen)
	}
}

// CVEs NVD has not analysed yet: stored, dropped once analysed below 9 or once an alert
// covers them, kept when analysed at 9+ (the alert searches may still miss those), paged.
func TestPendingLifecycle(t *testing.T) {
	s, _ := open(t)
	now := time.Now().UTC().Truncate(time.Second)
	pd := func(id string, score float64, products ...string) *watch.Pending {
		return &watch.Pending{ID: id, Products: products, Summary: "s " + id, Score: score, Status: "Received", Published: now}
	}
	r := &watch.RunResult{At: now, PendingAt: now, Pending: []*watch.Pending{
		pd("CVE-2026-1", 9.2, "nginx"), pd("CVE-2026-2", 5.3, "nginx"), pd("CVE-2026-3", 0, "Linux kernel"), pd("CVE-2026-4", 7.0, "nginx", "Docker")}}
	if err := s.Record(r); err != nil {
		t.Fatal(err)
	}
	if at, _ := s.PendingRun(); !at.Equal(now) {
		t.Fatalf("cursor %v", at)
	}
	rows, total, err := s.PendingCVEs("", "", 2, 0)
	if err != nil || total != 4 || len(rows) != 2 || rows[0].ID != "CVE-2026-1" || rows[1].ID != "CVE-2026-4" {
		t.Fatalf("page 1 (highest score first): %v %d %+v", err, total, rows)
	}
	if rows, _, _ = s.PendingCVEs("", "", 2, 2); len(rows) != 2 || rows[1].ID != "CVE-2026-3" {
		t.Fatalf("page 2: %+v", rows)
	}
	if rows, total, _ = s.PendingCVEs("Docker", "", 25, 0); total != 1 || rows[0].ID != "CVE-2026-4" || len(rows[0].Products) != 2 {
		t.Fatalf("product filter: %+v", rows)
	}
	if _, total, _ = s.PendingCVEs("", "s cve-2026-3", 25, 0); total != 1 {
		t.Fatal("search")
	}
	// next run: 1 analysed at 9.2 (stays), 2 analysed at 5.3 (goes), 3 alerted (goes); a
	// failed read leaves the cursor alone
	later := now.Add(6 * time.Hour)
	r = &watch.RunResult{At: later, Critical: []*watch.Finding{{ID: "CVE-2026-3", Product: "Linux kernel", Score: 9.8}},
		Reviewed: []watch.Reviewed{{ID: "CVE-2026-1", Status: "Analyzed", Score: 9.2}, {ID: "CVE-2026-2", Status: "Analyzed", Score: 5.3}}}
	if err := s.Record(r); err != nil {
		t.Fatal(err)
	}
	rows, total, _ = s.PendingCVEs("", "", 25, 0)
	if total != 2 || rows[0].ID != "CVE-2026-1" || rows[0].Status != "Analyzed" || rows[1].ID != "CVE-2026-4" {
		t.Fatalf("after review: %d %+v", total, rows)
	}
	if at, _ := s.PendingRun(); !at.Equal(now) {
		t.Fatal("a run that did not read them keeps the cursor")
	}
	// the daily summary counts them per product on the day they were first listed
	rep, err := s.DayReport(now.Add(-time.Hour), now.Add(time.Hour))
	if err != nil || rep.Pending["nginx"] != 2 || rep.Pending["Docker"] != 1 || len(rep.Pending) != 2 {
		t.Fatalf("day report: %v %+v", err, rep.Pending)
	}
	// too old: gone
	if err := s.Record(&watch.RunResult{At: now.AddDate(0, 0, pendingKeepDays+1)}); err != nil {
		t.Fatal(err)
	}
	if _, total, _ = s.PendingCVEs("", "", 25, 0); total != 0 {
		t.Fatalf("kept past %d days: %d", pendingKeepDays, total)
	}
}

// The web products have a ceiling; the file's products do not count toward it.
func TestWebProductsCapped(t *testing.T) {
	s, _ := open(t)
	at := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	if err := s.Record(&watch.RunResult{At: at, Products: []*watch.Product{{Name: "From the file"}}}); err != nil {
		t.Fatal(err)
	}
	for i := range MaxWebProducts {
		if err := s.CreateProduct(&watch.Product{Name: fmt.Sprintf("p%03d", i), Keywords: []string{"x"}}, "", "g", at); err != nil {
			t.Fatalf("product %d: %v", i, err)
		}
	}
	if err := s.CreateProduct(&watch.Product{Name: "one too many", Keywords: []string{"x"}}, "", "g", at); !errors.Is(err, ErrTooManyProducts) {
		t.Fatalf("past the cap: %v", err)
	}
	if err := s.DeleteProduct("p000"); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateProduct(&watch.Product{Name: "room again", Keywords: []string{"x"}}, "", "g", at); err != nil {
		t.Fatalf("after a delete: %v", err)
	}
}
