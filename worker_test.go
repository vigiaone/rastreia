package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gitlab.gutocarvalho.net/open/vigia/rastreia/internal/store"
	"gitlab.gutocarvalho.net/open/vigia/rastreia/internal/watch"
)

// testWorker is a worker on a temporary database with a fake KEV feed and Mastodon.
func testWorker(t *testing.T) (*worker, *int) {
	t.Helper()
	posts := new(int)
	today := time.Now().UTC().Format("2006-01-02")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/kev":
			w.Write([]byte(`{"vulnerabilities":[{"cveID":"CVE-2026-4","vendorProject":"Linux","product":"Kernel","vulnerabilityName":"x","shortDescription":"x","dateAdded":"` + today + `"}]}`))
		case "/api/v1/statuses":
			*posts++
			w.Write([]byte(`{}`))
		}
	}))
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	t.Setenv("TEST_MASTO_TOKEN", "t")
	cfgText := `database: "` + filepath.Join(dir, "w.db") + `"
daily_summary:
  timezone: America/Campo_Grande
sources:
  nvd: {enabled: false}
  kev: {url: "` + srv.URL + `/kev"}
enrich:
  debian: {enabled: false}
notifiers:
  mastodon:
    instance: "` + srv.URL + `"
    token_env: TEST_MASTO_TOKEN
products:
  - name: Linux kernel
    kev: ["^Linux Kernel"]
`
	p := filepath.Join(dir, "rastreia.yaml")
	if err := os.WriteFile(p, []byte(cfgText), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := watch.LoadConfig(p)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(cfg.Database, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	// at 10:00 the daily summary is due too, and would be one more post: that hour runs as 11:00
	loc, err := time.LoadLocation("America/Campo_Grande")
	if err != nil {
		t.Fatal(err)
	}
	now := func() time.Time {
		n := time.Now()
		if n.In(loc).Hour() == 10 {
			n = n.Add(time.Hour)
		}
		return n
	}
	return &worker{cfg: cfg, st: st, now: now, log: io.Discard}, posts
}

// First tick: the default schedule (the old cron's) is written, the due slot is queued
// and run, the result is stored; a second tick in the same slot does nothing.
func TestWorkerRunsTheSchedule(t *testing.T) {
	w, posts := testWorker(t)
	if code := w.tick(context.Background()); code != 0 {
		t.Fatalf("tick: %d", code)
	}
	sc, ok, _ := w.st.Schedule()
	if !ok || sc.EveryHours != 6 || sc.Minute != 17 || sc.TZ != "America/Campo_Grande" {
		t.Fatalf("default schedule: %+v", sc)
	}
	jobs, _ := w.st.Jobs(10)
	var check *store.Job
	for i := range jobs {
		if jobs[i].Kind == "check" {
			check = &jobs[i]
		}
	}
	if check == nil || check.State != "done" || !strings.Contains(check.Result, "1 matched, 1 critical, 1 new") || check.CreatedBy != "schedule" {
		t.Fatalf("check job: %+v", jobs)
	}
	if *posts != 1 {
		t.Fatalf("one alert sent, got %d", *posts)
	}
	if last, _ := w.st.LastCheck(); last.At.IsZero() {
		t.Fatal("the run is recorded")
	}
	if seen, _ := w.st.WorkerLastSeen(); seen.IsZero() {
		t.Fatal("worker heartbeat")
	}
	before := len(jobs)
	w.tick(context.Background())
	if jobs, _ = w.st.Jobs(10); len(jobs) != before || *posts != 1 {
		t.Fatalf("same slot ran twice: %d jobs, %d posts", len(jobs), *posts)
	}
}

// "Check now" from the panel runs on the next tick, alongside the schedule.
func TestWorkerManualCheck(t *testing.T) {
	w, _ := testWorker(t)
	w.tick(context.Background())
	if err := w.st.Enqueue("check", "check@manual", "ana", time.Now(), time.Now()); err != nil {
		t.Fatal(err)
	}
	w.tick(context.Background())
	jobs, _ := w.st.Jobs(10)
	if jobs[0].CreatedBy != "ana" || jobs[0].State != "done" || !strings.Contains(jobs[0].Result, "0 new") {
		t.Fatalf("manual check: %+v", jobs[0])
	}
}

// A fresh database whose worker starts after the summary hour: today's summary is marked
// sent (the old cron may have sent it) and the due check still runs.
func TestWorkerFirstStartAfterDailyHour(t *testing.T) {
	w, _ := testWorker(t)
	loc, _ := time.LoadLocation("America/Campo_Grande")
	l := time.Now().In(loc)
	w.now = func() time.Time { return time.Date(l.Year(), l.Month(), l.Day(), 14, 0, 0, 0, loc) }
	w.tick(context.Background())
	jobs, _ := w.st.Jobs(10)
	var check, summary *store.Job
	for i := range jobs {
		switch jobs[i].Kind {
		case "check":
			check = &jobs[i]
		case "summary":
			summary = &jobs[i]
		}
	}
	if check == nil || check.State != "done" || !strings.Contains(check.Result, "matched") {
		t.Fatalf("the due check must run: %+v", jobs)
	}
	if summary == nil || !strings.HasPrefix(summary.Result, "skipped") {
		t.Fatalf("today's summary is marked, not sent: %+v", jobs)
	}
}

// A source down for now (503): the check job ends well and a notice goes out (through
// the config file's notifiers, as there is no channel on the panel) so someone looks at it.
func TestWorkerSourceUnavailableNotice(t *testing.T) {
	w, posts := testWorker(t)
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "down", http.StatusServiceUnavailable)
	}))
	t.Cleanup(down.Close)
	w.cfg.Sources["kev"]["url"] = down.URL
	t.Cleanup(watch.NoRetryWaits())
	w.tick(context.Background())
	jobs, _ := w.st.Jobs(10)
	var check *store.Job
	for i := range jobs {
		if jobs[i].Kind == "check" {
			check = &jobs[i]
		}
	}
	if check == nil || check.State != "done" || !strings.Contains(check.Result, "source kev unavailable") {
		t.Fatalf("check job: %+v", jobs)
	}
	if *posts != 1 {
		t.Fatalf("one notice sent, got %d posts", *posts)
	}
	if last, _ := w.st.LastCheck(); !last.OK {
		t.Fatal("the run is recorded as ok")
	}
}
