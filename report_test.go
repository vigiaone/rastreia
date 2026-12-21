package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"gitlab.gutocarvalho.net/open/base/goweb/report"
	"gitlab.gutocarvalho.net/open/vigia/rastreia/internal/watch"
)

// fakePlatform is the receiving side of goweb/report: it counts the findings it got.
func fakePlatform(t *testing.T) (*httptest.Server, func() []string) {
	t.Helper()
	var mu sync.Mutex
	var keys []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/ingest/v1/rastreia" || r.Header.Get("Authorization") != "Bearer vo1_test-token" {
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		var b report.Batch
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&b); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		mu.Lock()
		for _, it := range b.Items {
			keys = append(keys, it.Kind+":"+it.Key)
		}
		mu.Unlock()
		w.Write([]byte(`{}`))
	}))
	t.Cleanup(srv.Close)
	return srv, func() []string { mu.Lock(); defer mu.Unlock(); return append([]string(nil), keys...) }
}

// A check sends its alert once and queues the finding; the reporter sends it to the platform;
// report-all queues it again and sending it alerts nobody (decision 0012: alerts are notify's).
func TestReportingNeverAlerts(t *testing.T) {
	w, posts := testWorker(t)
	plat, got := fakePlatform(t)
	t.Setenv("VIGIA_CENTRAL_TOKEN", "vo1_test-token")
	w.cfg.VigiaCentral = &watch.Central{URL: plat.URL, TokenEnv: "VIGIA_CENTRAL_TOKEN"}
	rep, err := newReporter(w.cfg, w.st, func(k string) string {
		if k == "VIGIA_CENTRAL_TOKEN" {
			return "vo1_test-token"
		}
		return ""
	})
	if err != nil || rep == nil {
		t.Fatalf("reporter: %v", err)
	}
	if code := w.tick(context.Background()); code != 0 {
		t.Fatalf("tick: %d", code)
	}
	if *posts != 1 {
		t.Fatalf("alerts after the check: %d", *posts)
	}
	ctx := context.Background()
	if _, err := rep.SendOnce(ctx); err != nil {
		t.Fatal(err)
	}
	// the finding, and the check itself as the round (every check sends one, news or not)
	if k := got(); len(k) != 2 || !slices.Contains(k, "finding:CVE-2026-4") || !slices.Contains(k, "round:last") {
		t.Fatalf("platform got %v", k)
	}
	n, err := w.st.ReportAll(ctx)
	if err != nil || n != 1 {
		t.Fatalf("report-all: %d %v", n, err)
	}
	if _, err := rep.SendOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if len(got()) != 3 || *posts != 1 {
		t.Fatalf("after report-all: platform %v, alerts %d", got(), *posts)
	}
	// another check: the finding is known, no new alert; it is queued again with its last_seen
	if code := w.tick(context.Background()); code != 0 {
		t.Fatalf("tick: %d", code)
	}
	if *posts != 1 {
		t.Fatalf("alerts after a second check: %d", *posts)
	}
}

// The round says when the check ran, the schedule and how it went, never the errors' text;
// with no schedule set (the one-off checker) a check queues no round.
func TestRoundIsQueuedWithTheCheck(t *testing.T) {
	w, _ := testWorker(t)
	w.st.EnableReporting(nil)
	ctx := context.Background()
	if code := w.tick(ctx); code != 0 {
		t.Fatalf("tick: %d", code)
	}
	var data string
	if err := w.st.Report().DB.QueryRow(`SELECT data FROM report_queue WHERE kind = 'round'`).Scan(&data); err != nil {
		t.Fatalf("round not queued: %v", err)
	}
	var rd report.RastreiaRound
	if err := json.Unmarshal([]byte(data), &rd); err != nil || rd.At.IsZero() || rd.EveryHours != 6 || len(rd.Sources) == 0 {
		t.Fatalf("round %v %s", err, data)
	}
	if strings.Contains(data, "http") {
		t.Errorf("error text in the round: %s", data)
	}
	w.st.Report().DB.Exec(`DELETE FROM report_queue`)
	w.st.SetRoundSchedule(0)
	if err := w.st.Record(&watch.RunResult{At: time.Now(), OK: true}); err != nil {
		t.Fatal(err)
	}
	if n, _ := w.st.Report().Pending(ctx); n != 0 {
		t.Fatalf("a check with no schedule queued %d", n)
	}
}

func TestNewReporterOff(t *testing.T) {
	w, _ := testWorker(t)
	if rep, err := newReporter(w.cfg, w.st, func(string) string { return "" }); rep != nil || err != nil {
		t.Fatalf("%v %v", rep, err)
	}
	w.cfg.VigiaCentral = &watch.Central{URL: "https://app.vigia.example", TokenEnv: "VIGIA_CENTRAL_TOKEN"}
	if _, err := newReporter(w.cfg, w.st, func(string) string { return "" }); err == nil {
		t.Fatal("started without the token")
	}
}
