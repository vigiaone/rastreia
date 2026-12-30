package store

import (
	"testing"
	"time"

	"gitlab.gutocarvalho.net/open/vigia/rastreia/internal/watch"
)

// The rules past their first run survive a restart; a run that leaves them out changes nothing.
// A high finding is stored, and the run counts it apart from the critical ones.
func TestAlertRulesStored(t *testing.T) {
	s, _ := open(t)
	if got, err := s.AlertRules(); err != nil || len(got) != 0 {
		t.Fatalf("none yet: %v %v", got, err)
	}
	at := time.Now().UTC()
	high := &watch.Finding{ID: "CVE-2026-1", Product: "glibc", Score: 7.8, Min: 7, Reason: "new"}
	crit := &watch.Finding{ID: "CVE-2026-2", Product: "glibc", Score: 9.8, Reason: "new"}
	for _, r := range []*watch.RunResult{
		{At: at, OK: true, Critical: []*watch.Finding{high, crit}, Marked: []*watch.Finding{high, crit}, Rules: map[string]string{"glibc": "7.0"}},
		{At: at.Add(time.Hour), OK: true},
	} {
		if err := s.Record(r); err != nil {
			t.Fatal(err)
		}
		if got, err := s.AlertRules(); err != nil || got["glibc"] != "7.0" {
			t.Fatalf("%v %v", got, err)
		}
	}
	seen, err := s.Seen()
	if err != nil || seen["CVE-2026-1"].Critical || !seen["CVE-2026-2"].Critical {
		t.Fatalf("%v %v", seen, err)
	}
	early := &watch.Finding{ID: "CVE-2026-3", Product: "glibc", Score: 9.8, Early: true, Reason: "init"}
	if err := s.Record(&watch.RunResult{At: at.Add(-time.Hour), OK: true, Critical: []*watch.Finding{early}, Marked: []*watch.Finding{early}}); err != nil {
		t.Fatal(err)
	}
	if seen, err = s.Seen(); err != nil || seen["CVE-2026-3"] != (watch.Seen{Critical: true, Owed: true}) || seen["CVE-2026-2"].Owed {
		t.Fatalf("%+v %v", seen, err)
	}
	early.Early, early.Reason = false, "critical" // analysed and sent: nothing owed any more
	if err := s.Record(&watch.RunResult{At: at.Add(-2 * time.Hour), OK: true, Critical: []*watch.Finding{early}, Marked: []*watch.Finding{early}}); err != nil {
		t.Fatal(err)
	}
	if seen, err = s.Seen(); err != nil || seen["CVE-2026-3"] != (watch.Seen{Critical: true}) {
		t.Fatalf("%+v %v", seen, err)
	}
	runs, err := s.RecentRuns(5)
	if err != nil || len(runs) != 4 || runs[1].Critical != 1 || runs[1].New != 2 {
		t.Fatalf("%+v %v", runs, err)
	}
}
