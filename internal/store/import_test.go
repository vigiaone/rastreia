package store

import (
	"bytes"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"gitlab.gutocarvalho.net/open/base/goweb/jobs"
	"gitlab.gutocarvalho.net/open/vigia/rastreia/internal/store/storetest"
	"gitlab.gutocarvalho.net/open/vigia/rastreia/internal/watch"
)

// fill writes one of everything the stores keep, the way the app writes it.
func fill(t *testing.T, s *Store, now time.Time) {
	t.Helper()
	f := &watch.Finding{ID: "CVE-2026-0001", Product: "nginx", Summary: "Heap overflow", Score: 9.8, KEV: true,
		Published: now.AddDate(0, 0, -2), KEVAdded: now.AddDate(0, 0, -1), Fixed: []string{"1.31.12"}}
	g := &watch.Finding{ID: "CVE-2026-0004", Product: "php", Summary: "RCE", Score: 9.1, Unfixed: true, Published: now}
	if err := s.Record(&watch.RunResult{At: now, OK: true, SetLastRun: true, Critical: []*watch.Finding{f, g}, Marked: []*watch.Finding{f},
		Pending:   []*watch.Pending{{ID: "CVE-2026-0002", Products: []string{"nginx", "php"}, Score: 9.1, Status: "Received", Published: now}},
		PendingAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := s.Record(&watch.RunResult{At: now.Add(time.Hour), OK: false, Errors: []string{"nvd: 503"}}); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateProduct(&watch.Product{Name: "Forgejo", Keywords: []string{"forgejo"}}, "nota", "ana", now); err != nil {
		t.Fatal(err)
	}
	if err := s.SetPaused("Forgejo", true, "ana", now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveSchedule(jobs.Schedule{EveryHours: 6, Minute: 7, Daily: true, DailyHour: 8, TZ: "America/Sao_Paulo"}, "ana", "every 6h", now); err != nil {
		t.Fatal(err)
	}
	if err := s.Enqueue("check", "now-1", "ana", now, now); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveCredential("nvd", "sealed-text", "ana", now); err != nil {
		t.Fatal(err)
	}
	id, err := s.CreateChannel(Channel{Kind: "ntfy", Name: "alertas", Enabled: true, Settings: map[string]string{"topic": "x"},
		Sealed: map[string]string{"token": "sealed"}, Receives: []string{"alerts"}}, "ana", now)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.RecordDelivery(Delivery{At: now, ChannelID: id, Channel: "alertas", What: "alert", OK: true}); err != nil {
		t.Fatal(err)
	}
	if err := s.SetMeta("note", "x"); err != nil {
		t.Fatal(err)
	}
}

type snapshot struct {
	Findings []Row
	Products []Product
	Groups   []PendingGroup
	Runs     []Run
	Day      watch.DayReport
	Schedule jobs.Schedule
	Jobs     int
	Creds    map[string]string
	Channels []Channel
	Delivery []Delivery
	Last     time.Time
}

func snap(t *testing.T, s *Store, now time.Time) snapshot {
	t.Helper()
	var x snapshot
	var err error
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	x.Findings, err = s.Findings(Filter{Since: now.AddDate(-1, 0, 0)})
	must(err)
	x.Products, err = s.ProductList(now.AddDate(-1, 0, 0))
	must(err)
	x.Groups, err = s.PendingGroups("", 5)
	must(err)
	x.Runs, err = s.Runs(now.AddDate(-1, 0, 0))
	must(err)
	x.Day, err = s.DayReport(now.Add(-time.Hour), now.Add(2*time.Hour))
	must(err)
	x.Schedule, _, err = s.Schedule()
	must(err)
	js, err := s.Jobs(10)
	must(err)
	x.Jobs = len(js)
	x.Creds, err = s.SealedCredentials()
	must(err)
	x.Channels, err = s.Channels()
	must(err)
	x.Delivery, err = s.Deliveries(10)
	must(err)
	x.Last, err = s.LastRun()
	must(err)
	return x
}

// A SQLite database copied into PostgreSQL reads back the same through the store, and new ids
// continue after the copied ones.
func TestImportSQLiteIntoPostgres(t *testing.T) {
	if !storetest.Postgres() {
		t.Skip("needs GOWEB_TEST_BACKEND=postgres")
	}
	now := time.Now().UTC().Truncate(time.Second)
	path := filepath.Join(t.TempDir(), "old.db")
	src, err := Open(path, false)
	if err != nil {
		t.Fatal(err)
	}
	fill(t, src, now)
	want := snap(t, src, now)
	src.Close()
	if len(want.Findings) != 2 || len(want.Products) != 1 || len(want.Groups) != 2 || len(want.Runs) != 2 || want.Jobs != 1 ||
		len(want.Creds) != 1 || len(want.Channels) != 1 || len(want.Delivery) != 1 || want.Schedule.EveryHours != 6 || !want.Products[0].Paused {
		t.Fatalf("the source is not what fill wrote: %+v", want)
	}

	dst, err := Open(storetest.Target(t), false)
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close()
	var out bytes.Buffer
	if err := dst.ImportSQLite(path, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "findings") || strings.Contains(out.String(), "skipped") {
		t.Fatalf("report:\n%s", out.String())
	}
	got := snap(t, dst, now)
	if !reflect.DeepEqual(want, got) {
		t.Fatalf("after import:\nwant %+v\ngot  %+v", want, got)
	}
	// identities continue after the copied ids
	id, err := dst.CreateChannel(Channel{Kind: "ntfy", Name: "outro", Settings: map[string]string{"topic": "y"}, Receives: []string{"alerts"}}, "ana", now)
	if err != nil || id <= want.Channels[0].ID {
		t.Fatalf("new channel id %d after %d: %v", id, want.Channels[0].ID, err)
	}
	// a second import is refused: the target has data
	if err := dst.ImportSQLite(path, &out); err == nil {
		t.Fatal("import into a database with data must be refused")
	}
}
