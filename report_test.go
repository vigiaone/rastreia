package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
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

// TestInstanceName: the worker's name on the platform comes from vigia_central.instance_name
// (1.1), the host's name when the key is empty or left out; RASTREIA_INSTANCE_NAME is never
// read (retiredEnv refuses it at start). A changed name waits for a restart, as the URL does.
func TestInstanceName(t *testing.T) {
	w, _ := testWorker(t)
	get := func(k string) string {
		if k == "RASTREIA_INSTANCE_NAME" {
			return "from-env"
		}
		return "tok"
	}
	host, _ := os.Hostname()
	for name, want := range map[string]string{"kuma-rastreia": "kuma-rastreia", "  kuma  ": "kuma", "": host} {
		w.cfg.VigiaCentral = &watch.Central{URL: "https://app.vigia.example", TokenEnv: "VIGIA_CENTRAL_TOKEN", InstanceName: name}
		rep, err := newReporter(w.cfg, w.st, get)
		if err != nil || rep == nil || rep.Instance != want {
			t.Errorf("instance_name %q: %v %v", name, rep, err)
		}
	}
	cfg, err := watch.ParseConfig("rastreia.yaml", []byte("products:\n  - name: nginx\n    keywords: [nginx]\nvigia_central:\n  url: https://app.vigia.example\n  token_env: VIGIA_CENTRAL_TOKEN\n  instance_name: kuma\n"))
	if err != nil || cfg.InstanceName() != "kuma" {
		t.Fatalf("%v %v", cfg, err)
	}
	next := *cfg
	next.VigiaCentral = &watch.Central{URL: cfg.VigiaCentral.URL, TokenEnv: cfg.VigiaCentral.TokenEnv, InstanceName: "other"}
	keepCentral(cfg, &next)
	if next.InstanceName() != "kuma" {
		t.Errorf("a reload changed the instance name to %q", next.InstanceName())
	}
}

// reportFiles are the files of the reporting part, in the three packages it plugs into.
var reportFiles = []string{"report.go", "report_test.go", "internal/store/report.go", "internal/store/report_test.go",
	"internal/watch/report.go", "internal/watch/report_test.go"}

// reportless is how TestBuildsWithoutReport runs the app without reporting: `rastreia config
// check` on a rastreia.yaml, which reads the whole file (an unknown key is refused).
func reportless(t *testing.T, dir string) (env, args []string) {
	p := filepath.Join(dir, "rastreia.yaml")
	if err := os.WriteFile(p, []byte("products:\n  - name: nginx\n    cpes: ['cpe:2.3:a:f5:nginx']\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return nil, []string{"config", "check", p}
}

// TestBuildsWithoutReport removes reporting as report.go says (reportFiles deleted, the lines
// marked "remove this line with report.go" dropped), then vets every package with its tests,
// builds the app and runs it (reportless): the part plugs in from its init and nothing else
// needs it, goweb/report included.
func TestBuildsWithoutReport(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil || testing.Short() {
		t.Skip("needs the go command (and not -short): it builds the app")
	}
	root, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	replace := map[string]string{}
	for _, f := range reportFiles {
		if _, err := os.Stat(filepath.Join(root, f)); err != nil {
			t.Fatalf("%s: %v (reportFiles is out of date)", f, err)
		}
		replace[filepath.Join(root, f)] = "" // deleted
	}
	marked := 0
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && path != root && (strings.HasPrefix(d.Name(), ".") || d.Name() == "testdata") {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		if _, gone := replace[path]; gone {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		var kept []string
		for _, l := range strings.SplitAfter(string(b), "\n") {
			if strings.HasSuffix(strings.TrimSpace(l), "// remove this line with report.go") {
				marked++
				continue
			}
			kept = append(kept, l)
		}
		if len(kept) == len(strings.SplitAfter(string(b), "\n")) {
			return nil
		}
		out := filepath.Join(dir, fmt.Sprintf("%d.go", len(replace)))
		replace[path] = out
		return os.WriteFile(out, []byte(strings.Join(kept, "")), 0o600)
	})
	if err != nil {
		t.Fatal(err)
	}
	if marked == 0 {
		t.Fatal("no line marked \"remove this line with report.go\"")
	}
	overlay, _ := json.Marshal(map[string]any{"Replace": replace})
	ov := filepath.Join(dir, "overlay.json")
	if err := os.WriteFile(ov, overlay, 0o600); err != nil {
		t.Fatal(err)
	}
	env, args := reportless(t, dir)
	run := func(env []string, name string, args ...string) string {
		t.Helper()
		cmd := exec.Command(name, args...)
		cmd.Dir = root
		cmd.Env = append(os.Environ(), env...)
		b, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%s %s: %v\n%s", filepath.Base(name), strings.Join(args, " "), err, b)
		}
		return string(b)
	}
	if deps := run(nil, goBin, "list", "-overlay", ov, "-deps", "."); strings.Contains(deps, "goweb/report") {
		t.Fatal("without report.go the app still depends on goweb/report")
	}
	run(nil, goBin, "vet", "-overlay", ov, "./...")
	bin := filepath.Join(dir, "app")
	run(nil, goBin, "build", "-overlay", ov, "-o", bin, ".")
	run(env, bin, args...) // the environment only for the app: the go commands keep theirs
}
