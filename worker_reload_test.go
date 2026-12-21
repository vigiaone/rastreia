package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"gitlab.gutocarvalho.net/open/base/goweb/confkit"
	"gitlab.gutocarvalho.net/open/vigia/rastreia/internal/store"
	"gitlab.gutocarvalho.net/open/vigia/rastreia/internal/watch"
)

// The worker takes a changed config file between jobs, refuses a bad one, and keeps its database.
func TestWorkerReloadsConfig(t *testing.T) {
	t.Setenv("CVE_WATCH_DB", "")
	p := filepath.Join(t.TempDir(), "rastreia.yaml")
	write := func(s string) {
		t.Helper()
		// a new mtime is not needed: the reloader compares the content
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	one := "database: a.db\nproducts:\n  - name: nginx\n    keywords: [nginx]\n"
	write(one)
	conf, err := confkit.NewReloader(p, confkit.Options{Settle: -1}, func(b []byte) (*watch.Config, error) {
		return watch.ParseConfig(p, b)
	})
	if err != nil {
		t.Fatal(err)
	}
	cfg, _ := conf.Current()
	st, err := store.Open(filepath.Join(filepath.Dir(p), "r.db"), false)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	w := &worker{cfg: cfg, conf: conf, st: st, now: time.Now}
	w.syncConfig()

	write("database: b.db\nproducts:\n  - name: nginx\n    keywords: [nginx]\n  - name: Go\n    keywords: [golang]\n")
	w.reload()
	if len(w.cfg.Products) != 2 || w.cfg.Database != "a.db" {
		t.Fatalf("after a good file: %d products, database %q", len(w.cfg.Products), w.cfg.Database)
	}
	// the new file product is locked at once, before any check
	if pr, err := st.GetProduct("Go"); err != nil || pr.Origin != "file" {
		t.Fatalf("Go after reload: %+v %v", pr, err)
	}

	write("products:\n  - name: x\n    kev: [\"(\"]\n")
	w.reload()
	if len(w.cfg.Products) != 2 {
		t.Fatal("a bad file replaced the config in force")
	}
	w.publishConfig()
	cs, ok, err := st.GetConfigStatus()
	if err != nil || !ok || cs.Error == "" || cs.Format != "yaml" || cs.Products != 2 || cs.LoadedAt == nil {
		t.Fatalf("published status: %+v ok=%v err=%v", cs, ok, err)
	}
}

// A restart on a broken file starts on the last good copy kept in the database.
func TestWorkerStartsOnLastGood(t *testing.T) {
	t.Setenv("CVE_WATCH_DB", "")
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "r.db"), false)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	p := filepath.Join(dir, "rastreia.yaml")
	parse := func(b []byte) (*watch.Config, error) { return watch.ParseConfig(p, b) }
	if err := os.WriteFile(p, []byte("products:\n  - name: nginx\n    keywords: [nginx]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := confkit.NewReloader(p, confkit.Options{LastGood: st.LastGood()}, parse); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("products: [\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	conf, err := confkit.NewReloader(p, confkit.Options{LastGood: st.LastGood()}, parse)
	if err != nil {
		t.Fatalf("no start on the last good copy: %v", err)
	}
	cfg, status := conf.Current()
	if !status.FromLastGood || status.Err == nil || len(cfg.Products) != 1 {
		t.Fatalf("status %+v, %d products", status, len(cfg.Products))
	}
}
