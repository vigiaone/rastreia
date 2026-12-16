package watch

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gitlab.gutocarvalho.net/open/gcn/goweb/notify"
)

// minimal values that pass each kind's checks (the contract test fills secrets with this)
var kindSamples = map[string]notify.Values{
	"mastodon":   {"instance": "https://bolha.example", "token": "SECRET-TOKEN-1"},
	"mattermost": {"webhook_url": "https://chat.example/hooks/SECRET-TOKEN-1"},
	"email":      {"host": "smtp.example", "from": "cve-watch <a@example.org>", "to": "b@example.org", "password": "SECRET-TOKEN-1", "username": "a"},
	"slack":      {"webhook_url": "https://hooks.slack.example/services/SECRET-TOKEN-1"},
	"ntfy":       {"server": "https://ntfy.example", "topic": "SECRET-TOKEN-1", "token": "tk_SECRET-TOKEN-1"},
}

// Every usable kind (goweb/notify) has cve-watch's text: its sample passes, it builds, it
// formats alerts, and an error never carries a secret.
func TestKindsContract(t *testing.T) {
	sleep = func(time.Duration) {}
	notify.Sleep = func(time.Duration) {}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "no", 500) }))
	defer srv.Close()
	for _, k := range notify.Kinds {
		if k.Soon {
			continue
		}
		sample, ok := kindSamples[k.Name]
		if !ok {
			t.Fatalf("%s: add a sample to kindSamples (every kind needs one)", k.Name)
		}
		clean, errs := k.Check(sample, nil)
		if len(errs) > 0 {
			t.Fatalf("%s: sample fails: %v", k.Name, errs)
		}
		// point it at a failing server; the error must not carry the secret
		if _, ok := clean["instance"]; ok {
			clean["instance"] = srv.URL
		}
		if _, ok := clean["webhook_url"]; ok {
			clean["webhook_url"] = srv.URL + "/hooks/SECRET-TOKEN-1"
		}
		if _, ok := clean["server"]; ok {
			clean["server"] = srv.URL
		}
		if _, ok := clean["host"]; ok {
			clean["host"], clean["port"] = "127.0.0.1", "1"
		}
		n, err := NewChannel(k.Name, clean)
		if err != nil {
			t.Fatalf("%s: build: %v", k.Name, err)
		}
		for _, send := range []func() error{
			func() error { return n.SendText("test", "hello", "k") },
			func() error { return n.Send([]*Finding{{ID: "CVE-1", Product: "x", Score: 9.8}}) },
		} {
			if err := send(); err == nil || strings.Contains(err.Error(), "SECRET-TOKEN-1") || strings.Contains(err.Error(), "no format") {
				t.Errorf("%s: error must exist and not carry the secret: %v", k.Name, err)
			}
		}
	}
}

// cve-watch's own defaults on the shared kinds.
func TestKindDefaults(t *testing.T) {
	mm, _ := notify.KindByName("mattermost")
	if c, _ := mm.Check(notify.Values{"webhook_url": "https://x.example/hooks/y"}, nil); c["username"] != "cve-watch" {
		t.Errorf("mattermost username: %v", c)
	}
	e, _ := notify.KindByName("email")
	if c, _ := e.Check(notify.Values{"host": "h", "from": "a@b.c", "to": "d@e.f"}, nil); c["subject_prefix"] != "[cve-watch]" {
		t.Errorf("email prefix: %v", c)
	}
	v, err := FromConfig("email", Table{"host": "h", "from": "a@b.c", "to": []any{"d@e.f"}, "starttls": false})
	if err != nil || v["subject_prefix"] != "[cve-watch]" || v["starttls"] != "0" || v["to"] != "d@e.f" {
		t.Errorf("email from config: %v %v", v, err)
	}
	if _, err := FromConfig("mastodon", Table{"instance": "https://x", "token_env": "CVE_WATCH_UNSET_FOR_TEST"}); err == nil {
		t.Error("a named secret that is not set fails")
	}
	c := &Config{Notifiers: map[string]Table{"mastodon": {"instance": "https://x", "token_env": "CVE_WATCH_UNSET_FOR_TEST"}}}
	ns := c.BuildNotifiers()
	if len(ns) != 1 || ns[0].SendText("s", "t", "k") == nil {
		t.Error("a notifier missing its secret is kept and fails when it sends")
	}
}

func TestConfigRefusesUnderscoreKeys(t *testing.T) {
	p := filepath.Join(t.TempDir(), "c.toml")
	os.WriteFile(p, []byte("[notifiers.mastodon]\ninstance = \"https://x\"\n_token = \"leak\"\n[[products]]\nname = \"x\"\nkeywords = [\"x\"]\n"), 0o600)
	if _, err := LoadConfig(p); err == nil || !strings.Contains(err.Error(), "_token") {
		t.Fatalf("got %v", err)
	}
}
