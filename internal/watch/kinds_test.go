package watch

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// minimal values that pass each kind's checks (the contract test fills secrets with this)
var kindSamples = map[string]map[string]string{
	"mastodon":   {"instance": "https://bolha.example", "token": "SECRET-TOKEN-1"},
	"mattermost": {"webhook_url": "https://chat.example/hooks/SECRET-TOKEN-1"},
	"email":      {"host": "smtp.example", "from": "cve-watch <a@example.org>", "to": "b@example.org", "password": "SECRET-TOKEN-1", "username": "a"},
}

// Every kind keeps the same promises: texts in both languages, its sample passes, it
// builds, secrets travel under "_" keys only, and an error never carries a secret.
func TestKindsContract(t *testing.T) {
	sleep = func(time.Duration) {}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "no", 500) }))
	defer srv.Close()
	for _, k := range Kinds {
		if k.Soon {
			continue
		}
		if k.About["pt"] == "" || k.About["en"] == "" {
			t.Errorf("%s: About in both languages", k.Name)
		}
		for _, f := range k.Fields {
			if f.Label["pt"] == "" || f.Label["en"] == "" {
				t.Errorf("%s.%s: label in both languages", k.Name, f.Key)
			}
			if f.Type == FSelect && f.Default != "" && !strings.Contains(strings.Join(f.Options, ","), f.Default) {
				t.Errorf("%s.%s: default not an option", k.Name, f.Key)
			}
		}
		sample, ok := kindSamples[k.Name]
		if !ok {
			t.Fatalf("%s: add a sample to kindSamples (every kind needs one)", k.Name)
		}
		clean, errs := k.Check(sample, nil)
		if len(errs) > 0 {
			t.Fatalf("%s: sample fails: %v", k.Name, errs)
		}
		tab := k.Table(clean)
		for _, f := range k.Fields {
			if f.Type == FSecret {
				if _, plain := tab[f.Key]; plain {
					t.Errorf("%s.%s: secret under a plain key", k.Name, f.Key)
				}
			}
		}
		// point it at a failing server; the error must not carry the secret
		if v, ok := clean["instance"]; ok && v != "" {
			clean["instance"] = srv.URL
		}
		if _, ok := clean["webhook_url"]; ok {
			clean["webhook_url"] = srv.URL + "/hooks/SECRET-TOKEN-1"
		}
		if _, ok := clean["host"]; ok {
			clean["host"], clean["port"] = "127.0.0.1", "1"
		}
		n, err := k.Build(clean)
		if err != nil {
			t.Fatalf("%s: build: %v", k.Name, err)
		}
		err = n.SendText("test", "hello", "k")
		if err == nil || strings.Contains(err.Error(), "SECRET-TOKEN-1") {
			t.Errorf("%s: error must exist and not carry the secret: %v", k.Name, err)
		}
	}
}

func TestKindChecks(t *testing.T) {
	m, _ := KindByName("mastodon")
	for _, bad := range []map[string]string{
		{"instance": "http://evil.example", "token": "t"},
		{"instance": "https://x.example", "token": "t", "max_chars": "5"},
		{"instance": "https://x.example", "token": "t", "visibility": "everyone"},
		{"instance": "https://x.example"},
	} {
		if _, errs := m.Check(bad, nil); len(errs) == 0 {
			t.Errorf("accepted %v", bad)
		}
	}
	if _, errs := m.Check(map[string]string{"instance": "https://x.example"}, map[string]bool{"token": true}); len(errs) != 0 {
		t.Errorf("a saved secret counts as present: %v", errs)
	}
	clean, _ := m.Check(map[string]string{"instance": "https://x.example", "token": "t"}, nil)
	if clean["visibility"] != "direct" || clean["max_chars"] != "500" {
		t.Errorf("defaults: %v", clean)
	}
	e, _ := KindByName("email")
	if _, errs := e.Check(map[string]string{"host": "h", "from": "a@b.c", "to": "ok@x.y\nnot an address"}, nil); len(errs) == 0 {
		t.Error("bad address in the list")
	}
	if _, ok := KindByName("slack"); ok {
		t.Error("a kind marked soon is not usable yet")
	}
}

func TestConfigRefusesUnderscoreKeys(t *testing.T) {
	p := filepath.Join(t.TempDir(), "c.toml")
	os.WriteFile(p, []byte("[notifiers.mastodon]\ninstance = \"https://x\"\n_token = \"leak\"\n[[products]]\nname = \"x\"\nkeywords = [\"x\"]\n"), 0o600)
	if _, err := LoadConfig(p); err == nil || !strings.Contains(err.Error(), "_token") {
		t.Fatalf("got %v", err)
	}
}
