package watch

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func asJSON(t *testing.T, c *Config) string {
	t.Helper()
	b, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// The example loads, and the typed helpers read YAML numbers.
func TestExampleYAML(t *testing.T) {
	t.Setenv("RASTREIA_DB", "")
	c, err := LoadConfig("../../config.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if c.Source("nvd").Int("max_age_days", 0) != 90 || c.Notifiers["mastodon"].Int("max_chars", 0) != 500 {
		t.Fatal("Int on YAML values")
	}
	if c.Database != "cve-watch.db" {
		t.Fatalf("database %s", c.Database)
	}
}

func TestYAMLRefusals(t *testing.T) {
	t.Setenv("RASTREIA_DB", "")
	base := "products:\n  - name: nginx\n    cpes: [\"cpe:2.3:a:nginx:nginx\"]\n"
	for name, doc := range map[string]string{
		"unknown top key":      "databse: x\n" + base,
		"unknown product key":  "products:\n  - name: nginx\n    cpe: [x]\n",
		"no products":          "first_run_days: 3\n",
		"secret in a setting":  base + "notifiers:\n  ntfy:\n    _token: abc\n",
		"value in an _env key": base + "notifiers:\n  mastodon:\n    token_env: \"abc def secret\"\n",
		"unknown source":       base + "sources:\n  osv: {}\n",
		"bad regex":            "products:\n  - name: x\n    kev: [\"(\"]\n",
		"two documents":        base + "---\n" + base,
		"an old variable name": base + "notifiers:\n  mastodon:\n    token_env: CVE_WATCH_GITHUB_TOKEN\n",
	} {
		if _, err := ParseConfig("rastreia.yaml", []byte(doc)); err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), "secret") && strings.Contains(err.Error(), "abc def") {
			t.Errorf("%s: the error repeats the value: %v", name, err)
		}
	}
}

// 1.0 reads YAML only: a .toml file is refused at once, with what to do, whatever it holds;
// RASTREIA_DB wins over the file, and CVE_WATCH_DB is no longer read (decision 0015).
func TestTOMLRefused(t *testing.T) {
	t.Setenv("RASTREIA_DB", "")
	t.Setenv("CVE_WATCH_DB", "")
	doc := "[[products]]\nname = \"nginx\"\ncpes = [\"cpe:2.3:a:f5:nginx\"]\n"
	p := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(p, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, f := range []func() error{
		func() error { _, err := ParseConfig("config.toml", []byte(doc)); return err },
		func() error { _, err := LoadConfig(p); return err },
		func() error { _, err := LoadConfig(filepath.Join(t.TempDir(), "missing.toml")); return err },
	} {
		if err := f(); err == nil || !strings.Contains(err.Error(), "TOML is no longer read") || !strings.Contains(err.Error(), "config import") {
			t.Fatalf("toml: %v", err)
		}
	}
	if _, err := ParseConfig("rastreia.conf", []byte(doc)); err == nil || !strings.Contains(err.Error(), ".yaml") {
		t.Fatalf("other name: %v", err)
	}
	y := "products:\n  - name: nginx\n    cpes: [\"cpe:2.3:a:f5:nginx\"]\n"
	t.Setenv("CVE_WATCH_DB", "/tmp/old.db")
	if c, err := ParseConfig("rastreia.yaml", []byte(y)); err != nil || c.Database != "cve-watch.db" {
		t.Fatalf("the old name was read: %v %v", c, err)
	}
	t.Setenv("RASTREIA_DB", "/tmp/new.db")
	if c, err := ParseConfig("rastreia.yaml", []byte(y)); err != nil || c.Database != "/tmp/new.db" {
		t.Fatalf("database %v %v", c, err)
	}
}
