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

// The YAML example and the TOML example are the same configuration, and `config import`'s
// output loads back to it.
func TestYAMLMatchesTOML(t *testing.T) {
	t.Setenv("CVE_WATCH_DB", "")
	fromTOML, err := LoadConfig("../../config.example.toml")
	if err != nil {
		t.Fatal(err)
	}
	fromYAML, err := LoadConfig("../../config.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if asJSON(t, fromTOML) != asJSON(t, fromYAML) {
		t.Fatalf("examples differ:\nTOML %s\nYAML %s", asJSON(t, fromTOML), asJSON(t, fromYAML))
	}
	b, err := fromTOML.YAML()
	if err != nil {
		t.Fatal(err)
	}
	back, err := ParseConfig("rastreia.yaml", b)
	if err != nil || asJSON(t, back) != asJSON(t, fromTOML) {
		t.Fatalf("import does not round-trip: %v", err)
	}
	// the typed helpers read YAML numbers like TOML's
	if fromYAML.Source("nvd").Int("max_age_days", 0) != 90 || fromYAML.Notifiers["mastodon"].Int("max_chars", 0) != 500 {
		t.Fatal("Int on YAML values")
	}
}

func TestYAMLRefusals(t *testing.T) {
	t.Setenv("CVE_WATCH_DB", "")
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
	} {
		if _, err := ParseConfig("rastreia.yaml", []byte(doc)); err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), "secret") && strings.Contains(err.Error(), "abc def") {
			t.Errorf("%s: the error repeats the value: %v", name, err)
		}
	}
}

// A DSN in CVE_WATCH_DB never goes into the YAML that `config import` prints.
func TestYAMLLeavesTheDSNOut(t *testing.T) {
	pass := "not" + "-a-real-one" // built, so secret scanners do not flag the fixture
	t.Setenv("CVE_WATCH_DB", "postgres://rastreia:"+pass+"@pg:5432/rastreia")
	p := filepath.Join(t.TempDir(), "c.toml")
	if err := os.WriteFile(p, []byte("[[products]]\nname = \"x\"\nkeywords = [\"x\"]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := LoadConfig(p)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := c.YAML()
	if strings.Contains(string(b), pass) || strings.Contains(string(b), "postgres://") {
		t.Fatalf("DSN in the output:\n%s", b)
	}
}

// vigia_central (decision 0012): the same table in YAML and TOML, checked by goweb/report,
// and kept through `rastreia config import` (YAML()).
func TestVigiaCentral(t *testing.T) {
	yamlDoc := "products:\n  - name: nginx\n    cpes: ['cpe:2.3:a:f5:nginx']\nvigia_central:\n  url: https://app.vigia.example\n  token_env: VIGIA_CENTRAL_TOKEN\n"
	tomlDoc := "[[products]]\nname = \"nginx\"\ncpes = [\"cpe:2.3:a:f5:nginx\"]\n\n[vigia_central]\nurl = \"https://app.vigia.example\"\ntoken_env = \"VIGIA_CENTRAL_TOKEN\"\n"
	y, err := ParseConfig("rastreia.yaml", []byte(yamlDoc))
	if err != nil {
		t.Fatal(err)
	}
	tm, err := ParseConfig("config.toml", []byte(tomlDoc))
	if err != nil {
		t.Fatal(err)
	}
	if !y.Central().Enabled() || y.Central() != tm.Central() || y.Central().TokenEnv != "VIGIA_CENTRAL_TOKEN" {
		t.Fatalf("yaml %+v toml %+v", y.Central(), tm.Central())
	}
	out, err := tm.YAML()
	if err != nil {
		t.Fatal(err)
	}
	back, err := ParseConfig("rastreia.yaml", out)
	if err != nil || back.Central() != tm.Central() {
		t.Fatalf("config import lost vigia_central: %v\n%s", err, out)
	}
	if none, _ := ParseConfig("rastreia.yaml", []byte("products:\n  - name: nginx\n    cpes: ['cpe:2.3:a:f5:nginx']\n")); none.Central().Enabled() {
		t.Fatal("reporting on without the key")
	}
	for _, bad := range []string{
		"vigia_central:\n  url: http://app.vigia.example\n  token_env: VIGIA_CENTRAL_TOKEN\n", // plain http to a public host
		"vigia_central:\n  url: https://app.vigia.example\n",                                  // no token_env
		"vigia_central:\n  url: https://app.vigia.example\n  token_env: MY_TOKEN\n",           // not VIGIA_CENTRAL_
		"vigia_central:\n  url: https://app.vigia.example\n  token_env: vo1_abcdef\n",         // a pasted token
		"vigia_central:\n  token_env: VIGIA_CENTRAL_TOKEN\n",                                  // no url
	} {
		doc := "products:\n  - name: nginx\n    cpes: ['cpe:2.3:a:f5:nginx']\n" + bad
		if _, err := ParseConfig("rastreia.yaml", []byte(doc)); err == nil {
			t.Errorf("accepted:\n%s", bad)
		} else if strings.Contains(err.Error(), "vo1_") {
			t.Errorf("the error shows the value: %v", err)
		}
	}
}
