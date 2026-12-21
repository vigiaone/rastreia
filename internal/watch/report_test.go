package watch

import (
	"strings"
	"testing"
)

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
