package main

import (
	"bytes"
	"fmt"
	"log"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"gitlab.gutocarvalho.net/open/base/goweb/auth"
	"gitlab.gutocarvalho.net/open/vigia/rastreia/internal/store"
	"gitlab.gutocarvalho.net/open/vigia/rastreia/internal/watch"
)

// clearAppEnv unsets every rastreia variable under both names for the test.
func clearAppEnv(t *testing.T) {
	t.Helper()
	for _, s := range watch.AppVars {
		t.Setenv(watch.EnvPrefix+s, "")
		t.Setenv(watch.OldPrefix+s, "")
	}
	t.Setenv("RASTREIA_CONFIG", "")
}

// prodEnv is the panel's environment as infra-config's web-setup.sh writes it today (web.env +
// db.env, old names), with test values; auth.yaml (prodAuthYAML) for the vigia shape.
func prodEnv(t *testing.T, dir string, vigia bool) map[string]string {
	t.Helper()
	e := map[string]string{
		"CVE_WATCH_AUTH":            "local",
		"CVE_WATCH_TOTP_LEVEL":      "off",
		"CVE_WATCH_BASE_URL":        "https://rastreia.example",
		"CVE_WATCH_SECRET":          strings.Repeat("s", 40),
		"CVE_WATCH_AUTH_KEY":        strings.Repeat("k", 40),
		"CVE_WATCH_TRUSTED_PROXIES": "10.99.0.0/24",
		"CVE_WATCH_DB":              filepath.Join(dir, "cve-watch.db"),
		"CVE_WATCH_DATA":            dir,
		"CVE_WATCH_FAMILY":          "gcn",
		"CVE_WATCH_LANG":            "pt",
		"CVE_WATCH_TZ":              "America/Manaus",
		"CVE_WATCH_NVD_API_KEY":     "nvd-test-key",
	}
	if vigia {
		authFile := filepath.Join(dir, "auth.yaml")
		yml := `auth:
  providers:
    - id: local
      type: local
      label: Conta local
      users_file: ` + filepath.Join(dir, "users.json") + `
      totp_level: "off"
      trusted_proxies: ["10.99.0.0/24"]
    - id: vigia
      type: oidc
      label: Vigia
      issuer: https://central.vigia.example
      client_id_env: CVE_WATCH_LOGIN_CLIENT_ID
      client_secret_env: CVE_WATCH_LOGIN_CLIENT_SECRET
      scopes: [openid, profile, email]
      roles_claim: "urn:zitadel:iam:org:project:1:roles"
      roles_org: "2"
      roles: {owner: admin, admin: admin, editor: editor, viewer: viewer}
      end_session: true
`
		if err := os.WriteFile(authFile, []byte(yml), 0o600); err != nil {
			t.Fatal(err)
		}
		delete(e, "CVE_WATCH_AUTH")
		delete(e, "CVE_WATCH_TOTP_LEVEL")
		e["CVE_WATCH_AUTH_CONFIG"] = authFile
		e["CVE_WATCH_LOGIN_CLIENT_ID"] = "client-id"
		e["CVE_WATCH_LOGIN_CLIENT_SECRET"] = "client-secret"
	}
	return e
}

func setEnv(t *testing.T, e map[string]string) {
	t.Helper()
	for k, v := range e {
		t.Setenv(k, v)
	}
}

// snapshot is what a panel config amounts to: every setting the server uses, the sign-in's
// identity included (files, provider types and levels, proxies). Secrets as their length.
func snapshot(t *testing.T, c config) string {
	t.Helper()
	ps := c.auth.Providers
	if len(ps) == 0 && c.auth.Provider != nil {
		ps = []auth.Provider{c.auth.Provider}
	}
	var provs []string
	for _, p := range ps {
		switch p := p.(type) {
		case *auth.Local:
			provs = append(provs, fmt.Sprintf("local id=%s users=%s totp=%v proxies=%v", p.ID, usersPath(p), p.RequireTOTP, p.TrustedProxies))
		case *auth.OIDC:
			provs = append(provs, fmt.Sprintf("oidc id=%s %s client=%d secret=%d end=%v", p.ID, p.Issuer, len(p.ClientID), len(p.ClientSecret), p.EndSession))
		default:
			provs = append(provs, fmt.Sprintf("%T", p))
		}
	}
	return fmt.Sprintf("listen=%s lang=%s family=%s db=%s data=%s tz=%s nvd=%d gh=%d base=%s secret=%d ttl=%s sessions=%s roles=%v providers=%v tokens=%s/%s proxies=%v",
		c.listen, c.lang, c.family, c.db, c.data, c.tz, len(c.keys.NVD), len(c.keys.GitHub), c.auth.BaseURL, len(c.auth.Secret),
		c.auth.SessionTTL, c.auth.SessionsFile, c.auth.Roles, provs, c.tokens.Prefix, filepath.Base(c.tokens.Path), c.tokens.TrustedProxies)
}

// TestProductionIdentity: 0.25 on today's production environment (old names, both sign-in
// shapes) builds the panel 0.24.3 built: the same files, provider, levels, proxies, the same
// token prefix and cookie names. Pinned as literals, not only compared with each other.
func TestProductionIdentity(t *testing.T) {
	for _, vigia := range []bool{false, true} {
		t.Run(fmt.Sprint("vigia=", vigia), func(t *testing.T) {
			clearAppEnv(t)
			dir := t.TempDir()
			setEnv(t, prodEnv(t, dir, vigia))
			c, err := loadConfig()
			if err != nil {
				t.Fatal(err)
			}
			if c.listen != ":8080" || c.lang != "pt" || c.family != "gcn" || c.data != dir || c.tz.String() != "America/Manaus" || c.keys.NVD != "nvd-test-key" || c.keys.GitHub != "" {
				t.Fatalf("settings: %s", snapshot(t, c))
			}
			if c.auth.BaseURL != "https://rastreia.example" || c.auth.SessionsFile != filepath.Join(dir, "sessions.json") {
				t.Fatalf("sign-in: %s", snapshot(t, c))
			}
			if c.tokens.Prefix != "cve-watch" || c.tokens.Path != filepath.Join(dir, "tokens.json") || fmt.Sprint(c.tokens.TrustedProxies) != "[10.99.0.0/24]" {
				t.Fatalf("API tokens: %s", snapshot(t, c))
			}
			l, ok := localProvider(c.auth)
			if !ok || usersPath(l) != filepath.Join(dir, "users.json") || l.RequireTOTP != auth.TOTPOff || fmt.Sprint(l.TrustedProxies) != "[10.99.0.0/24]" {
				t.Fatalf("local accounts: %s", snapshot(t, c))
			}
			if vigia && len(c.auth.Providers) != 2 {
				t.Fatalf("auth.yaml providers: %s", snapshot(t, c))
			}
			// the same sign-in 0.24.3 built with its own call, field by field (secrets compared,
			// never printed)
			old, err := auth.FromEnv("CVE_WATCH", os.Getenv, dir)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(old.Secret, c.auth.Secret) || fmt.Sprint(old.GlobalAdmins) != fmt.Sprint(c.auth.GlobalAdmins) || old.SessionTTL != c.auth.SessionTTL || old.SessionsFile != c.auth.SessionsFile {
				t.Fatal("sign-in differs from 0.24.3's")
			}
			ol, _ := localProvider(old)
			if !bytes.Equal(ol.Key, l.Key) || ol.RequireTOTP != l.RequireTOTP || usersPath(ol) != usersPath(l) || ol.ID != l.ID {
				t.Fatal("local provider differs from 0.24.3's (TOTP sealing key, level, file or id)")
			}
			// every rastreia variable goweb asks for has its old name behind it
			var asked []string
			ask := func(k string) string { asked = append(asked, k); return watch.AppEnv(os.Getenv)(k) }
			if _, err := loadConfigFrom(ask); err != nil {
				t.Fatal(err)
			}
			for _, k := range asked {
				if strings.HasPrefix(k, watch.EnvPrefix) && !watch.IsAppVar(k) {
					t.Errorf("%s is read without its old name (add it to watch.AppVars)", k)
				}
			}
			tmpl, err := parseTemplates()
			if err != nil {
				t.Fatal(err)
			}
			st, err := store.Open(c.db, false)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { st.Close() })
			s, err := newServer(c, tmpl, st)
			if err != nil {
				t.Fatal(err)
			}
			// the cookie names: __Host-rastreia* since 0.17 (newServer's app name), whatever the prefix
			rec := serveOnce(s, "GET", "/login")
			if cs := rec.Header().Values("Set-Cookie"); !slices.ContainsFunc(cs, func(v string) bool { return strings.HasPrefix(v, "__Host-rastreia") }) {
				t.Fatalf("cookies %v", cs)
			}
		})
	}
}

// TestOldNames: RASTREIA_X first, CVE_WATCH_X behind it, names that are not rastreia's own
// read exactly; the deprecation lists the old names in use, once, without values.
func TestOldNames(t *testing.T) {
	m := map[string]string{"CVE_WATCH_LANG": "pt", "RASTREIA_FAMILY": "bolha", "CVE_WATCH_FAMILY": "gcn",
		"CVE_WATCH_LOGIN_CLIENT_ID": "id", "RASTREIA_DB": ""}
	get := watch.AppEnv(func(k string) string { return m[k] })
	for k, want := range map[string]string{
		"RASTREIA_LANG": "pt", "CVE_WATCH_LANG": "pt", "RASTREIA_FAMILY": "bolha", "CVE_WATCH_FAMILY": "bolha",
		"CVE_WATCH_LOGIN_CLIENT_ID": "id", "RASTREIA_LOGIN_CLIENT_ID": "", "RASTREIA_DB": "",
	} {
		if got := get(k); got != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}
	used, ignored := watch.OldNames([]string{"CVE_WATCH_LANG=pt", "RASTREIA_FAMILY=bolha", "CVE_WATCH_FAMILY=gcn", "CVE_WATCH_LOGIN_CLIENT_ID=x", "CVE_WATCH_TZ="})
	if fmt.Sprint(used) != "[CVE_WATCH_LANG]" || fmt.Sprint(ignored) != "[CVE_WATCH_FAMILY]" {
		t.Fatalf("used %v ignored %v", used, ignored)
	}

	clearAppEnv(t)
	t.Setenv("CVE_WATCH_SECRET", "a-secret-value-never-logged")
	t.Setenv("CVE_WATCH_LANG", "pt")
	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	oldNamesOnce = sync.Once{}
	logOldNames()
	logOldNames()
	out := buf.String()
	if strings.Count(out, "deprecated variables in use") != 1 || !strings.Contains(out, "CVE_WATCH_LANG") || !strings.Contains(out, "CVE_WATCH_SECRET") || strings.Contains(out, "never-logged") {
		t.Fatalf("deprecation log: %q", out)
	}
}

// TestNewNamesEqualOldNames: the production environment under the new names builds the same
// panel as under the old ones.
func TestNewNamesEqualOldNames(t *testing.T) {
	for _, vigia := range []bool{false, true} {
		clearAppEnv(t)
		dir := t.TempDir()
		e := prodEnv(t, dir, vigia)
		setEnv(t, e)
		old, err := loadConfig()
		if err != nil {
			t.Fatal(err)
		}
		clearAppEnv(t)
		for k, v := range e {
			if watch.IsAppVar(k) {
				t.Setenv(watch.EnvPrefix+strings.TrimPrefix(k, watch.OldPrefix), v)
			}
		}
		renamed, err := loadConfig()
		if err != nil {
			t.Fatal(err)
		}
		if a, b := snapshot(t, old), snapshot(t, renamed); a != b {
			t.Fatalf("vigia=%v:\nold %s\nnew %s", vigia, a, b)
		}
	}
}

// writeConfig writes a rastreia.yaml with one product and the panel section given.
func writeConfig(t *testing.T, path, panel string) {
	t.Helper()
	// production's shape: the worker's sections name variables the panel does not have
	body := "products:\n  - name: nginx\n    cpes: [\"cpe:2.3:a:f5:nginx\"]\nheartbeat:\n  url_env: CVEWATCH_KUMA_PUSH_URL\n" +
		"sources:\n  nvd:\n    api_key_env: NVD_API_KEY\n  ghsa:\n    token_env: GITHUB_TOKEN\n  kev: {}\n" +
		"notifiers:\n  mastodon:\n    instance: https://m.example\n    token_env: CVEWATCH_MASTODON_TOKEN\n" +
		"vigia_central:\n  url: https://app.vigia.example\n  token_env: VIGIA_CENTRAL_TOKEN\n" + panel
	tmp := path + ".new"
	if err := os.WriteFile(tmp, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, path); err != nil {
		t.Fatal(err)
	}
}

// prodPanel is the panel section an operator writes from today's web.env (CHANGELOG 0.25.0,
// "Adopting the file").
func prodPanel(dir string, vigia bool) string {
	p := `panel:
  base_url: https://rastreia.example
  lang: pt
  family: gcn
  timezone: America/Manaus
  trusted_proxies: [10.99.0.0/24]
  nvd_api_key_env: CVE_WATCH_NVD_API_KEY
  sign_in:
`
	if vigia {
		return p + "    providers_file: " + filepath.Join(dir, "auth.yaml") + "\n"
	}
	return p + "    type: local\n    local:\n      totp_level: \"off\"\n"
}

// TestFileOverEnv: the panel section written from production's web.env, with only the places
// and secrets left in the environment, builds the same panel as the environment alone; and a
// key the file sets wins over its variable, old or new name.
func TestFileOverEnv(t *testing.T) {
	configSettle = -1
	for _, vigia := range []bool{false, true} {
		t.Run(fmt.Sprint("vigia=", vigia), func(t *testing.T) {
			clearAppEnv(t)
			dir := t.TempDir()
			e := prodEnv(t, dir, vigia)
			setEnv(t, e)
			want, err := loadConfig()
			if err != nil {
				t.Fatal(err)
			}
			for _, k := range []string{"CVE_WATCH_AUTH", "CVE_WATCH_TOTP_LEVEL", "CVE_WATCH_BASE_URL", "CVE_WATCH_TRUSTED_PROXIES",
				"CVE_WATCH_FAMILY", "CVE_WATCH_LANG", "CVE_WATCH_TZ", "CVE_WATCH_AUTH_CONFIG"} {
				t.Setenv(k, "")
			}
			path := filepath.Join(dir, "conf", "rastreia.yaml")
			if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
				t.Fatal(err)
			}
			writeConfig(t, path, prodPanel(dir, vigia))
			t.Setenv("RASTREIA_CONFIG", path)
			got, st, cf, err := startConfig()
			if err != nil {
				t.Fatal(err)
			}
			defer st.Close()
			if a, b := snapshot(t, want), snapshot(t, got); a != b {
				t.Fatalf("\nenv  %s\nfile %s", a, b)
			}
			if left := cf.settings().envOnly(watch.AppEnv(os.Getenv)); len(left) != 0 {
				t.Fatalf("settings still from the environment: %v", left)
			}

			// the file wins over a variable under either name
			t.Setenv("CVE_WATCH_LANG", "en")
			t.Setenv("RASTREIA_FAMILY", "bolha")
			c, err := cf.settings().check(watch.AppEnv(os.Getenv))
			if err != nil || c.lang != "pt" || c.family != "gcn" {
				t.Fatalf("file over env: %v %s", err, snapshot(t, c))
			}
		})
	}
}

// TestEnvAliasRefused: a panel *_env key names its own variable (new or old name), a variable
// outside rastreia's, or the one its source names (the same NVD key, the same GitHub token).
// Never another rastreia variable, the central's token, the worker's other secrets or a
// variable a second key names; and the error never shows a value.
func TestEnvAliasRefused(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "rastreia.yaml")
	parse := func(panel string) error {
		writeConfig(t, path, panel)
		b, _ := os.ReadFile(path)
		_, err := parseConfigFile(path, b)
		return err
	}
	for _, ok := range []string{
		"panel:\n  nvd_api_key_env: RASTREIA_NVD_API_KEY\n",
		"panel:\n  nvd_api_key_env: CVE_WATCH_NVD_API_KEY\n",
		"panel:\n  nvd_api_key_env: NVD_API_KEY\n", // the source's: the same key
		"panel:\n  github_token_env: PANEL_GITHUB\n  sign_in:\n    client_secret_env: LOGIN_SECRET\n",
	} {
		if err := parse(ok); err != nil {
			t.Errorf("%q refused: %v", ok, err)
		}
	}
	for panel, want := range map[string]string{
		"panel:\n  nvd_api_key_env: RASTREIA_SECRET\n":                      "rastreia's own variable",
		"panel:\n  github_token_env: CVE_WATCH_DB\n":                        "rastreia's own variable",
		"panel:\n  sign_in:\n    client_secret_env: RASTREIA_WORKER_KEY\n":  "rastreia's own variable",
		"panel:\n  github_token_env: RASTREIA_NVD_API_KEY\n":                "rastreia's own variable",
		"panel:\n  github_token_env: VIGIA_CENTRAL_TOKEN\n":                 "central platform",
		"panel:\n  github_token_env: CVEWATCH_MASTODON_TOKEN\n":             "worker's secret for notifiers.mastodon.token_env",
		"panel:\n  github_token_env: NVD_API_KEY\n":                         "worker's secret for sources.nvd.api_key_env",
		"panel:\n  nvd_api_key_env: X_KEY\n  github_token_env: X_KEY\n":     "already named by panel.nvd_api_key_env",
		"panel:\n  nvd_api_key_env: \"abc def s3cret\"\n":                   "not a variable name",
		"panel:\n  langg: pt\n":                                             "langg",
		"panel:\n  lang: \"\"\n":                                            "panel.lang: empty",
		"panel:\n  trusted_proxies: [\"10.0.0.0/8\", \"not-an-address\"]\n": "entry 2",
		"panel:\n  sign_in:\n    roles: [\"Admins=boss\"]\n":                "entry 1",
	} {
		err := parse(panel)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", panel, err, want)
		}
		if err != nil && (strings.Contains(err.Error(), "s3cret") || strings.Contains(err.Error(), "boss")) {
			t.Errorf("a value in the error: %v", err)
		}
	}
	// the worker refuses a mistyped panel key, and a pasted secret, as the panel does
	for _, panel := range []string{"panel:\n  langg: pt\n", "panel:\n  nvd_api_key_env: \"abc def\"\n"} {
		writeConfig(t, path, panel)
		if _, err := watch.LoadConfig(path); err == nil {
			t.Errorf("the worker accepted %q", panel)
		}
	}
	// a value check with the environment names the key, never the value
	clearAppEnv(t)
	setEnv(t, prodEnv(t, dir, false))
	writeConfig(t, path, "panel:\n  timezone: Mars/s3cret\n")
	b, _ := os.ReadFile(path)
	f, err := parseConfigFile(path, b)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.check(watch.AppEnv(os.Getenv)); err == nil || !strings.Contains(err.Error(), "panel.timezone") || strings.Contains(err.Error(), "s3cret") {
		t.Fatalf("timezone: %v", err)
	}
}

// TestReload: lang changes at once, other keys are named as waiting for a restart, a broken
// file is refused and the one in force stays. A file the worker accepts but the panel refuses
// (a value only the panel checks) never becomes the panel's copy, and the panel restarts on its
// own last good copy, not the worker's.
func TestReload(t *testing.T) {
	configSettle = -1
	clearAppEnv(t)
	dir := t.TempDir()
	e := prodEnv(t, dir, false)
	setEnv(t, e)
	path := filepath.Join(dir, "rastreia.yaml")
	writeConfig(t, path, "panel:\n  lang: en\n")
	t.Setenv("RASTREIA_CONFIG", path)
	cfg, st, cf, err := startConfig()
	if err != nil {
		t.Fatal(err)
	}
	tmpl, _ := parseTemplates()
	s, err := newServer(cfg, tmpl, st)
	if err != nil {
		t.Fatal(err)
	}
	if s.liveLang() != "en" {
		t.Fatal("start lang")
	}
	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	reload := func() error {
		changed, err := cf.rl.Check()
		if changed {
			s.applyConfig(cf, cf.settings())
		}
		return err
	}
	writeConfig(t, path, "panel:\n  lang: pt\n  family: bolha\n")
	if err := reload(); err != nil || s.liveLang() != "pt" {
		t.Fatalf("lang not live: %v %s", err, s.liveLang())
	}
	if !strings.Contains(buf.String(), "restart to apply panel.family") {
		t.Fatalf("log: %q", buf.String())
	}
	writeConfig(t, path, "panel:\n  lang: fr\n")
	if err := reload(); err == nil || s.liveLang() != "pt" {
		t.Fatalf("a bad lang replaced the one in force: %v %s", err, s.liveLang())
	}
	// the worker takes this one (it never checks the panel's values), the panel does not
	writeConfig(t, path, "panel:\n  lang: en\n  timezone: Mars/Olympus\n")
	if _, err := watch.LoadConfig(path); err != nil {
		t.Fatal(err)
	}
	if err := reload(); err == nil || s.liveLang() != "pt" {
		t.Fatalf("panel accepted a bad time zone: %v", err)
	}
	if err := st.LastGood().SaveLastGood([]byte("worker's copy")); err != nil { // the worker's slot
		t.Fatal(err)
	}
	st.Close()
	cfg, st, _, err = startConfig() // a restart on that file: the panel's own last good copy
	if err != nil {
		t.Fatalf("restart on a file the panel refuses: %v", err)
	}
	defer st.Close()
	if cfg.lang != "pt" || cfg.family != "bolha" {
		t.Fatalf("restart did not use the panel's last good copy: %s", snapshot(t, cfg))
	}
	if b, _ := st.LastGood().LoadLastGood(); string(b) != "worker's copy" {
		t.Fatalf("the panel wrote the worker's slot: %q", b)
	}
}

// TestConfigFile: config.example.yaml passes every check as it is (with the two fixed secrets
// set), sets every panel key (providers_file as a commented alternative), and the worker loads
// it.
func TestConfigFile(t *testing.T) {
	b, err := os.ReadFile("config.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	// as it is: a working panel (local accounts) once base_url is yours
	clearAppEnv(t)
	dir := t.TempDir()
	t.Setenv("RASTREIA_DATA", dir)
	t.Setenv("RASTREIA_SECRET", strings.Repeat("s", 32))
	t.Setenv("RASTREIA_AUTH_KEY", strings.Repeat("k", 32))
	f, err := parseConfigFile("config.example.yaml", b)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.check(watch.AppEnv(os.Getenv)); err != nil {
		t.Fatal(err)
	}
	// providers_file is the commented alternative to type and the per-provider keys
	const alt = "    # providers_file: "
	if !bytes.Contains(b, []byte(alt)) {
		t.Fatal("config.example.yaml lacks the commented providers_file")
	}
	if f, err = parseConfigFile("config.example.yaml", bytes.Replace(b, []byte(alt), []byte("    providers_file: "), 1)); err != nil {
		t.Fatal(err)
	}
	for _, k := range fileKeys {
		if !f.has(k.env) {
			t.Errorf("config.example.yaml lacks %s", k.key)
		}
	}
	if !reflect.DeepEqual(f.keys(), keysOf(fileKeys)) {
		t.Errorf("keys %v", f.keys())
	}
	if _, err := watch.LoadConfig("config.example.yaml"); err != nil {
		t.Fatal(err)
	}
}

func keysOf(ks []fileKey) []string {
	var out []string
	for _, k := range ks {
		out = append(out, k.key)
	}
	return out
}

// TestUserCLIReadsFile: with RASTREIA_CONFIG, `rastreia user` manages the accounts file the
// panel section names, as the server would sign in with it.
func TestUserCLIReadsFile(t *testing.T) {
	configSettle = -1
	clearAppEnv(t)
	dir := t.TempDir()
	users := filepath.Join(dir, "team.json")
	path := filepath.Join(dir, "rastreia.yaml")
	writeConfig(t, path, "panel:\n  sign_in:\n    type: local\n    local:\n      users_file: "+users+"\n      totp_level: \"off\"\n")
	t.Setenv("RASTREIA_CONFIG", path)
	t.Setenv("RASTREIA_DATA", dir)
	t.Setenv("RASTREIA_DB", filepath.Join(dir, "r.db"))
	t.Setenv("CVE_WATCH_AUTH_KEY", strings.Repeat("k", 32))
	get, err := commandGetenv()
	if err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	if err := userCLI([]string{"add", "ana", "admin", "--password-stdin"}, get, strings.NewReader("a good long password\n"), &out); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(users); err != nil {
		t.Fatalf("the account is not in the file's users_file: %v", err)
	}
}

func usersPath(l *auth.Local) string {
	if f, ok := l.Store.(*auth.FileStore); ok {
		return f.Path
	}
	return fmt.Sprintf("%T", l.Store)
}

// serveOnce runs one request through the server's routes.
func serveOnce(s *server, method, path string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	s.routes().ServeHTTP(rec, httptest.NewRequest(method, "https://rastreia.example"+path, nil))
	return rec
}

// TestPanelLastGoodBothDatabases: the panel's copy round-trips on SQLite and PostgreSQL, the
// commands' read-only view never writes it, and the worker's slot is another one.
func TestPanelLastGoodBothDatabases(t *testing.T) {
	st := testDB(t)
	lg := panelLastGood{st: st}
	if b, err := lg.LoadLastGood(); err != nil || b != nil {
		t.Fatalf("empty: %q %v", b, err)
	}
	body := []byte("panel:\n  lang: pt\n")
	if err := lg.SaveLastGood(body); err != nil {
		t.Fatal(err)
	}
	if err := (panelLastGood{st: st, readOnly: true}).SaveLastGood([]byte("other")); err != nil {
		t.Fatal(err)
	}
	if b, err := lg.LoadLastGood(); err != nil || !bytes.Equal(b, body) {
		t.Fatalf("round trip: %q %v", b, err)
	}
	if b, _ := st.LastGood().LoadLastGood(); b != nil {
		t.Fatalf("the worker's slot got the panel's copy: %q", b)
	}
}
