package main

import (
	"bytes"
	"fmt"
	"log"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"gitlab.gutocarvalho.net/open/base/goweb/auth"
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
	t.Setenv(authDBEnv, "")
}

// prodEnv is the panel's environment as infra-config's web-setup.sh writes it (web.env +
// db.env: secrets and places only), with test values; for the vigia shape, auth.yaml with the
// two variables it names, still under the names it chose in 0.24 (CVE_WATCH_LOGIN_*: a
// configuration's choice, read as written, never refused).
func prodEnv(t *testing.T, dir string, vigia bool) map[string]string {
	t.Helper()
	e := map[string]string{
		"RASTREIA_SECRET":      strings.Repeat("s", 40),
		"RASTREIA_AUTH_KEY":    strings.Repeat("k", 40),
		"RASTREIA_DB":          filepath.Join(dir, "cve-watch.db"),
		"RASTREIA_DATA":        dir,
		"RASTREIA_NVD_API_KEY": "nvd-test-key",
	}
	if vigia {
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
		if err := os.WriteFile(filepath.Join(dir, "auth.yaml"), []byte(yml), 0o600); err != nil {
			t.Fatal(err)
		}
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

func environ(e map[string]string) []string {
	var out []string
	for k, v := range e {
		out = append(out, k+"="+v)
	}
	return out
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

// TestRetiredEnv: 1.0 refuses to start on a variable it no longer reads, every one named at
// once with what to do, never a value: the old CVE_WATCH_* names (the new name, or the key for a
// setting) and a setting's RASTREIA_* variable (its key). Production's environment passes: its
// secrets, places and the names its configuration chose (CVE_WATCH_LOGIN_*, CVEWATCH_*).
func TestRetiredEnv(t *testing.T) {
	dir := t.TempDir()
	prod := prodEnv(t, dir, true)
	prod["RASTREIA_CONFIG"] = "/etc/rastreia/rastreia.yaml"
	// checker.env, worker.env: the worker's
	for _, k := range []string{"CVEWATCH_MASTODON_TOKEN", "CVEWATCH_KUMA_PUSH_URL", "NVD_API_KEY", "GITHUB_TOKEN", "VIGIA_CENTRAL_TOKEN", "RASTREIA_WORKER_KEY", "RASTREIA_LISTEN", "RASTREIA_GITHUB_TOKEN", "RASTREIA_CLIENT_SECRET"} {
		prod[k] = "x"
	}
	if err := retiredEnv(environ(prod)); err != nil {
		t.Fatalf("production refused: %v", err)
	}
	bad := map[string]string{
		"CVE_WATCH_DB":            "postgres://u:s3cret@h/db",
		"CVE_WATCH_LANG":          "pt",
		"CVE_WATCH_SECRET":        "s3cret-s3cret-s3cret-s3cret-s3cret",
		"CVE_WATCH_AUTH_CONFIG":   "/auth/auth.yaml",
		"RASTREIA_BASE_URL":       "https://s3cret.example",
		"RASTREIA_TZ":             "America/Manaus",
		"RASTREIA_AUTH_CONFIG":    "/auth/auth.yaml",
		"RASTREIA_INSTANCE_NAME":  "s3cret-host", // 1.1: vigia_central.instance_name
		"CVE_WATCH_INSTANCE_NAME": "s3cret-host",
		"RASTREIA_FAMILY":         "",   // empty: unset
		"CVE_WATCH_TZ":            "  ", // blank: unset
	}
	err := retiredEnv(append(environ(prod), environ(bad)...))
	if err == nil {
		t.Fatal("accepted")
	}
	msg := err.Error()
	for _, want := range []string{
		"CVE_WATCH_DB is no longer read: rename it to RASTREIA_DB",
		"CVE_WATCH_SECRET is no longer read: rename it to RASTREIA_SECRET",
		"CVE_WATCH_LANG is no longer read: set panel.lang in rastreia.yaml",
		"CVE_WATCH_AUTH_CONFIG is no longer read: set panel.sign_in.providers_file in rastreia.yaml",
		"RASTREIA_BASE_URL is no longer read: set panel.base_url in rastreia.yaml",
		"RASTREIA_TZ is no longer read: set panel.timezone in rastreia.yaml",
		"RASTREIA_AUTH_CONFIG is no longer read: set panel.sign_in.providers_file in rastreia.yaml",
		"RASTREIA_INSTANCE_NAME is no longer read: set vigia_central.instance_name in rastreia.yaml",
		"CVE_WATCH_INSTANCE_NAME is no longer read: set vigia_central.instance_name in rastreia.yaml",
	} {
		if !strings.Contains(msg, want) {
			t.Errorf("missing %q in\n%s", want, msg)
		}
	}
	for _, never := range []string{"s3cret", "FAMILY", "CVE_WATCH_TZ", "LOGIN", "CVEWATCH", "NVD_API_KEY", "WORKER_KEY"} {
		if strings.Contains(msg, never) {
			t.Errorf("%q in\n%s", never, msg)
		}
	}
	// the old name is refused even with the new one beside it: a leftover is never ignored
	if err := retiredEnv([]string{"RASTREIA_DB=a.db", "CVE_WATCH_DB=a.db"}); err == nil {
		t.Fatal("CVE_WATCH_DB beside RASTREIA_DB accepted")
	}
	// an empty RASTREIA_INSTANCE_NAME counts as unset, as before 1.1
	if err := retiredEnv([]string{"RASTREIA_INSTANCE_NAME=", "RASTREIA_INSTANCE_NAME= "}); err != nil {
		t.Fatalf("empty RASTREIA_INSTANCE_NAME refused: %v", err)
	}
	// every setting the file holds, and only those, is refused as a variable
	for _, k := range append(fileKeys[:len(fileKeys):len(fileKeys)], retiredWorker...) {
		err := retiredEnv([]string{k.env + "=x"})
		if k.secret != (err == nil) {
			t.Errorf("%s (secret %v): %v", k.env, k.secret, err)
		}
	}
}

// writeConfig writes a rastreia.yaml with one product and the panel section given.
func writeConfig(t *testing.T, path, panel string) {
	t.Helper()
	// production's shape: the worker's sections name variables the panel does not have, under
	// the names production's file chose (CVEWATCH_*: a configuration's choice, kept on purpose)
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

// prodPanel is the panel section web-setup.sh writes (step 6), with test values.
func prodPanel(dir string, vigia bool) string {
	p := `panel:
  base_url: https://rastreia.example
  lang: pt
  family: gcn
  timezone: America/Manaus
  trusted_proxies: [10.99.0.0/24]
  sign_in:
`
	if vigia {
		return p + "    providers_file: " + filepath.Join(dir, "auth.yaml") + "\n"
	}
	return p + "    type: local\n    local:\n      totp_level: \"off\"\n"
}

// TestSettingsOnlyFromFile: the settings come from the panel section alone. A setting's
// variable left in the environment changes nothing (and retiredEnv refuses it at start); a key
// the file leaves out takes its default, never the variable; a required one missing is named
// by its key. The names a providers file chose (CVE_WATCH_LOGIN_*) are read as written.
func TestSettingsOnlyFromFile(t *testing.T) {
	configSettle = -1
	for _, vigia := range []bool{false, true} {
		t.Run(fmt.Sprint("vigia=", vigia), func(t *testing.T) {
			clearAppEnv(t)
			dir := t.TempDir()
			setEnv(t, prodEnv(t, dir, vigia))
			path := filepath.Join(dir, "conf", "rastreia.yaml")
			if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
				t.Fatal(err)
			}
			writeConfig(t, path, prodPanel(dir, vigia))
			t.Setenv("RASTREIA_CONFIG", path)
			// what 0.25 still filled from the environment
			t.Setenv("RASTREIA_LANG", "en")
			t.Setenv("RASTREIA_FAMILY", "bolha")
			t.Setenv("RASTREIA_SESSION_TTL", "1h")
			t.Setenv("RASTREIA_GLOBAL_ADMINS", "mallory")
			t.Setenv("RASTREIA_OIDC_PROMPT", "none")
			c, st, _, err := startConfig()
			if err != nil {
				t.Fatal(err)
			}
			st.Close()
			if c.lang != "pt" || c.family != "gcn" || c.auth.SessionTTL == time.Hour || len(c.auth.GlobalAdmins) != 0 || c.auth.BaseURL != "https://rastreia.example" {
				t.Fatalf("a variable counted: %s", snapshot(t, c))
			}
			if vigia {
				var client string
				for _, p := range c.auth.Providers {
					if o, ok := p.(*auth.OIDC); ok {
						client = o.ClientID
					}
				}
				if client != "client-id" {
					t.Fatalf("auth.yaml's client_id_env not read: %s", snapshot(t, c))
				}
			}
		})
	}

	// no panel section: defaults, and the required base_url named by its key
	clearAppEnv(t)
	dir := t.TempDir()
	setEnv(t, prodEnv(t, dir, false))
	t.Setenv("RASTREIA_BASE_URL", "https://from-env.example")
	path := filepath.Join(dir, "rastreia.yaml")
	writeConfig(t, path, "")
	t.Setenv("RASTREIA_CONFIG", path)
	if _, _, _, err := startConfig(); err == nil || !strings.Contains(err.Error(), "panel.base_url") {
		t.Fatalf("base_url from the environment: %v", err)
	}
	writeConfig(t, path, "panel:\n  base_url: https://rastreia.example\n  sign_in: {type: local}\n")
	c, st, _, err := startConfig()
	if err != nil {
		t.Fatal(err)
	}
	st.Close()
	if c.lang != "en" || c.family != "gcn" || c.tz != time.UTC || c.listen != ":8080" {
		t.Fatalf("defaults: %s", snapshot(t, c))
	}
	// no file at all (and no last good copy in a fresh database): the panel does not start
	t.Setenv("RASTREIA_CONFIG", filepath.Join(dir, "missing.yaml"))
	t.Setenv("RASTREIA_DB", filepath.Join(dir, "fresh.db"))
	if _, _, _, err := startConfig(); err == nil || !strings.Contains(err.Error(), "missing.yaml") {
		t.Fatalf("no file: %v", err)
	}
}

// TestEnvAliasRefused: a panel *_env key names its own variable, a variable
// outside rastreia's, or the one its source names (the same NVD key, the same GitHub token).
// Never another rastreia variable (an old CVE_WATCH_* name included), the central's token, the worker's other secrets or a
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
		"panel:\n  nvd_api_key_env: CVE_WATCH_NVD_API_KEY\n":                "rastreia's own variable",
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
	if _, err := f.check(os.Getenv); err == nil || !strings.Contains(err.Error(), "panel.timezone") || strings.Contains(err.Error(), "s3cret") {
		t.Fatalf("timezone: %v", err)
	}
}

// TestReload: lang changes at once, other keys are named as waiting for a restart, a broken
// file is refused and the one in force stays. A file the worker accepts but the panel refuses
// (a value only the panel checks) never becomes the panel's copy, and the panel restarts on its
// own last good copy, not the worker's.
// reloadBase is the rest of a working panel section (TestReload changes the keys after it).
const reloadBase = "panel:\n  base_url: https://rastreia.example\n  sign_in: {type: local, local: {totp_level: \"off\"}}\n"

func TestReload(t *testing.T) {
	configSettle = -1
	clearAppEnv(t)
	dir := t.TempDir()
	e := prodEnv(t, dir, false)
	setEnv(t, e)
	path := filepath.Join(dir, "rastreia.yaml")
	writeConfig(t, path, reloadBase+"  lang: en\n")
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
	writeConfig(t, path, reloadBase+"  lang: pt\n  family: bolha\n")
	if err := reload(); err != nil || s.liveLang() != "pt" {
		t.Fatalf("lang not live: %v %s", err, s.liveLang())
	}
	if !strings.Contains(buf.String(), "restart to apply panel.family") {
		t.Fatalf("log: %q", buf.String())
	}
	writeConfig(t, path, reloadBase+"  lang: fr\n")
	if err := reload(); err == nil || s.liveLang() != "pt" {
		t.Fatalf("a bad lang replaced the one in force: %v %s", err, s.liveLang())
	}
	// the worker takes this one (it never checks the panel's values), the panel does not
	writeConfig(t, path, reloadBase+"  lang: en\n  timezone: Mars/Olympus\n")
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
	if _, err := f.check(os.Getenv); err != nil {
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

// TestAuthExample: auth.example.yaml, named by panel.sign_in.providers_file as the example
// config's comment says (/config/auth.yaml, decision 0004 of go-app-template), gives the panel
// both of its providers with the client from the two variables it names.
func TestAuthExample(t *testing.T) {
	b, err := os.ReadFile("auth.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	ex, _ := os.ReadFile("config.example.yaml")
	if !bytes.Contains(ex, []byte("# providers_file: /config/auth.yaml")) {
		t.Fatal("config.example.yaml does not point providers_file at /config/auth.yaml")
	}
	clearAppEnv(t)
	dir := t.TempDir()
	auth := filepath.Join(dir, "auth.yaml")
	if err := os.WriteFile(auth, bytes.ReplaceAll(b, []byte("/data/"), []byte(dir+"/")), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("RASTREIA_SECRET", strings.Repeat("s", 32))
	t.Setenv("RASTREIA_AUTH_KEY", strings.Repeat("k", 32))
	t.Setenv("RASTREIA_DATA", dir)
	t.Setenv("RASTREIA_DB", filepath.Join(dir, "r.db"))
	t.Setenv("RASTREIA_LOGIN_CLIENT_ID", "client-id")
	t.Setenv("RASTREIA_LOGIN_CLIENT_SECRET", "client-secret")
	path := filepath.Join(dir, "rastreia.yaml")
	writeConfig(t, path, "panel:\n  base_url: https://rastreia.example\n  sign_in:\n    providers_file: "+auth+"\n")
	t.Setenv("RASTREIA_CONFIG", path)
	c, st, _, err := startConfig()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	got := snapshot(t, c)
	for _, want := range []string{"local id=local", "oidc id=sso https://id.example.org client=9 secret=13 end=true"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in %s", want, got)
		}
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
	t.Setenv("RASTREIA_AUTH_KEY", strings.Repeat("k", 32))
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
