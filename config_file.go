package main

import (
	"errors"
	"fmt"
	"log"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gitlab.gutocarvalho.net/open/base/goweb/auth"
	"gitlab.gutocarvalho.net/open/base/goweb/confkit"
	"gitlab.gutocarvalho.net/open/vigia/rastreia/internal/store"
	"gitlab.gutocarvalho.net/open/vigia/rastreia/internal/watch"
)

// The panel's settings in rastreia.yaml (decisions 0014, 0015): the same file the worker reads,
// named by RASTREIA_CONFIG (else rastreia.yaml), with the panel's keys in its panel: section.
// Each key stands for what was once a RASTREIA_* variable and goes through the checks the
// variable did (loadConfigFrom, with the sign-in from goweb's auth.FromEnv, asked under the
// variable's name). Since 1.0 the settings come only from the file: such a variable set in the
// environment stops the process (retiredEnv), never silently ignored. Unknown keys are refused,
// by the worker too; errors name the key, never the value.
//
// Only in the environment: where the process runs and its data (RASTREIA_LISTEN, which the
// healthcheck reads; RASTREIA_DATA; RASTREIA_DB, where the file's last good copy lives;
// RASTREIA_CONFIG), the fixed secrets RASTREIA_SECRET and RASTREIA_AUTH_KEY, the worker's
// RASTREIA_WORKER_KEY, and the secrets the file's *_env keys name
// (by default the products page's RASTREIA_NVD_API_KEY and RASTREIA_GITHUB_TOKEN, the sign-in's
// RASTREIA_CLIENT_SECRET).
//
// The panel reads the file again every 30 s. lang changes at once; the rest is built at start
// and waits for a restart, which the log says. A file that does not load is refused, logged
// with the reason, and the last good one stays (kept in the database, in the panel's own slot,
// so a restart with a broken file still starts on it).

// fileKey is one key of the panel section and the variable it stands for. A secret key (*_env)
// holds the name of the variable that holds the value; the others hold the value.
type fileKey struct {
	key, env string
	secret   bool
	live     bool   // changes without a restart
	share    string // a worker key whose variable this one may name too (the same secret)
}

// fileKeys: every key, in the file's order (config.example.yaml sets them all, TestConfigFile).
var fileKeys = []fileKey{
	{key: "panel.base_url", env: "RASTREIA_BASE_URL"},
	{key: "panel.lang", env: "RASTREIA_LANG", live: true},
	{key: "panel.family", env: "RASTREIA_FAMILY"},
	{key: "panel.timezone", env: "RASTREIA_TZ"},
	{key: "panel.trusted_proxies", env: "RASTREIA_TRUSTED_PROXIES"},
	{key: "panel.nvd_api_key_env", env: "RASTREIA_NVD_API_KEY", secret: true, share: "sources.nvd.api_key_env"},
	{key: "panel.github_token_env", env: "RASTREIA_GITHUB_TOKEN", secret: true, share: "sources.ghsa.token_env"},
	{key: "panel.sign_in.type", env: "RASTREIA_AUTH"},
	{key: "panel.sign_in.providers_file", env: "RASTREIA_AUTH_CONFIG"},
	{key: "panel.sign_in.session_ttl", env: "RASTREIA_SESSION_TTL"},
	{key: "panel.sign_in.sessions_file", env: "RASTREIA_SESSIONS_FILE"},
	{key: "panel.sign_in.global_admins", env: "RASTREIA_GLOBAL_ADMINS"},
	{key: "panel.sign_in.roles", env: "RASTREIA_ROLES"},
	{key: "panel.sign_in.client_id", env: "RASTREIA_CLIENT_ID"},
	{key: "panel.sign_in.client_secret_env", env: "RASTREIA_CLIENT_SECRET", secret: true},
	{key: "panel.sign_in.oidc.issuer", env: "RASTREIA_OIDC_ISSUER"},
	{key: "panel.sign_in.oidc.scopes", env: "RASTREIA_OIDC_SCOPES"},
	{key: "panel.sign_in.oidc.roles_claim", env: "RASTREIA_OIDC_ROLES_CLAIM"},
	{key: "panel.sign_in.oidc.org_roles_claim", env: "RASTREIA_OIDC_ORG_ROLES_CLAIM"},
	{key: "panel.sign_in.oidc.roles_org", env: "RASTREIA_OIDC_ROLES_ORG"},
	{key: "panel.sign_in.oidc.end_session", env: "RASTREIA_OIDC_END_SESSION"},
	{key: "panel.sign_in.oidc.prompt", env: "RASTREIA_OIDC_PROMPT"},
	{key: "panel.sign_in.mastodon.instance", env: "RASTREIA_INSTANCE"},
	{key: "panel.sign_in.local.users_file", env: "RASTREIA_USERS_FILE"},
	{key: "panel.sign_in.local.totp_level", env: "RASTREIA_TOTP_LEVEL"},
	{key: "panel.metrics.listen", env: "RASTREIA_METRICS_LISTEN"},
	{key: "panel.feedback.show", env: "RASTREIA_FEEDBACK_SHOW"},
	{key: "panel.feedback.url", env: "RASTREIA_FEEDBACK_URL"},
	{key: "panel.feedback.help", env: "RASTREIA_FEEDBACK_HELP"},
	{key: "panel.updates.check", env: "RASTREIA_UPDATES_CHECK"},
}

// retiredWorker are the worker's former setting variables and their keys in rastreia.yaml,
// added by the optional parts that read them (report.go: vigia_central.instance_name, 1.1).
// retiredEnv refuses them as it does the panel's.
var retiredWorker []fileKey

// settingKey is the file key a former setting variable moved to (the panel's or the worker's);
// false for a secret, a place, or a name rastreia never read.
func settingKey(env string) (string, bool) {
	if k, ok := keyOf(env); ok && !k.secret {
		return k.key, true
	}
	for _, k := range retiredWorker {
		if k.env == env {
			return k.key, true
		}
	}
	return "", false
}

func keyOf(env string) (fileKey, bool) {
	for _, k := range fileKeys {
		if k.env == env {
			return k, true
		}
	}
	return fileKey{}, false
}

// fileSettings is what the panel section sets: values by variable name, and for secrets the
// name of the variable that holds them (alias). No secret value is ever held here.
type fileSettings struct {
	vals  map[string]string // RASTREIA_LANG → "en"
	alias map[string]string // RASTREIA_NVD_API_KEY → NVD_API_KEY
}

func (f fileSettings) has(env string) bool {
	_, v := f.vals[env]
	_, a := f.alias[env]
	return v || a
}

// over is what loadConfigFrom and goweb read: a setting's variable name answers the file's
// value, and nothing when the file leaves it out (never the environment); a secret's answers
// the variable the file names, else its own; anything else (RASTREIA_SECRET, RASTREIA_DATA, a
// name a providers file chooses) comes from getenv.
func (f fileSettings) over(getenv func(string) string) func(string) string {
	return func(k string) string {
		if v, ok := f.vals[k]; ok {
			return v
		}
		if n, ok := f.alias[k]; ok {
			return getenv(n)
		}
		if fk, ok := keyOf(k); ok && !fk.secret {
			return ""
		}
		return getenv(k)
	}
}

// keys are the file keys it sets, in the file's order.
func (f fileSettings) keys() []string {
	var out []string
	for _, k := range fileKeys {
		if f.has(k.env) {
			out = append(out, k.key)
		}
	}
	return out
}

// retiredEnv refuses the variables 1.0 no longer reads, every one at once, by name only (never
// a value): a setting's RASTREIA_* variable (its key in rastreia.yaml instead), and the old
// CVE_WATCH_* names (the new name, or the key). An empty variable counts as unset. Names a
// configuration chooses are never refused: CVE_WATCH_LOGIN_CLIENT_ID in a providers file is
// not one of rastreia's old names.
func retiredEnv(environ []string) error {
	var msgs []string
	for _, old := range watch.OldNames(environ) {
		s, _ := watch.OldName(old)
		if key, ok := settingKey(watch.EnvPrefix + s); ok {
			msgs = append(msgs, fmt.Sprintf("%s is no longer read: set %s in rastreia.yaml", old, key))
		} else {
			msgs = append(msgs, fmt.Sprintf("%s is no longer read: rename it to %s%s", old, watch.EnvPrefix, s))
		}
	}
	set := map[string]bool{}
	for _, kv := range environ {
		if k, v, _ := strings.Cut(kv, "="); strings.TrimSpace(v) != "" {
			set[k] = true
		}
	}
	for _, k := range append(fileKeys[:len(fileKeys):len(fileKeys)], retiredWorker...) {
		if !k.secret && set[k.env] {
			msgs = append(msgs, fmt.Sprintf("%s is no longer read: set %s in rastreia.yaml", k.env, k.key))
		}
	}
	if len(msgs) == 0 {
		return nil
	}
	return fmt.Errorf("rastreia %s refuses to start (decision 0015):\n  %s", version, strings.Join(msgs, "\n  "))
}

// parseConfigFile checks rastreia.yaml as the worker does (watch.ParseConfig: one file, the
// same acceptance) and the panel section's shape: empty values, list entries, variable names.
// The values are checked with the environment by check.
func parseConfigFile(path string, data []byte) (fileSettings, error) {
	f := fileSettings{vals: map[string]string{}, alias: map[string]string{}}
	if !watch.IsYAML(path) {
		return f, errors.New("the panel reads rastreia.yaml only: a TOML file has no panel section")
	}
	cfg, err := watch.ParseConfig(path, data)
	if err != nil {
		return f, err
	}
	p := cfg.Panel
	if p == nil {
		return f, nil // no panel section: the environment, as without a file
	}
	worker := cfg.EnvNames()
	var errs []error
	fail := func(env, why string) {
		k, _ := keyOf(env)
		errs = append(errs, fmt.Errorf("%s: %s", k.key, why))
	}
	str := func(env string, v *string) {
		if v == nil {
			return
		}
		if strings.TrimSpace(*v) == "" {
			fail(env, "empty (leave the key out instead)")
			return
		}
		f.vals[env] = strings.TrimSpace(*v)
	}
	// a list: one entry each, none empty or holding the variable's separator (sep; a space
	// for the scopes). mayBeEmpty: [] turns the setting off.
	lst := func(env, sep string, v []string, mayBeEmpty bool) {
		if v == nil {
			return
		}
		if len(v) == 0 && !mayBeEmpty {
			fail(env, "empty (leave the key out for the default)")
			return
		}
		for _, e := range v {
			if strings.TrimSpace(e) == "" || strings.Contains(e, ",") || sep == " " && strings.ContainsAny(e, " \t\r\n") {
				fail(env, "one entry per item, none empty, without the separator ("+map[string]string{",": "comma", " ": "space"}[sep]+")")
				return
			}
		}
		f.vals[env] = strings.Join(v, sep)
	}
	secret := func(env string, v *string) {
		if v == nil {
			return
		}
		k, _ := keyOf(env)
		if err := confkit.CheckEnvName(k.key, *v); err != nil {
			errs = append(errs, err)
			return
		}
		if *v == "" {
			fail(env, "empty (leave the key out to read "+env+")")
			return
		}
		// a key reads its own variable or one outside rastreia's: never another RASTREIA_*
		// (the DSN, RASTREIA_SECRET, the worker's key or another key's secret would go where
		// this one's goes: to NVD, GitHub or the sign-in provider), nor an old CVE_WATCH_*
		// name (no longer read), nor the central's token
		switch {
		case *v == env:
		case strings.HasPrefix(*v, watch.EnvPrefix) || strings.HasPrefix(*v, watch.OldPrefix):
			errs = append(errs, fmt.Errorf("%s: %s is rastreia's own variable for something else; name %s or a variable outside RASTREIA_* and CVE_WATCH_*", k.key, *v, env))
			return
		case strings.HasPrefix(*v, "VIGIA_CENTRAL_"):
			errs = append(errs, fmt.Errorf("%s: %s holds the central platform's token; name %s or another variable", k.key, *v, env))
			return
		}
		for other, name := range f.alias {
			if name == *v {
				o, _ := keyOf(other)
				errs = append(errs, fmt.Errorf("%s: %s is already named by %s; each secret needs its own variable", k.key, *v, o.key))
				return
			}
		}
		// the worker's secrets stay the worker's, but the products page's Test may use the
		// same NVD key or GitHub token as the sources (the same secret, for the same service)
		if where, ok := worker[*v]; ok && where != k.share {
			errs = append(errs, fmt.Errorf("%s: %s is the worker's secret for %s; each secret needs its own variable", k.key, *v, where))
			return
		}
		f.alias[env] = *v
	}
	str("RASTREIA_BASE_URL", p.BaseURL)
	str("RASTREIA_LANG", p.Lang)
	str("RASTREIA_FAMILY", p.Family)
	str("RASTREIA_TZ", p.TimeZone)
	if p.Metrics.Listen != "" {
		f.vals["RASTREIA_METRICS_LISTEN"] = p.Metrics.Listen
	}
	if v := p.Feedback.Show; v != nil {
		f.vals["RASTREIA_FEEDBACK_SHOW"] = strconv.FormatBool(*v)
	}
	if v := p.Feedback.URL; v != "" {
		f.vals["RASTREIA_FEEDBACK_URL"] = v
	}
	if v := p.Feedback.Help; v != "" {
		f.vals["RASTREIA_FEEDBACK_HELP"] = v
	}
	if err := p.Feedback.Check(); err != nil {
		errs = append(errs, fmt.Errorf("panel.%w", err))
	}
	if c := p.Updates.Check; c != nil {
		f.vals["RASTREIA_UPDATES_CHECK"] = strconv.FormatBool(*c)
	}
	lst("RASTREIA_TRUSTED_PROXIES", ",", p.TrustedProxies, true)
	for i, e := range p.TrustedProxies { // goweb's error quotes the entry; say which one instead
		if _, err := auth.ParseProxies(e); err != nil {
			fail("RASTREIA_TRUSTED_PROXIES", fmt.Sprintf("entry %d: an address or a CIDR range", i+1))
			break
		}
	}
	secret("RASTREIA_NVD_API_KEY", p.NVDAPIKeyEnv)
	secret("RASTREIA_GITHUB_TOKEN", p.GitHubTokenEnv)
	if a := p.SignIn; a != nil {
		str("RASTREIA_AUTH", a.Type)
		str("RASTREIA_AUTH_CONFIG", a.ProvidersFile)
		str("RASTREIA_SESSION_TTL", a.SessionTTL)
		str("RASTREIA_SESSIONS_FILE", a.SessionsFile)
		lst("RASTREIA_GLOBAL_ADMINS", ",", a.GlobalAdmins, true)
		lst("RASTREIA_ROLES", ",", a.Roles, true)
		for i, r := range a.Roles { // goweb's error names the role; say which entry instead
			if _, err := auth.ParseRoles(r); err != nil {
				fail("RASTREIA_ROLES", fmt.Sprintf("entry %d: a role as Name or Name=admin|editor|viewer", i+1))
				break
			}
		}
		str("RASTREIA_CLIENT_ID", a.ClientID)
		secret("RASTREIA_CLIENT_SECRET", a.ClientSecretEnv)
		if o := a.OIDC; o != nil {
			str("RASTREIA_OIDC_ISSUER", o.Issuer)
			lst("RASTREIA_OIDC_SCOPES", " ", o.Scopes, false)
			str("RASTREIA_OIDC_ROLES_CLAIM", o.RolesClaim)
			str("RASTREIA_OIDC_ORG_ROLES_CLAIM", o.OrgRolesClaim)
			str("RASTREIA_OIDC_ROLES_ORG", o.RolesOrg)
			if o.EndSession != nil {
				// goweb reads "on"; "off" (not "") so that false wins over the variable too
				f.vals["RASTREIA_OIDC_END_SESSION"] = map[bool]string{true: "on", false: "off"}[*o.EndSession]
			}
			str("RASTREIA_OIDC_PROMPT", o.Prompt)
		}
		if m := a.Mastodon; m != nil {
			str("RASTREIA_INSTANCE", m.Instance)
		}
		if l := a.Local; l != nil {
			str("RASTREIA_USERS_FILE", l.UsersFile)
			str("RASTREIA_TOTP_LEVEL", l.TOTPLevel)
		}
	}
	if len(errs) > 0 {
		return fileSettings{}, errs[0]
	}
	return f, nil
}

// check runs loadConfigFrom on the file over getenv: every check the variables went through. A
// variable a *_env key names may be unset, as the variable it replaces may: no key for the
// products page's Test, and the sign-in refuses a provider without its client secret itself.
func (f fileSettings) check(getenv func(string) string) (config, error) {
	c, err := loadConfigFrom(f.over(getenv))
	if err != nil {
		return c, fileError(err, f)
	}
	return c, nil
}

var (
	varName = regexp.MustCompile(`\bRASTREIA_[A-Z0-9_]+\b`)
	// a quoted value in an error ("got %q"): never echoed on the file path, it could be a secret
	// pasted under the wrong key
	quotedValue = regexp.MustCompile(`"(?:[^"\\]|\\.)*"`)
)

// fileError says loadConfigFrom's error in the file's words ("RASTREIA_LANG must be pt or en"
// → "panel.lang must be pt or en", "RASTREIA_BASE_URL is required" → "panel.base_url is
// required"), without the value. A secret's variable keeps its name unless the file names
// another one.
func fileError(err error, f fileSettings) error {
	return errors.New(quotedValue.ReplaceAllString(keyWords(err.Error(), f), "a value"))
}

// keyWords names the file's keys instead of the variables they once were, in a message.
func keyWords(msg string, f fileSettings) string {
	return varName.ReplaceAllStringFunc(msg, func(v string) string {
		if k, ok := keyOf(v); ok && (!k.secret || f.has(v)) {
			return k.key
		}
		return v
	})
}

// panelLastGood is the panel's own last good copy, in the meta table: the worker keeps its
// copy in confkit's table (one row), and the panel's acceptance also depends on its own
// environment, so one could refuse a body the other saved. readOnly: the commands read the
// copy and never write it (they check the file without the sign-in).
type panelLastGood struct {
	st       *store.Store
	readOnly bool
}

const panelLastGoodKey = "panel_config_last_good"

func (p panelLastGood) LoadLastGood() ([]byte, error) {
	v, err := p.st.Meta(panelLastGoodKey)
	if err != nil || v == "" {
		return nil, err
	}
	return []byte(v), nil
}

func (p panelLastGood) SaveLastGood(body []byte) error {
	if p.readOnly {
		return nil
	}
	return p.st.SetMeta(panelLastGoodKey, string(body))
}

// configFile is rastreia.yaml while the panel runs: the reloader, and what the process started
// with (the keys that differ from it, outside the live ones, wait for a restart).
type configFile struct {
	rl      *confkit.Reloader[fileSettings]
	started fileSettings

	mu      sync.Mutex
	pending []string
}

// configEvery is how often the file is read again; configSettle is confkit's wait before reading
// a changed file a second time (0: its default, 1 s; the tests turn it off).
var (
	configEvery  = 30 * time.Second
	configSettle time.Duration
)

// openConfigFile reads rastreia.yaml with the panel's last good copy: a start on a broken file
// starts on that copy, and says so. The server accepts a file only when it passes every check
// together with the environment, sign-in included (server true); a command checks the file's
// shape only and reads the copy without writing it.
func openConfigFile(path string, st *store.Store, server bool) (*configFile, error) {
	get := os.Getenv
	parse := func(b []byte) (fileSettings, error) {
		f, err := parseConfigFile(path, b)
		if err != nil {
			return f, err
		}
		if server {
			_, err = f.check(get)
		}
		return f, err
	}
	rl, err := confkit.NewReloader(path, confkit.Options{LastGood: panelLastGood{st: st, readOnly: !server}, Settle: configSettle}, parse)
	if err != nil {
		return nil, fmt.Errorf("RASTREIA_CONFIG %s: %v", path, err)
	}
	f, _ := rl.Current()
	return &configFile{rl: rl, started: f}, nil
}

func (c *configFile) settings() fileSettings {
	f, _ := c.rl.Current()
	return f
}

// changed records a new file and returns the keys, outside the live ones, that differ from what
// the process started with.
func (c *configFile) changed(f fileSettings) []string {
	var out []string
	for _, k := range fileKeys {
		if k.live {
			continue
		}
		a, inA := c.started.vals[k.env]
		b, inB := f.vals[k.env]
		x, inX := c.started.alias[k.env]
		y, inY := f.alias[k.env]
		if a != b || inA != inB || x != y || inX != inY {
			out = append(out, k.key)
		}
	}
	c.mu.Lock()
	c.pending = out
	c.mu.Unlock()
	return out
}

// liveLang is the language in force when the browser asks for neither pt nor en: the start's
// until a new file changes it.
func (s *server) liveLang() string {
	if l := s.lang.Load(); l != nil {
		return *l
	}
	return s.cfg.lang
}

type liveString = atomic.Pointer[string]

// applyConfig takes a new rastreia.yaml while running: lang at once, the rest named in the log
// as waiting for a restart. The reloader only hands over a file that passed check.
func (s *server) applyConfig(cf *configFile, f fileSettings) {
	c, err := f.check(os.Getenv)
	if err != nil { // the environment changed under the process: never, but say so
		log.Printf("config: new file not applied: %v", err)
		return
	}
	lang := c.lang
	s.lang.Store(&lang)
	_, st := cf.rl.Current()
	msg := fmt.Sprintf("config: %s (%s) applied: lang %s", st.Path, st.Digest, c.lang)
	if p := cf.changed(f); len(p) > 0 {
		msg += "; restart to apply " + strings.Join(p, ", ")
	}
	log.Print(msg)
}

// envDB is the database the environment names (RASTREIA_DB, else the SQLite file of
// development): with a file it opens first, as the file's last good copy lives
// there. loadConfigFrom computes the same, since the variable is not a key of the file.
func envDB() string { return env("RASTREIA_DB", "cve-watch.db") }

// startConfig opens the panel's database and reads its settings from rastreia.yaml
// (RASTREIA_CONFIG, else rastreia.yaml), with the secrets and places from the environment
// (decisions 0014, 0015): the database first, as the file's last good copy lives there.
func startConfig() (config, *store.Store, *configFile, error) {
	path := defaultConfigPath()
	st, err := store.Open(envDB(), false)
	if err != nil {
		return config{}, nil, nil, err
	}
	cf, err := openConfigFile(path, st, true)
	if err != nil {
		st.Close()
		return config{}, nil, nil, err
	}
	f := cf.settings()
	cfg, err := f.check(os.Getenv)
	if err != nil { // the reloader accepted it a moment ago: only a racing environment gets here
		st.Close()
		return cfg, nil, nil, fmt.Errorf("RASTREIA_CONFIG %s: %v", path, err)
	}
	if _, status := cf.rl.Current(); status.FromLastGood {
		log.Printf("config: %s refused (%v): running on the last good copy", path, status.Err)
	} else {
		log.Printf("config: %s (%s), panel sets %s", path, status.Digest, orNone(f.keys()))
	}
	return cfg, st, cf, nil
}

func orNone(keys []string) string {
	if len(keys) == 0 {
		return "nothing (no panel section)"
	}
	return strings.Join(keys, ", ")
}

// commandGetenv is what the user and token commands read: the panel's file over the
// environment (so they act on the accounts, tokens and proxies the server uses). It opens the
// database only for the file's last good copy, and closes it.
func commandGetenv() (func(string) string, error) {
	path := defaultConfigPath()
	st, err := store.Open(envDB(), false)
	if err != nil {
		return nil, err
	}
	defer st.Close()
	cf, err := openConfigFile(path, st, false)
	if err != nil {
		return nil, err
	}
	if _, status := cf.rl.Current(); status.FromLastGood {
		fmt.Fprintf(os.Stderr, "config: %s refused (%v): using the last good copy\n", path, status.Err)
	}
	return cf.settings().over(os.Getenv), nil
}
