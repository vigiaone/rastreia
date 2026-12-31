// rastreia alerts on new critical vulnerabilities (CVSS >= 9.0 or in CISA KEV) in the
// products listed in rastreia.yaml, and serves a read-only panel of what it found.
//
//	rastreia -c rastreia.yaml [--dry-run] [--since 30d] [--init] [--test-notifiers]
//	rastreia -c rastreia.yaml --daily-summary [--dry-run]
//	rastreia worker -c rastreia.yaml   (the schedule and queue; replaces cron)
//	rastreia serve            (settings from the panel: section of $RASTREIA_CONFIG, secrets from the environment)
//	rastreia db import <file.db>   (copy a SQLite database into RASTREIA_DB, a fresh PostgreSQL)
//	rastreia config check <file>   (validate rastreia.yaml, panel section included)
//
// -c and serve default to $RASTREIA_CONFIG, else rastreia.yaml.
//
// See README.md.
package main

import (
	"context"
	"crypto/rand"
	"embed"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"gitlab.gutocarvalho.net/open/base/goweb/apidocs"
	"gitlab.gutocarvalho.net/open/base/goweb/feedback"
	"gitlab.gutocarvalho.net/open/base/goweb/logkit"
	"gitlab.gutocarvalho.net/open/base/goweb/metrics"
	"html/template"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
	_ "time/tzdata" // distroless has no zoneinfo

	"gitlab.gutocarvalho.net/open/base/goweb/auth"
	"gitlab.gutocarvalho.net/open/base/goweb/auth/authdb"
	"gitlab.gutocarvalho.net/open/base/goweb/release"
	"gitlab.gutocarvalho.net/open/vigia/rastreia/internal/store"
	"gitlab.gutocarvalho.net/open/vigia/rastreia/internal/watch"
)

//go:embed templates/*.html
var templateFS embed.FS

// Optional parts plug in from their own file's init (report.go does), so removing a part is
// deleting its files and the lines marked "remove this line with report.go"; nothing else
// calls it.
var (
	// more commands, by their first argument (report.go: report-all)
	commands = map[string]func(args []string, out, errw io.Writer) int{}
	// the one-off checker opened st for a real run (not --dry-run)
	checkerStores []func(cfg *watch.Config, st *store.Store)
	// the worker starts; a returned function runs once past -once (report.go: the sender)
	workerStarts []func(cfg *watch.Config, st *store.Store) func()
	// a reloaded config file: keep in next what waits for a restart (report.go: vigia_central)
	configReloads []func(now, next *watch.Config)
	// before each scheduled check, with the schedule's interval in hours
	checkStarts []func(st *store.Store, everyHours int)
)

//go:embed assets/*.css assets/fonts
var assetFS embed.FS

// config holds the web server's settings: the panel: section of rastreia.yaml, with the secrets
// and places from the environment (config_file.go, decisions 0014 and 0015).
type config struct {
	listen   string          // address to listen on, host:port; ":8080" listens on every address
	lang     string          // language when the browser asks for neither pt nor en
	family   string          // bolha (yellow) or gcn (red): the look, see VISUAL.md
	db       string          // the database the checker writes: a postgres:// DSN or a SQLite file
	data     string          // where local accounts live (RASTREIA_DATA, default: the database's directory)
	authDB   string          // RASTREIA_AUTH_DB: accounts, tokens and ended sessions in a database instead (several replicas)
	tz       *time.Location  // dates on the pages, and where "today" starts
	auth     auth.Config     // sign-in, from panel.sign_in (open/base/goweb)
	keys     watch.Keys      // optional API keys for the products page's "Test" (RASTREIA_NVD_API_KEY, RASTREIA_GITHUB_TOKEN)
	tokens   *auth.Tokens    // the API's tokens, <data>/tokens.json (rastreia token ...)
	updates  bool            // panel.updates.check: look up new versions once a day
	metrics  metrics.Config  // panel.metrics: the /metrics listener; off when empty
	feedback feedback.Config // panel.feedback: the links to report a problem
}

// env reads one of rastreia's variables from the process environment, with a fallback.
func env(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

// loadConfigFrom builds the panel's settings from get: the file's settings with the secrets
// and places from the environment (fileSettings.over), each under the name of the variable it
// once was (RASTREIA_LANG is panel.lang). It never reads the environment itself.
func loadConfigFrom(get func(string) string) (config, error) {
	or := func(k, fallback string) string {
		if v := strings.TrimSpace(get(k)); v != "" {
			return v
		}
		return fallback
	}
	c := config{
		listen:   or("RASTREIA_LISTEN", ":8080"),
		lang:     or("RASTREIA_LANG", "en"),
		family:   or("RASTREIA_FAMILY", "gcn"),
		db:       or("RASTREIA_DB", "cve-watch.db"),
		metrics:  metrics.Config{Listen: get("RASTREIA_METRICS_LISTEN")},
		feedback: feedbackConfig(get("RASTREIA_FEEDBACK_SHOW"), get("RASTREIA_FEEDBACK_URL"), get("RASTREIA_FEEDBACK_HELP")),
		updates:  get("RASTREIA_UPDATES_CHECK") != "false",
	}
	if err := c.metrics.Check(); err != nil {
		return c, fmt.Errorf("panel.%w", err)
	}
	var err error
	if c.data, err = dataDirFrom(c.db, get); err != nil {
		return c, err
	}
	c.authDB = or(authDBEnv, "")
	c.keys = watch.Keys{NVD: get("RASTREIA_NVD_API_KEY"), GitHub: get("RASTREIA_GITHUB_TOKEN")}
	tz, err := time.LoadLocation(or("RASTREIA_TZ", "UTC"))
	if err != nil {
		return c, fmt.Errorf("RASTREIA_TZ must be a time zone like America/Sao_Paulo, got %q", get("RASTREIA_TZ"))
	}
	c.tz = tz
	if c.family != "bolha" && c.family != "gcn" {
		return c, fmt.Errorf("RASTREIA_FAMILY must be bolha or gcn, got %q", c.family)
	}
	if _, _, err := net.SplitHostPort(c.listen); err != nil {
		return c, fmt.Errorf("RASTREIA_LISTEN must be host:port or :port, got %q", c.listen)
	}
	if _, ok := translations[c.lang]; !ok {
		return c, fmt.Errorf("RASTREIA_LANG must be pt or en, got %q", c.lang)
	}
	// Sign-in is required: mastodon (default), oidc or local, see open/base/goweb. The cookie
	// names do not follow the prefix: newServer sets the app name.
	if c.auth, err = auth.FromEnv("RASTREIA", get, c.data); err != nil {
		return c, err
	}
	if c.tokens, err = apiTokens(c.data, get); err != nil {
		return c, err
	}
	return c, nil
}

// healthURL is where the container healthcheck finds the server. It follows
// RASTREIA_LISTEN: a wildcard or empty host means "this machine".
func healthURL(listen string) (string, error) {
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return "", err
	}
	switch host {
	case "", "0.0.0.0", "::":
		host = "127.0.0.1"
	}
	return "http://" + net.JoinHostPort(host, port) + "/healthz", nil
}

func healthcheck() int {
	u, err := healthURL(env("RASTREIA_LISTEN", ":8080"))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get(u) // #nosec G107 -- local health probe, URL built from our own listen address
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 1
	}
	return 0
}

// sinceFlag parses "12h" or "30d".
type sinceFlag struct{ d time.Duration }

var sinceRe = regexp.MustCompile(`^(\d+)([hd])$`)

func (s *sinceFlag) String() string { return s.d.String() }
func (s *sinceFlag) Set(v string) error {
	m := sinceRe.FindStringSubmatch(v)
	if m == nil {
		return errors.New("use e.g. 12h or 30d")
	}
	n, err := strconv.Atoi(m[1])
	if err != nil || n > 3650 {
		return errors.New("use e.g. 12h or 30d")
	}
	s.d = time.Duration(n) * time.Hour
	if m[2] == "d" {
		s.d *= 24
	}
	return nil
}

func main() {
	watch.Version = version
	// a variable 1.0 no longer reads stops every command, never silently ignored
	if checksEnv(os.Args[1:]) {
		if err := retiredEnv(os.Environ()); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
	}
	if len(os.Args) > 1 && os.Args[1] == "user" {
		os.Exit(users(os.Args[2:]))
	}
	if len(os.Args) > 1 && os.Args[1] == "token" {
		os.Exit(tokens(os.Args[2:]))
	}
	if len(os.Args) > 1 && os.Args[1] == "worker" {
		logkit.Init("rastreia-worker", version)
		os.Exit(runWorker(os.Args[2:], log.Writer())) // its start errors are JSON lines too
	}
	if len(os.Args) > 1 && os.Args[1] == "config" {
		os.Exit(configCommand(os.Args[2:], os.Stdout, os.Stderr))
	}
	if len(os.Args) > 1 {
		if cmd, ok := commands[os.Args[1]]; ok { // optional parts (report.go: report-all)
			os.Exit(cmd(os.Args[2:], os.Stdout, os.Stderr))
		}
	}
	if len(os.Args) > 1 && os.Args[1] == "db" {
		os.Exit(dbCommand(os.Args[2:], os.Stdout, os.Stderr))
	}
	if len(os.Args) > 1 && os.Args[1] == "serve" {
		serve()
		return
	}
	os.Exit(check(os.Args[1:], os.Stdout, os.Stderr))
}

// checksEnv: every command refuses the retired variables (retiredEnv) but the container's
// healthcheck, which only probes the server (one that started passed the check). A bare
// `rastreia` (a checker run on $RASTREIA_CONFIG) is checked too.
func checksEnv(args []string) bool {
	return len(args) == 0 || (args[0] != "-healthcheck" && args[0] != "--healthcheck")
}

// users manages the panel's local accounts (panel.sign_in.type local, or a local provider in
// panel.sign_in.providers_file), with the panel's settings from rastreia.yaml:
// rastreia user add ana editor | passwd | level | disable | enable | totp-reset | delete | list
// Deleting or disabling an account also revokes the API tokens it made on the web, and a
// new account under an old name starts with none (goweb 0015).
func users(args []string) int {
	get, err := commandGetenv()
	if err == nil {
		err = userCLI(args, get, os.Stdin, os.Stdout)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, keyWords(err.Error(), fileSettings{})) // in the file's words
		return 1
	}
	return 0
}

func userCLI(args []string, getenv func(string) string, stdin io.Reader, stdout io.Writer) error {
	db := getenv("RASTREIA_DB")
	if db == "" {
		db = "cve-watch.db"
	}
	data, err := dataDirFrom(db, getenv)
	if err != nil {
		return err
	}
	l, err := localAccounts(getenv, data)
	if err != nil {
		return err
	}
	if l.Tokens, err = apiTokens(data, getenv); err != nil {
		return err
	}
	closeAuth, err := signInDB(getenv(authDBEnv), &auth.Config{Provider: l}, l.Tokens)
	if err != nil {
		return err
	}
	defer closeAuth()
	return l.CLI().Run(args, stdin, stdout)
}

// authDBEnv names the panel's sign-in database: a place that holds a password, so a variable.
const authDBEnv = "RASTREIA_AUTH_DB"

// signInDB puts the accounts, API tokens, ended sessions and failed sign-ins in target
// (RASTREIA_AUTH_DB) when it is set, so several replicas of the panel answer as one (decision
// 0016); without it they stay in the data directory. What the files hold comes in the first
// time. The server and the user and token commands all go through here: a command left on the
// files would change an account nobody reads. Call close when done.
func signInDB(target string, ac *auth.Config, t *auth.Tokens) (close func(), err error) {
	if target = strings.TrimSpace(target); target == "" {
		return func() {}, nil
	}
	d, err := authdb.Setup(target, ac, t)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", authDBEnv, err)
	}
	return func() { d.SQL.Close() }, nil
}

// localAccounts is the local provider the server signs in with, read the way the server
// reads it: from the providers file when the panel names one (its id, users_file and
// totp_level), else from panel.sign_in. getenv is the file over the environment
// (commandGetenv), under the variables' names.
func localAccounts(getenv func(string) string, data string) (*auth.Local, error) {
	if strings.TrimSpace(getenv("RASTREIA_AUTH_CONFIG")) == "" {
		return auth.LocalFromEnv("RASTREIA", getenv, data)
	}
	// Managing accounts uses neither the public address nor the cookie secret: the CLI
	// does not need them set (a random secret can never equal RASTREIA_AUTH_KEY).
	filler := make([]byte, 32)
	if _, err := rand.Read(filler); err != nil {
		return nil, err
	}
	cliEnv := func(k string) string {
		v := getenv(k)
		if strings.TrimSpace(v) != "" {
			return v
		}
		switch k {
		case "RASTREIA_BASE_URL":
			return "https://cli.invalid"
		case "RASTREIA_SECRET":
			return hex.EncodeToString(filler)
		}
		return v
	}
	ac, err := auth.FromEnv("RASTREIA", cliEnv, data)
	if err != nil {
		return nil, err
	}
	if l, ok := localProvider(ac); ok {
		return l, nil
	}
	return nil, errors.New("panel.sign_in.providers_file has no local provider: accounts are managed at the provider")
}

// localProvider is the first local provider of a sign-in config, if it has one.
func localProvider(ac auth.Config) (*auth.Local, bool) {
	ps := ac.Providers
	if len(ps) == 0 && ac.Provider != nil {
		ps = []auth.Provider{ac.Provider}
	}
	for _, p := range ps {
		if l, ok := p.(*auth.Local); ok {
			return l, true
		}
	}
	return nil, false
}

// apiTokens is the API's tokens, a file in the data directory or the database signInDB gives
// them; the failure limit believes
// X-Forwarded-For only from panel.trusted_proxies (read with get as RASTREIA_TRUSTED_PROXIES),
// like the sign-in. The tokens keep their cve-watch prefix: issued ones stay valid.
func apiTokens(data string, get func(string) string) (*auth.Tokens, error) {
	proxies, err := auth.ParseProxies(get("RASTREIA_TRUSTED_PROXIES"))
	if err != nil {
		return nil, fmt.Errorf("panel.trusted_proxies: %w", err)
	}
	return &auth.Tokens{Path: filepath.Join(data, "tokens.json"), Prefix: "cve-watch", TrustedProxies: proxies}, nil
}

// tokens manages the API's tokens: rastreia token add <name> [--days N] [--by WHO] | list |
// revoke <id>. add prints the token once: pipe it straight into the vault.
func tokens(args []string) int {
	get, err := commandGetenv()
	var (
		data string
		t    *auth.Tokens
	)
	if err == nil {
		data, err = dataDirFrom(env("RASTREIA_DB", "cve-watch.db"), get)
	}
	if err == nil {
		t, err = apiTokens(data, get)
	}
	if err == nil {
		var closeAuth func()
		if closeAuth, err = signInDB(get(authDBEnv), &auth.Config{}, t); err == nil {
			defer closeAuth()
			err = auth.RunTokenCLI(t, args, os.Stdout)
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, keyWords(err.Error(), fileSettings{})) // in the file's words
		return 1
	}
	return 0
}

// check is the command line of the checker (the Python version's flags).
func check(args []string, out, errw io.Writer) int {
	fs := flag.NewFlagSet("rastreia", flag.ContinueOnError)
	fs.SetOutput(errw)
	cfgPath := fs.String("c", defaultConfigPath(), "config file ($RASTREIA_CONFIG, else rastreia.yaml)")
	fs.StringVar(cfgPath, "config", defaultConfigPath(), "config file ($RASTREIA_CONFIG, else rastreia.yaml)")
	showVersion := fs.Bool("V", false, "print the version")
	fs.BoolVar(showVersion, "version", false, "print the version")
	dry := fs.Bool("dry-run", false, "print instead of notifying; state untouched")
	var since sinceFlag
	fs.Var(&since, "since", "look back this far (e.g. 30d) instead of the last run")
	initRun := fs.Bool("init", false, "record current findings as seen without notifying")
	testN := fs.Bool("test-notifiers", false, "send a fake finding to every enabled notifier")
	daily := fs.Bool("daily-summary", false, "report on yesterday: say so when no critical alert was sent (run once a day)")
	health := fs.Bool("healthcheck", false, "probe the local web server and exit (for the container healthcheck)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	switch {
	case *health:
		return healthcheck()
	case *showVersion:
		fmt.Fprintln(out, "rastreia", version)
		return 0
	}
	cfg, err := watch.LoadConfig(*cfgPath)
	if err != nil {
		fmt.Fprintln(errw, err)
		return 2
	}
	if *testN {
		return watch.TestNotifiers(cfg, out)
	}
	// --dry-run touches no state: the database read-only or, before the first real run,
	// an in-memory copy (with the Python state imported) that is thrown away.
	dbPath, readOnly := cfg.Database, false
	if *dry {
		if store.IsDSN(cfg.Database) || fileExists(cfg.Database) {
			readOnly = true
		} else {
			dbPath = ":memory:"
		}
	}
	st, err := store.Open(dbPath, readOnly)
	if err != nil {
		fmt.Fprintln(errw, err)
		return 1
	}
	defer st.Close()
	if !readOnly && cfg.StateFile != "" {
		if n, err := st.ImportPythonState(cfg.StateFile); err != nil {
			fmt.Fprintf(errw, "import %s: %v\n", cfg.StateFile, err)
			return 1
		} else if n > 0 {
			fmt.Fprintf(out, "imported %d sent findings from %s\n", n, cfg.StateFile)
		}
	}
	if *daily {
		var tz *time.Location
		if sc, ok, err := st.Schedule(); err == nil && ok {
			tz = sc.Loc()
		}
		return watch.DailySummary(cfg, st, *dry, tz, nil, out, errw)
	}
	extra, err := st.WebProducts()
	if err != nil {
		fmt.Fprintf(errw, "web products: %v\n", err)
		return 1
	}
	if !*dry {
		for _, f := range checkerStores { // optional parts (report.go)
			f(cfg, st)
		}
	}
	return watch.Check(cfg, st, watch.Options{DryRun: *dry, Init: *initRun, Since: since.d, Extra: extra}, out, errw)
}

// parseTemplates loads the pages with the helpers they use.
func parseTemplates() (*template.Template, error) {
	t, err := template.New("").Funcs(funcs).Funcs(apidocs.Funcs).ParseFS(templateFS, "templates/*.html")
	if err != nil {
		return nil, err
	}
	return t.Parse(apidocs.Template) // the API page (goweb apidocs)
}

// defaultConfigPath is rastreia.yaml's path for every process: RASTREIA_CONFIG, else
// rastreia.yaml in the working directory (config.toml before 1.0).
func defaultConfigPath() string {
	if p := strings.TrimSpace(os.Getenv("RASTREIA_CONFIG")); p != "" {
		return p
	}
	return "rastreia.yaml"
}

// dataDirFrom is where local accounts and API tokens live: RASTREIA_DATA, or the SQLite
// file's directory. With PostgreSQL there is no such directory, so RASTREIA_DATA is required.
func dataDirFrom(db string, get func(string) string) (string, error) {
	if d := strings.TrimSpace(get("RASTREIA_DATA")); d != "" {
		return d, nil
	}
	if store.IsDSN(db) {
		return "", errors.New("RASTREIA_DATA must be set when RASTREIA_DB is a PostgreSQL DSN")
	}
	return filepath.Dir(db), nil
}

// dbCommand: rastreia db import <file.db> copies a SQLite database into RASTREIA_DB (a fresh
// PostgreSQL; the DSN stays in the environment, never on the command line).
func dbCommand(args []string, out, errw io.Writer) int {
	if len(args) != 2 || args[0] != "import" {
		fmt.Fprintln(errw, "usage: rastreia db import <file.db>   (target: RASTREIA_DB=postgres://...)")
		return 2
	}
	target := os.Getenv("RASTREIA_DB")
	if !store.IsDSN(target) {
		fmt.Fprintln(errw, "RASTREIA_DB must be the PostgreSQL DSN to import into")
		return 2
	}
	if !fileExists(args[1]) {
		fmt.Fprintf(errw, "%s: no such file\n", args[1])
		return 2
	}
	st, err := store.Open(target, false)
	if err != nil {
		fmt.Fprintln(errw, err)
		return 1
	}
	defer st.Close()
	if err := st.ImportSQLite(args[1], out); err != nil {
		fmt.Fprintln(errw, "import:", err)
		return 1
	}
	fmt.Fprintln(out, "import done")
	return 0
}

// configCommand: rastreia config check <file> validates a file as the worker would. config
// import (TOML to YAML) left in 1.0: a 0.25 image still does it once (decision 0015).
func configCommand(args []string, out, errw io.Writer) int {
	if len(args) == 2 && args[0] == "import" {
		fmt.Fprintf(errw, "config import is gone since rastreia 1.0, which reads rastreia.yaml only: convert %s once with a 0.25 image (`docker run --rm -v \"$PWD\":/c:ro IMAGE:0.25.0-BUILD config import /c/%s > rastreia.yaml`) (decision 0015)\n", args[1], filepath.Base(args[1]))
		return 2
	}
	if len(args) != 2 || args[0] != "check" {
		fmt.Fprintln(errw, "usage: rastreia config check <rastreia.yaml>")
		return 2
	}
	cfg, err := watch.LoadConfig(args[1])
	if err != nil {
		fmt.Fprintln(errw, err)
		return 1
	}
	fmt.Fprintf(out, "%s: ok (%d products, sources: %v)\n", args[1], len(cfg.Products), cfg.EnabledSources())
	return 0
}

func fileExists(p string) bool {
	_, err := os.Stat(p) // #nosec G703 -- the operator's own path (rastreia.yaml, db import argument)
	return err == nil
}

func serve() {
	health := flag.NewFlagSet("serve", flag.ExitOnError)
	_ = health.Parse(os.Args[2:])
	logkit.Init("rastreia", version) // one JSON object per line from here on (goweb 0018)
	cfg, st, cf, err := startConfig()
	if err != nil {
		logkit.Fatal(err)
	}
	defer st.Close()
	closeAuth, err := signInDB(cfg.authDB, &cfg.auth, cfg.tokens)
	if err != nil {
		logkit.Fatal(err)
	}
	defer closeAuth()
	tmpl, err := parseTemplates()
	if err != nil {
		logkit.Fatal(err)
	}
	s, err := newServer(cfg, tmpl, st)
	if err != nil {
		logkit.Fatal(err)
	}
	m := s.newMetrics()
	srv := &http.Server{
		Addr:              cfg.listen,
		Handler:           m.HTTP(s.routes()),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      30 * time.Second, // keep every handler's own budget below this
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// rastreia.yaml read again every 30 s: lang live, the rest at the next restart
	go cf.rl.Run(ctx, configEvery, func(f fileSettings) { s.applyConfig(cf, f) }, func(err error) {
		log.Printf("config: %s refused, the one in force stays: %v", defaultConfigPath(), err)
	})
	if cfg.updates {
		s.latest = release.New("open/vigia", "rastreia")
		go s.latest.Run(ctx)
	}
	if err := m.Start(ctx, cfg.metrics.Listen); err != nil {
		logkit.Fatal(err)
	}
	log.Printf("rastreia %s listening on %s", version, cfg.listen)
	if err := s.probes.Serve(ctx, srv); err != nil {
		logkit.Fatal(err)
	}
}

// feedbackConfig is the file's feedback section: the links to report a problem (goweb feedback).
func feedbackConfig(show, url, help string) feedback.Config {
	on := show != "false"
	return feedback.Config{Show: &on, URL: url, Help: help}
}
