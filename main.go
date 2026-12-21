// rastreia alerts on new critical vulnerabilities (CVSS >= 9.0 or in CISA KEV) in the
// products listed in config.toml, and serves a read-only panel of what it found.
//
//	rastreia -c config.toml [--dry-run] [--since 30d] [--init] [--test-notifiers]
//	rastreia -c config.toml --daily-summary [--dry-run]
//	rastreia worker -c config.toml   (the schedule and queue; replaces cron)
//	rastreia serve            (settings from CVE_WATCH_* variables)
//	rastreia db import <file.db>   (copy a SQLite database into CVE_WATCH_DB, a fresh PostgreSQL)
//	rastreia config import <config.toml>   (print it as rastreia.yaml)
//	rastreia config check <file>           (validate a config file, YAML or TOML)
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

// config holds the web server's settings. All of them come from CVE_WATCH_* environment
// variables (see rastreia.env.example); the checker reads config.toml instead.
type config struct {
	listen string         // address to listen on, host:port; ":8080" listens on every address
	lang   string         // language when the browser asks for neither pt nor en
	family string         // bolha (yellow) or gcn (red): the look, see VISUAL.md
	db     string         // the database the checker writes: a postgres:// DSN or a SQLite file
	data   string         // where local accounts live (CVE_WATCH_DATA, default: the database's directory)
	tz     *time.Location // dates on the pages, and where "today" starts
	auth   auth.Config    // sign-in, from CVE_WATCH_AUTH and friends (open/base/goweb)
	keys   watch.Keys     // optional API keys for the products page's "Test" (CVE_WATCH_NVD_API_KEY, CVE_WATCH_GITHUB_TOKEN)
	tokens *auth.Tokens   // the API's tokens, <data>/tokens.json (rastreia token ...)
}

func env(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func loadConfig() (config, error) {
	c := config{
		listen: env("CVE_WATCH_LISTEN", ":8080"),
		lang:   env("CVE_WATCH_LANG", "en"),
		family: env("CVE_WATCH_FAMILY", "gcn"),
		db:     env("CVE_WATCH_DB", "cve-watch.db"),
	}
	var err error
	if c.data, err = dataDir(c.db); err != nil {
		return c, err
	}
	c.keys = watch.Keys{NVD: os.Getenv("CVE_WATCH_NVD_API_KEY"), GitHub: os.Getenv("CVE_WATCH_GITHUB_TOKEN")}
	tz, err := time.LoadLocation(env("CVE_WATCH_TZ", "UTC"))
	if err != nil {
		return c, fmt.Errorf("CVE_WATCH_TZ must be a time zone like America/Sao_Paulo, got %q", os.Getenv("CVE_WATCH_TZ"))
	}
	c.tz = tz
	if c.family != "bolha" && c.family != "gcn" {
		return c, fmt.Errorf("CVE_WATCH_FAMILY must be bolha or gcn, got %q", c.family)
	}
	if _, _, err := net.SplitHostPort(c.listen); err != nil {
		return c, fmt.Errorf("CVE_WATCH_LISTEN must be host:port or :port, got %q", c.listen)
	}
	if _, ok := translations[c.lang]; !ok {
		return c, fmt.Errorf("CVE_WATCH_LANG must be pt or en, got %q", c.lang)
	}
	// Sign-in is required: mastodon (default), oidc or local, see open/base/goweb.
	if c.auth, err = auth.FromEnv("CVE_WATCH", os.Getenv, c.data); err != nil {
		return c, err
	}
	if c.tokens, err = apiTokens(c.data); err != nil {
		return c, err
	}
	return c, nil
}

// healthURL is where the container healthcheck finds the server. It follows
// CVE_WATCH_LISTEN: a wildcard or empty host means "this machine".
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
	u, err := healthURL(env("CVE_WATCH_LISTEN", ":8080"))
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
	if len(os.Args) > 1 && os.Args[1] == "user" {
		os.Exit(users(os.Args[2:]))
	}
	if len(os.Args) > 1 && os.Args[1] == "token" {
		os.Exit(tokens(os.Args[2:]))
	}
	if len(os.Args) > 1 && os.Args[1] == "worker" {
		os.Exit(runWorker(os.Args[2:], os.Stderr))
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

// users manages the panel's local accounts (CVE_WATCH_AUTH=local, or a local provider in
// CVE_WATCH_AUTH_CONFIG):
// rastreia user add ana editor | passwd | level | disable | enable | totp-reset | delete | list
// Deleting or disabling an account also revokes the API tokens it made on the web, and a
// new account under an old name starts with none (goweb 0015).
func users(args []string) int {
	if err := userCLI(args, os.Getenv, os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
}

func userCLI(args []string, getenv func(string) string, stdin io.Reader, stdout io.Writer) error {
	data, err := dataDir(env("CVE_WATCH_DB", "cve-watch.db"))
	if err != nil {
		return err
	}
	l, err := localAccounts(getenv, data)
	if err != nil {
		return err
	}
	if l.Tokens, err = apiTokens(data); err != nil {
		return err
	}
	return l.CLI().Run(args, stdin, stdout)
}

// localAccounts is the local provider the server signs in with, read the way the server
// reads it: from CVE_WATCH_AUTH_CONFIG when it is set (its id, users_file and totp_level),
// else from the CVE_WATCH_* variables. Building it from the variables alone while the file
// defines it would manage another accounts file, or another TOTP level, than the panel's.
func localAccounts(getenv func(string) string, data string) (*auth.Local, error) {
	if strings.TrimSpace(getenv("CVE_WATCH_AUTH_CONFIG")) == "" {
		return auth.LocalFromEnv("CVE_WATCH", getenv, data)
	}
	// Managing accounts uses neither the public address nor the cookie secret: the CLI
	// does not need them set (a random secret can never equal CVE_WATCH_AUTH_KEY).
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
		case "CVE_WATCH_BASE_URL":
			return "https://cli.invalid"
		case "CVE_WATCH_SECRET":
			return hex.EncodeToString(filler)
		}
		return v
	}
	ac, err := auth.FromEnv("CVE_WATCH", cliEnv, data)
	if err != nil {
		return nil, err
	}
	if l, ok := localProvider(ac); ok {
		return l, nil
	}
	return nil, errors.New("CVE_WATCH_AUTH_CONFIG has no local provider: accounts are managed at the provider")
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

// apiTokens is the API's token file in the data directory; the failure limit believes
// X-Forwarded-For only from CVE_WATCH_TRUSTED_PROXIES, like the sign-in.
func apiTokens(data string) (*auth.Tokens, error) {
	proxies, err := auth.ParseProxies(os.Getenv("CVE_WATCH_TRUSTED_PROXIES"))
	if err != nil {
		return nil, fmt.Errorf("CVE_WATCH_TRUSTED_PROXIES: %w", err)
	}
	return &auth.Tokens{Path: filepath.Join(data, "tokens.json"), Prefix: "cve-watch", TrustedProxies: proxies}, nil
}

// tokens manages the API's tokens: rastreia token add <name> [--days N] [--by WHO] | list |
// revoke <id>. add prints the token once: pipe it straight into the vault.
func tokens(args []string) int {
	data, err := dataDir(env("CVE_WATCH_DB", "cve-watch.db"))
	var t *auth.Tokens
	if err == nil {
		t, err = apiTokens(data)
	}
	if err == nil {
		err = auth.RunTokenCLI(t, args, os.Stdout)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
}

// check is the command line of the checker (the Python version's flags).
func check(args []string, out, errw io.Writer) int {
	fs := flag.NewFlagSet("rastreia", flag.ContinueOnError)
	fs.SetOutput(errw)
	cfgPath := fs.String("c", "config.toml", "config file")
	fs.StringVar(cfgPath, "config", "config.toml", "config file")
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

// dataDir is where local accounts and API tokens live: CVE_WATCH_DATA, or the SQLite file's
// directory. With PostgreSQL there is no such directory, so CVE_WATCH_DATA is required.
func dataDir(db string) (string, error) {
	if d := os.Getenv("CVE_WATCH_DATA"); d != "" {
		return d, nil
	}
	if store.IsDSN(db) {
		return "", errors.New("CVE_WATCH_DATA must be set when CVE_WATCH_DB is a PostgreSQL DSN")
	}
	return filepath.Dir(db), nil
}

// dbCommand: rastreia db import <file.db> copies a SQLite database into CVE_WATCH_DB (a fresh
// PostgreSQL; the DSN stays in the environment, never on the command line).
func dbCommand(args []string, out, errw io.Writer) int {
	if len(args) != 2 || args[0] != "import" {
		fmt.Fprintln(errw, "usage: rastreia db import <file.db>   (target: CVE_WATCH_DB=postgres://...)")
		return 2
	}
	target := os.Getenv("CVE_WATCH_DB")
	if !store.IsDSN(target) {
		fmt.Fprintln(errw, "CVE_WATCH_DB must be the PostgreSQL DSN to import into")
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

// configCommand: rastreia config import <config.toml> prints the same configuration as YAML
// (decision 0010); rastreia config check <file> validates a file as the worker would.
func configCommand(args []string, out, errw io.Writer) int {
	if len(args) != 2 || (args[0] != "import" && args[0] != "check") {
		fmt.Fprintln(errw, "usage: rastreia config import <config.toml> > rastreia.yaml | rastreia config check <file>")
		return 2
	}
	cfg, err := watch.LoadConfig(args[1])
	if err != nil {
		fmt.Fprintln(errw, err)
		return 1
	}
	if args[0] == "check" {
		fmt.Fprintf(out, "%s: ok (%d products, sources: %v)\n", args[1], len(cfg.Products), cfg.EnabledSources())
		return 0
	}
	if watch.IsYAML(args[1]) {
		fmt.Fprintln(errw, "already YAML")
		return 2
	}
	b, err := cfg.YAML()
	if err == nil {
		// what comes out must load back the same
		_, err = watch.ParseConfig("rastreia.yaml", b)
	}
	if err != nil {
		fmt.Fprintln(errw, "convert:", err)
		return 1
	}
	_, _ = out.Write(b)
	return 0
}

func fileExists(p string) bool {
	_, err := os.Stat(p) // #nosec G703 -- the operator's own path (config.toml, db import argument)
	return err == nil
}

func serve() {
	health := flag.NewFlagSet("serve", flag.ExitOnError)
	_ = health.Parse(os.Args[2:])
	cfg, err := loadConfig()
	if err != nil {
		log.Fatal(err)
	}
	// read-write: the products pages save web products; the findings are only read here
	st, err := store.Open(cfg.db, false)
	if err != nil {
		log.Fatal(err)
	}
	defer st.Close()
	tmpl, err := parseTemplates()
	if err != nil {
		log.Fatal(err)
	}
	s, err := newServer(cfg, tmpl, st)
	if err != nil {
		log.Fatal(err)
	}
	srv := &http.Server{
		Addr:              cfg.listen,
		Handler:           s.routes(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      30 * time.Second, // keep every handler's own budget below this
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdown); err != nil {
			log.Printf("shutdown: %v", err)
		}
	}()
	log.Printf("rastreia %s listening on %s", version, cfg.listen)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}
