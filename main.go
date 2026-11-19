// cve-watch alerts on new critical vulnerabilities (CVSS >= 9.0 or in CISA KEV) in the
// products listed in config.toml, and serves a read-only panel of what it found.
//
//	cve-watch -c config.toml [--dry-run] [--since 30d] [--init] [--test-notifiers]
//	cve-watch -c config.toml --daily-summary [--dry-run]
//	cve-watch worker -c config.toml   (the schedule and queue; replaces cron)
//	cve-watch serve            (settings from CVE_WATCH_* variables)
//
// See README.md.
package main

import (
	"context"
	"embed"
	"errors"
	"flag"
	"fmt"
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
	"syscall"
	"time"
	_ "time/tzdata" // distroless has no zoneinfo

	"gitlab.gutocarvalho.net/open/gcn/cve-watch/internal/store"
	"gitlab.gutocarvalho.net/open/gcn/cve-watch/internal/watch"
	"gitlab.gutocarvalho.net/open/gcn/goweb/auth"
)

//go:embed templates/*.html
var templateFS embed.FS

//go:embed assets/*.css
var assetFS embed.FS

// config holds the web server's settings. All of them come from CVE_WATCH_* environment
// variables (see .env.example); the checker reads config.toml instead.
type config struct {
	listen string         // address to listen on, host:port; ":8080" listens on every address
	lang   string         // language when the browser asks for neither pt nor en
	family string         // bolha (yellow) or gcn (red): the look, see VISUAL.md
	db     string         // the SQLite file the checker writes
	data   string         // where local accounts live (CVE_WATCH_DATA, default: the database's directory)
	tz     *time.Location // dates on the pages, and where "today" starts
	auth   auth.Config    // sign-in, from CVE_WATCH_AUTH and friends (open/gcn/goweb)
	keys   watch.Keys     // optional API keys for the products page's "Test" (CVE_WATCH_NVD_API_KEY, CVE_WATCH_GITHUB_TOKEN)
	tokens *auth.Tokens   // the API's tokens, <data>/tokens.json (cve-watch token ...)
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
	c.data = env("CVE_WATCH_DATA", filepath.Dir(c.db))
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
	// Sign-in is required: mastodon (default), oidc or local, see open/gcn/goweb.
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
	if len(os.Args) > 1 && os.Args[1] == "serve" {
		serve()
		return
	}
	os.Exit(check(os.Args[1:], os.Stdout, os.Stderr))
}

// users manages the panel's local accounts (CVE_WATCH_AUTH=local):
// cve-watch user add ana editor | passwd | level | disable | enable | totp-reset | delete | list
func users(args []string) int {
	db := env("CVE_WATCH_DB", "cve-watch.db")
	l, err := auth.LocalFromEnv("CVE_WATCH", os.Getenv, env("CVE_WATCH_DATA", filepath.Dir(db)))
	if err == nil {
		err = auth.RunCLI(l.Store, args, os.Stdin, os.Stdout)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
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

// tokens manages the API's tokens: cve-watch token add <name> [--days N] [--by WHO] | list |
// revoke <id>. add prints the token once: pipe it straight into the vault.
func tokens(args []string) int {
	t, err := apiTokens(env("CVE_WATCH_DATA", filepath.Dir(env("CVE_WATCH_DB", "cve-watch.db"))))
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
	fs := flag.NewFlagSet("cve-watch", flag.ContinueOnError)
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
		fmt.Fprintln(out, "cve-watch", version)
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
		if fileExists(cfg.Database) {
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
	return watch.Check(cfg, st, watch.Options{DryRun: *dry, Init: *initRun, Since: since.d, Extra: extra}, out, errw)
}

// parseTemplates loads the pages with the helpers they use.
func parseTemplates() (*template.Template, error) {
	return template.New("").Funcs(funcs).ParseFS(templateFS, "templates/*.html")
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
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
	log.Printf("cve-watch %s listening on %s", version, cfg.listen)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}
