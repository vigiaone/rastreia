package main

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"slices"
	"time"

	"gitlab.gutocarvalho.net/open/base/goweb/confkit"
	"gitlab.gutocarvalho.net/open/base/goweb/creds"
	"gitlab.gutocarvalho.net/open/base/goweb/jobs"
	"gitlab.gutocarvalho.net/open/base/goweb/seal"
	"gitlab.gutocarvalho.net/open/vigia/rastreia/internal/store"
	"gitlab.gutocarvalho.net/open/vigia/rastreia/internal/watch"
)

// The worker replaces cron: it reads the schedule from the database, queues what is due
// (checks, the daily summary), runs the queue (including "check now" from the panel) and
// keeps going. It has the secrets; the panel only writes settings and queues jobs.

const (
	workerTick  = 30 * time.Second
	workerLease = 3 * time.Hour // a check takes minutes; the lease only matters if the worker died, and must outlast a slow run
	resultMax   = 4000
)

type worker struct {
	cfg  *watch.Config
	conf *confkit.Reloader[*watch.Config] // the file, read again when it changes; nil in tests
	st   *store.Store
	key  *seal.Key // opens the credentials saved on the panel; nil = none can be saved
	now  func() time.Time
	log  io.Writer
}

func runWorker(args []string, errw io.Writer) int {
	fs := flag.NewFlagSet("rastreia worker", flag.ContinueOnError)
	fs.SetOutput(errw)
	cfgPath := fs.String("c", defaultConfigPath(), "config file ($RASTREIA_CONFIG, else rastreia.yaml)")
	once := fs.Bool("once", false, "one tick and exit (tests, debugging)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if env(authDBEnv, "") != "" { // the worker talks to the outside: it must not be able to write an account
		fmt.Fprintf(errw, "%s is the panel's: remove it from the worker's environment\n", authDBEnv)
		return 2
	}
	path := *cfgPath
	parse := func(b []byte) (*watch.Config, error) { return watch.ParseConfig(path, b) }
	// With RASTREIA_DB set (production) the database is known before the file is read, so the
	// last good file kept there covers a restart on a broken one. Without it the database
	// comes from the file, which must load.
	var (
		st  *store.Store
		err error
	)
	opt := confkit.Options{}
	if target := os.Getenv("RASTREIA_DB"); target != "" {
		if st, err = store.Open(target, false); err != nil {
			fmt.Fprintln(errw, err)
			return 1
		}
		opt.LastGood = st.LastGood()
	}
	conf, err := confkit.NewReloader(path, opt, parse)
	if err != nil {
		fmt.Fprintln(errw, err)
		if st != nil {
			st.Close()
		}
		return 2
	}
	cfg, status := conf.Current()
	if status.FromLastGood {
		log.Printf("config %s refused, started on the last good copy: %v", path, status.Err)
	}
	if st == nil {
		if st, err = store.Open(cfg.Database, false); err != nil {
			fmt.Fprintln(errw, err)
			return 1
		}
	}
	defer st.Close()
	if cfg.StateFile != "" {
		if n, err := st.ImportPythonState(cfg.StateFile); err != nil {
			fmt.Fprintf(errw, "import %s: %v\n", cfg.StateFile, err)
			return 1
		} else if n > 0 {
			log.Printf("imported %d sent findings from %s", n, cfg.StateFile)
		}
	}
	w := &worker{cfg: cfg, conf: conf, st: st, now: time.Now, log: errw}
	w.syncConfig()
	if k := os.Getenv("RASTREIA_WORKER_KEY"); k != "" {
		if w.key, err = seal.ParsePrivate(k); err != nil {
			fmt.Fprintln(errw, "RASTREIA_WORKER_KEY:", err)
			return 2
		}
	} else {
		log.Printf("RASTREIA_WORKER_KEY is not set: credentials cannot be saved on the panel (the *_env ones are used)")
	}
	var starts []func()
	for _, h := range workerStarts { // optional parts (report.go)
		if start := h(cfg, st); start != nil {
			starts = append(starts, start)
		}
	}
	if *once {
		return w.tick(context.Background())
	}
	for _, start := range starts {
		start()
	}
	log.Printf("rastreia %s worker started", version)
	w.runner().Run(context.Background())
	return 0
}

// runner is the goweb/jobs loop with rastreia's jobs: say alive, recover dead jobs,
// publish the key and what credentials are in use, queue what is due, run the queue.
func (w *worker) runner() *jobs.Runner {
	return &jobs.Runner{
		Store:    w.st.JobStore,
		Periodic: "check",
		Daily:    "summary",
		Default:  watch.DefaultSchedule(w.cfg), // the old cron's
		LastRun: func() (time.Time, error) {
			last, err := w.st.LastCheck()
			return last.At, err
		},
		BeforeTick: func(time.Time) {
			w.reload()
			w.publishConfig()
			if w.key != nil {
				if err := w.st.SetMeta("worker_pubkey", w.key.PublicHex()); err != nil {
					log.Printf("worker key: %v", err)
				}
			}
			w.credentials() // report what is in use, for the panel
		},
		Handlers: map[string]jobs.Handler{
			"check":           w.job(w.check),
			"summary":         w.job(w.summary),
			"test_credential": w.job(func(j *store.Job, _ watch.Schedule, out io.Writer) int { return w.testCredential(j.Payload, out) }),
			"test_channel": w.job(func(j *store.Job, _ watch.Schedule, out io.Writer) int {
				return w.testChannel(j.Payload, j.CreatedBy, out)
			}),
			"import_channels": w.job(func(j *store.Job, _ watch.Schedule, out io.Writer) int { return w.importChannels(j.CreatedBy, out) }),
		},
		Now:       w.now,
		Tick:      workerTick,
		Lease:     workerLease,
		MaxResult: resultMax,
	}
}

// reload takes a changed config file between jobs (the pipeline writes it, decision 0010). A
// file that does not load is refused and the one in force stays; so is a new database, which
// only takes effect on a restart.
func (w *worker) reload() {
	if w.conf == nil {
		return
	}
	_, before := w.conf.Current()
	changed, err := w.conf.Check()
	if err != nil {
		if before.Err == nil || before.Err.Error() != err.Error() { // once per bad file, not every tick
			log.Printf("config %s refused, keeping the one in force: %v", before.Path, err)
		}
		return
	}
	if !changed {
		return
	}
	next, _ := w.conf.Current()
	if next.Database != w.cfg.Database {
		log.Printf("config: database changed; it takes effect on restart")
		next.Database = w.cfg.Database
	}
	for _, keep := range configReloads { // optional parts (report.go)
		keep(w.cfg, next)
	}
	w.cfg = next
	log.Printf("config %s reloaded: %d products", before.Path, len(next.Products))
	w.syncConfig()
}

// syncConfig writes the file's products to the database now, so the panel and the API lock
// their names before the next check (decision 0011).
func (w *worker) syncConfig() {
	if err := w.st.SyncFileProducts(w.cfg.Products); err != nil {
		log.Printf("config: products from the file not written: %v", err)
	}
}

// publishConfig tells the panel and the API how the config file stands (each tick, like the
// worker's heartbeat; the panel reads only its own panel: section of the file).
func (w *worker) publishConfig() {
	if w.conf == nil {
		return
	}
	_, st := w.conf.Current()
	c := store.ConfigStatus{Path: st.Path, Format: "yaml", Digest: st.Digest, FromLastGood: st.FromLastGood,
		Products: len(w.cfg.Products), SeenAt: w.now().UTC()}
	if !st.LoadedAt.IsZero() {
		t := st.LoadedAt.UTC()
		c.LoadedAt = &t
	}
	if st.Err != nil {
		c.Error = st.Err.Error()
		t := st.ErrAt.UTC()
		c.ErrorAt = &t
	}
	if err := w.st.SetConfigStatus(c); err != nil {
		log.Printf("config status: %v", err)
	}
}

// tick runs one tick: 0 when every job went well.
func (w *worker) tick(ctx context.Context) int {
	if w.runner().TickOnce(ctx) {
		return 0
	}
	return 1
}

// job adapts a job that writes its output and returns an exit code.
func (w *worker) job(f func(j *store.Job, sc watch.Schedule, out io.Writer) int) jobs.Handler {
	return func(_ context.Context, j *store.Job, sc watch.Schedule) (string, bool) {
		var buf bytes.Buffer
		code := f(j, sc, &buf)
		return buf.String(), code == 0
	}
}

func (w *worker) check(_ *store.Job, sc watch.Schedule, buf io.Writer) int {
	extra, err := w.st.WebProducts()
	if err != nil {
		fmt.Fprintf(buf, "web products: %v\n", err)
		return 1
	}
	mute := sc.Muted(w.now())
	cfg, _ := w.credentials()
	ns, web := w.channelNotifiers("alerts")
	if web && len(ns) == 0 {
		// channels exist on the panel but none takes alerts: hold them (as when muted)
		// instead of marking them sent to nobody
		fmt.Fprintln(buf, "no channel is set to receive alerts: alerts held")
		mute = true
	}
	var out bytes.Buffer
	for _, f := range checkStarts { // optional parts (report.go: the check's record queues the platform's round)
		f(w.st, sc.EveryHours)
	}
	code := watch.Check(cfg, w.st, watch.Options{Extra: extra, Mute: mute, Notifiers: ns}, &out, &out)
	buf.Write(out.Bytes())
	if code != 0 {
		w.failureNotice(out.String(), w.now(), sc.Loc())
	}
	w.unavailableNotice(cfg, out.String(), w.now(), sc.Loc())
	return code
}

func (w *worker) summary(_ *store.Job, sc watch.Schedule, buf io.Writer) int {
	ns, web := w.channelNotifiers("summary")
	if web && len(ns) == 0 {
		fmt.Fprintln(buf, "no channel is set to receive the summary")
		return 0
	}
	return watch.DailySummary(w.cfg, w.st, false, sc.Loc(), ns, buf, buf)
}

// credentials opens the credentials saved on the panel and returns the config that uses
// them; it also tells the panel, per service, what is in use (web, env, none).
func (w *worker) credentials() (*watch.Config, map[string]string) {
	opened := map[string]string{}
	if w.key != nil {
		sealed, err := w.st.SealedCredentials()
		if err != nil {
			log.Printf("credentials: %v", err)
		}
		for svc, s := range sealed {
			v, err := w.key.OpenBound(s, creds.Binding(svc))
			if err != nil {
				log.Printf("credential %s: %v", svc, err)
				continue
			}
			opened[svc] = v
		}
	}
	cfg, inUse := w.cfg.WithCredentials(opened)
	for svc, u := range inUse {
		if err := w.st.SetInUse(svc, u); err != nil {
			log.Printf("credentials: %v", err)
		}
	}
	return cfg, inUse
}

// testCredential checks a saved credential against its service (never printing it).
func (w *worker) testCredential(service string, out io.Writer) int {
	if !slices.Contains(watch.CredentialServices, service) {
		fmt.Fprintf(out, "unknown service %q\n", service)
		return 1
	}
	if w.key == nil {
		fmt.Fprintln(out, "the worker has no key (RASTREIA_WORKER_KEY)")
		return 1
	}
	sealed, err := w.st.SealedCredentials()
	if err != nil || sealed[service] == "" {
		fmt.Fprintf(out, "no %s credential saved\n", service)
		return 1
	}
	secret, err := w.key.OpenBound(sealed[service], creds.Binding(service))
	if err != nil {
		fmt.Fprintf(out, "%s: %v\n", service, err)
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	ok, detail := watch.CheckCredential(ctx, service, secret, w.cfg)
	if err := w.st.SetCredentialCheck(service, ok, detail, w.now().UTC()); err != nil {
		fmt.Fprintf(out, "%s: %v\n", service, err)
		return 1
	}
	fmt.Fprintf(out, "%s: %s\n", service, detail)
	if !ok {
		return 1
	}
	return 0
}
