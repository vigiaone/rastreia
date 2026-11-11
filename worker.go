package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"

	"gitlab.gutocarvalho.net/open/gcn/cve-watch/internal/seal"
	"gitlab.gutocarvalho.net/open/gcn/cve-watch/internal/store"
	"gitlab.gutocarvalho.net/open/gcn/cve-watch/internal/watch"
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
	cfg *watch.Config
	st  *store.Store
	key *seal.Key // opens the credentials saved on the panel; nil = none can be saved
	now func() time.Time
	log io.Writer
}

func runWorker(args []string, errw io.Writer) int {
	fs := flag.NewFlagSet("cve-watch worker", flag.ContinueOnError)
	fs.SetOutput(errw)
	cfgPath := fs.String("c", "config.toml", "config file")
	once := fs.Bool("once", false, "one tick and exit (tests, debugging)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	cfg, err := watch.LoadConfig(*cfgPath)
	if err != nil {
		fmt.Fprintln(errw, err)
		return 2
	}
	st, err := store.Open(cfg.Database, false)
	if err != nil {
		fmt.Fprintln(errw, err)
		return 1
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
	w := &worker{cfg: cfg, st: st, now: time.Now, log: errw}
	if k := os.Getenv("CVE_WATCH_WORKER_KEY"); k != "" {
		if w.key, err = seal.ParsePrivate(k); err != nil {
			fmt.Fprintln(errw, "CVE_WATCH_WORKER_KEY:", err)
			return 2
		}
	} else {
		log.Printf("CVE_WATCH_WORKER_KEY is not set: credentials cannot be saved on the panel (the *_env ones are used)")
	}
	if *once {
		return w.tick(context.Background())
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	log.Printf("cve-watch %s worker started", version)
	t := time.NewTicker(workerTick)
	defer t.Stop()
	for {
		w.tick(ctx)
		select {
		case <-ctx.Done():
			log.Printf("worker stopping")
			return 0
		case <-t.C:
		}
	}
}

// tick: say alive, recover dead jobs, queue what is due, run what is queued.
func (w *worker) tick(ctx context.Context) int {
	now := w.now().UTC()
	if err := w.st.WorkerSeen(now); err != nil {
		log.Printf("worker: %v", err)
		return 1
	}
	if n, err := w.st.Requeue(now); err != nil {
		log.Printf("requeue: %v", err)
	} else if n > 0 {
		log.Printf("requeued %d job(s) whose worker stopped", n)
	}
	if w.key != nil {
		if err := w.st.SetMeta("worker_pubkey", w.key.PublicHex()); err != nil {
			log.Printf("worker key: %v", err)
		}
	}
	w.credentials() // report what is in use, for the panel
	sc, err := w.schedule(now)
	if err != nil {
		log.Printf("schedule: %v", err)
		return 1
	}
	if err := w.queueDue(sc, now); err != nil {
		log.Printf("queue: %v", err)
	}
	code := 0
	for ctx.Err() == nil {
		j, err := w.st.Claim(w.now().UTC(), workerLease)
		if err != nil {
			log.Printf("claim: %v", err)
			return 1
		}
		if j == nil {
			break
		}
		if c := w.run(j, sc); c != 0 {
			code = c
		}
	}
	return code
}

// schedule reads the schedule, writing the default (the old cron's) the first time.
func (w *worker) schedule(now time.Time) (watch.Schedule, error) {
	sc, ok, err := w.st.Schedule()
	if err != nil || ok {
		return sc, err
	}
	sc = watch.DefaultSchedule(w.cfg)
	return sc, w.st.SaveSchedule(sc, "install", sc.Describe(), now)
}

func (w *worker) queueDue(sc watch.Schedule, now time.Time) error {
	last, err := w.st.LastCheck()
	if err != nil {
		return err
	}
	seenSummary, err := w.st.HasKind("summary")
	if err != nil {
		return err
	}
	due := sc.WhatIsDue(now, last.At, !seenSummary)
	if !due.CheckSlot.IsZero() {
		key := "check@" + due.CheckSlot.UTC().Format(time.RFC3339)
		if err := w.st.Enqueue("check", key, "schedule", due.CheckSlot, now); err == nil {
			log.Printf("queued check for %s", due.CheckSlot.In(sc.Loc()).Format("2006-01-02 15:04"))
		} else if !errors.Is(err, store.ErrQueued) {
			return err
		}
	}
	if due.SummaryDate != "" {
		if err := w.st.Enqueue("summary", "summary@"+due.SummaryDate, "schedule", now, now); err != nil && !errors.Is(err, store.ErrQueued) {
			return err
		}
	} else if sc.Summary && !seenSummary && !now.Before(sc.SummaryAt(now)) {
		// first start after today's summary hour: the old cron may have sent it; mark the day done
		key := "summary@" + sc.SummaryAt(now).Format("2006-01-02")
		if err := w.st.MarkDone("summary", key, "skipped: first start of the worker after the summary hour", now); err != nil {
			return err
		}
	}
	return nil
}

// run executes one job and records its result.
func (w *worker) run(j *store.Job, sc watch.Schedule) int {
	var buf bytes.Buffer
	code := 0
	switch j.Kind {
	case "check":
		extra, err := w.st.WebProducts()
		if err != nil {
			fmt.Fprintf(&buf, "web products: %v\n", err)
			code = 1
			break
		}
		mute := sc.Muted(w.now())
		cfg, _ := w.credentials()
		ns, web := w.channelNotifiers("alerts")
		if web && len(ns) == 0 {
			// channels exist on the panel but none takes alerts: hold them (as when muted)
			// instead of marking them sent to nobody
			fmt.Fprintln(&buf, "no channel is set to receive alerts: alerts held")
			mute = true
		}
		code = watch.Check(cfg, w.st, watch.Options{Extra: extra, Mute: mute, Notifiers: ns}, &buf, &buf)
		if code != 0 {
			w.failureNotice(buf.String(), w.now(), sc.Loc())
		}
	case "test_credential":
		code = w.testCredential(j.Payload, &buf)
	case "test_channel":
		code = w.testChannel(j.Payload, j.CreatedBy, &buf)
	case "import_channels":
		code = w.importChannels(j.CreatedBy, &buf)
	case "summary":
		ns, web := w.channelNotifiers("summary")
		if web && len(ns) == 0 {
			fmt.Fprintln(&buf, "no channel is set to receive the summary")
			break
		}
		code = watch.DailySummary(w.cfg, w.st, false, sc.Loc(), ns, &buf, &buf)
	default:
		fmt.Fprintf(&buf, "unknown job kind %q\n", j.Kind)
		code = 1
	}
	res := strings.TrimSpace(buf.String())
	if len(res) > resultMax {
		res = res[:resultMax] + "…"
	}
	log.Printf("job %d %s (%s): exit %d: %s", j.ID, j.Kind, j.CreatedBy, code, firstLines(res, 3))
	if err := w.st.Finish(j.ID, code == 0, res, w.now().UTC()); err != nil {
		log.Printf("finish job %d: %v", j.ID, err)
		return 1
	}
	return code
}

// credentials opens the credentials saved on the panel and returns the config that uses
// them; it also tells the panel, per service, what is in use (web, env, none).
func (w *worker) credentials() (*watch.Config, map[string]string) {
	creds := map[string]string{}
	if w.key != nil {
		sealed, err := w.st.SealedCredentials()
		if err != nil {
			log.Printf("credentials: %v", err)
		}
		for svc, s := range sealed {
			v, err := w.key.OpenBound(s, watch.CredentialBinding(svc))
			if err != nil {
				log.Printf("credential %s: %v", svc, err)
				continue
			}
			creds[svc] = v
		}
	}
	cfg, inUse := w.cfg.WithCredentials(creds)
	for svc, u := range inUse {
		if err := w.st.SetMeta("cred_in_use_"+svc, u); err != nil {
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
		fmt.Fprintln(out, "the worker has no key (CVE_WATCH_WORKER_KEY)")
		return 1
	}
	sealed, err := w.st.SealedCredentials()
	if err != nil || sealed[service] == "" {
		fmt.Fprintf(out, "no %s credential saved\n", service)
		return 1
	}
	secret, err := w.key.OpenBound(sealed[service], watch.CredentialBinding(service))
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

func firstLines(s string, n int) string {
	ls := strings.SplitN(s, "\n", n+1)
	if len(ls) > n {
		ls = ls[:n]
	}
	return strings.Join(ls, " | ")
}
