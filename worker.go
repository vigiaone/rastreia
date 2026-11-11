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
	"strings"
	"syscall"
	"time"

	"gitlab.gutocarvalho.net/open/gcn/cve-watch/internal/store"
	"gitlab.gutocarvalho.net/open/gcn/cve-watch/internal/watch"
)

// The worker replaces cron: it reads the schedule from the database, queues what is due
// (checks, the daily summary), runs the queue (including "check now" from the panel) and
// keeps going. It has the secrets; the panel only writes settings and queues jobs.

const (
	workerTick  = 30 * time.Second
	workerLease = 60 * time.Minute // a check takes minutes; a lease this long only matters if the worker died
	resultMax   = 4000
)

type worker struct {
	cfg *watch.Config
	st  *store.Store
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
		if err := w.st.Enqueue("summary", key, "schedule", now, now); err == nil {
			if j, _ := w.st.Claim(now, time.Minute); j != nil {
				_ = w.st.Finish(j.ID, true, "skipped: first start of the worker after the summary hour", now)
			}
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
		code = watch.Check(w.cfg, w.st, watch.Options{Extra: extra, Mute: mute}, &buf, &buf)
	case "summary":
		code = watch.DailySummary(w.cfg, w.st, false, sc.Loc(), &buf, &buf)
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

func firstLines(s string, n int) string {
	ls := strings.SplitN(s, "\n", n+1)
	if len(ls) > n {
		ls = ls[:n]
	}
	return strings.Join(ls, " | ")
}
