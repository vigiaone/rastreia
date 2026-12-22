package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"os"

	"gitlab.gutocarvalho.net/open/base/goweb/report"
	"gitlab.gutocarvalho.net/open/vigia/rastreia/internal/store"
	"gitlab.gutocarvalho.net/open/vigia/rastreia/internal/watch"
)

// Reporting to a central platform (vigia_central in rastreia.yaml; goweb/report, decision
// 0012). Every process that records findings queues them when the key is set; only the
// worker sends (one sender per database). Queueing never alerts: alerts are notify's.
//
// It plugs in through init below (the hooks at the top of main.go); nothing else calls it.
// The store's part (the queue table, what Record queues) is internal/store/report.go and the
// config file's (vigia_central) internal/watch/report.go, each plugged in the same way. To
// remove reporting: delete the three report.go files and their report_test.go, the lines
// marked "remove this line with report.go" (TestBuildsWithoutReport does exactly that) and the
// commented vigia_central keys in the example files.

func init() {
	commands["report-all"] = reportAll
	checkerStores = append(checkerStores, queueIfSet)
	workerStarts = append(workerStarts, startReporting)
	configReloads = append(configReloads, keepCentral)
	// 1.1: the worker's name on the platform is a key; the old variable refuses start
	retiredWorker = append(retiredWorker, fileKey{key: "vigia_central.instance_name", env: "RASTREIA_INSTANCE_NAME"})
	checkStarts = append(checkStarts, func(st *store.Store, everyHours int) { st.SetRoundSchedule(everyHours) })
}

// startReporting is the worker's sender: set up at start (queueing on, a bad token logged and
// the alerts kept running without it), started once the worker is past -once.
func startReporting(cfg *watch.Config, st *store.Store) func() {
	rep, err := newReporter(cfg, st, os.Getenv)
	if err != nil { // sending is optional: the alerts keep running without it
		log.Printf("report: not sending to the central platform: %v", err)
	}
	if rep == nil {
		return nil
	}
	return func() {
		go rep.Run(context.Background())
		log.Printf("report: sending the findings to %s", cfg.Central().URL)
	}
}

// keepCentral keeps vigia_central as the worker started: the sender, its token and its
// instance name are set up at start.
func keepCentral(now, next *watch.Config) {
	if next.Central() != now.Central() || next.InstanceName() != now.InstanceName() {
		log.Printf("config: vigia_central changed; it takes effect on restart")
		next.VigiaCentral = now.VigiaCentral
	}
}

// queueIfSet turns queueing on in st when cfg names a platform (the one-off checker: the
// worker sends what it queued).
func queueIfSet(cfg *watch.Config, st *store.Store) {
	if cfg.Central().Enabled() {
		st.EnableReporting(nil)
	}
}

// newReporter is the worker's sender, nil when reporting is off. The token is read here, the
// only place that uses it.
func newReporter(cfg *watch.Config, st *store.Store, getenv func(string) string) (*report.Reporter, error) {
	c := cfg.Central()
	if !c.Enabled() {
		return nil, nil
	}
	token, err := c.Token("vigia_central", getenv)
	if err != nil {
		return nil, err
	}
	name := cfg.InstanceName() // vigia_central.instance_name (RASTREIA_INSTANCE_NAME until 1.1)
	if name == "" {
		name, _ = os.Hostname()
	}
	r := &report.Reporter{Store: st.Report(), URL: c.URL, Token: token, Component: "rastreia",
		AppVersion: version, Instance: name, Log: func(m string) { log.Print(m) }}
	st.EnableReporting(r.Kick)
	return r, nil
}

// reportAll is `rastreia report-all -c rastreia.yaml`: queue every stored finding for the
// platform (the worker sends them). For the first time an installation reports, or after the
// platform lost its data. Nothing is alerted.
func reportAll(args []string, out, errw io.Writer) int {
	fs := flag.NewFlagSet("rastreia report-all", flag.ContinueOnError)
	fs.SetOutput(errw)
	cfgPath := fs.String("c", defaultConfigPath(), "config file ($RASTREIA_CONFIG, else rastreia.yaml)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	cfg, err := watch.LoadConfig(*cfgPath)
	if err != nil {
		fmt.Fprintln(errw, err)
		return 2
	}
	if !cfg.Central().Enabled() {
		fmt.Fprintln(errw, "report-all: no central platform set (vigia_central in the config file)")
		return 2
	}
	st, err := store.Open(cfg.Database, false)
	if err != nil {
		fmt.Fprintln(errw, err)
		return 1
	}
	defer st.Close()
	n, err := st.ReportAll(context.Background())
	if err != nil {
		fmt.Fprintln(errw, err)
		return 1
	}
	fmt.Fprintf(out, "queued %d findings; the worker sends them\n", n)
	return 0
}
