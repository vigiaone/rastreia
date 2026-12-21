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
	name := getenv("CVE_WATCH_INSTANCE_NAME")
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
	cfgPath := fs.String("c", "config.toml", "config file")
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
