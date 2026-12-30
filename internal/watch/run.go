package watch

import (
	"fmt"
	"io"
	"maps"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"
)

const overlap = 2 * 24 * time.Hour // re-scan a bit before the last run: NVD scores land late

// pendingFirstDays is how far back the first look for CVEs NVD has not analysed goes
// (about 1,100 changed CVEs a day, all read).
const pendingFirstDays = 7

// Seen is what was recorded the last time a finding was sent (or marked by --init).
type Seen struct {
	KEV, Critical bool
	Silent        bool // recorded without an alert (reason "init")
}

// MarkCritical says whether marking f settles it as critical. One recorded in silence before
// NVD analysed it does not: the alert it would have had after the analysis still goes out.
func MarkCritical(f *Finding, silent bool) bool { return f.Critical() && !(silent && f.Early) }

// RunResult is everything one check stores, written in one transaction.
type RunResult struct {
	At         time.Time
	Critical   []*Finding        // every finding this run that alerts, critical or from its product's min_score (the panel's data), sent or not
	Marked     []*Finding        // findings now recorded as sent (or seen, with --init)
	Silent     bool              // Marked by --init: recorded without an alert
	Seeded     []string          // web products whose first run this was (no longer Silent)
	Rules      map[string]string // the alert rules in force, by product, once their first run is over; nil = unchanged
	SetLastRun bool              // false when a source failed: re-scan the same window next time
	OK         bool
	Errors     []string
	Sources    []string
	Matched    int
	Products   []*Product
	// CVEs NVD has not analysed yet, for the panel only (never sent), and the ones it
	// analysed since. PendingAt is when they were read; zero = the read failed, keep
	// the cursor and try again next run.
	Pending   []*Pending
	Reviewed  []Reviewed
	PendingAt time.Time
}

// Criticals counts the critical findings among the ones that alert.
func (r *RunResult) Criticals() int { return countCritical(r.Critical) }

// State is where runs are recorded (the SQLite store).
type State interface {
	LastRun() (time.Time, error)
	Seen() (map[string]Seen, error)
	Record(r *RunResult) error
	DayReport(start, end time.Time) (DayReport, error)
	AlertRules() (map[string]string, error) // the products' own alert rules already past their first run
	PendingRun() (time.Time, error)         // when CVEs not analysed yet were last read (zero = never)
}

// Why says why f should be sent: a "new" id, already sent but now in "kev", or now
// "critical"; "" means skip.
func Why(f *Finding, seen map[string]Seen) string {
	old, ok := seen[f.ID]
	switch {
	case !ok:
		return "new"
	case f.KEV && !old.KEV:
		return "kev"
	case f.Critical() && !old.Critical && !(old.Silent && f.Early):
		return "critical"
	}
	return ""
}

// Options are the command-line switches of a check.
type Options struct {
	DryRun bool
	Init   bool
	Since  time.Duration // 0 = since the last run
	Extra  []*Product    // products made on the web, merged with the file's (file names win)
	Mute   bool          // alerts held (maintenance): record everything, send nothing, mark nothing
	// Notifiers to alert through; nil = the ones in the config file (channels made on the
	// panel are passed here by the worker).
	Notifiers []Notifier
}

// Check runs every source, keeps the critical findings, sends the new ones and records
// the run. It returns the exit code (1 when anything failed). out gets the progress
// lines, log the errors.
func Check(cfg *Config, st State, opt Options, out, log io.Writer) int {
	t := now()
	var since time.Time
	switch last, err := st.LastRun(); {
	case err != nil:
		fmt.Fprintf(log, "state: %v\n", err)
		return 1
	case opt.Since > 0:
		since = t.Add(-opt.Since)
	case !last.IsZero():
		since = last.Add(-overlap)
	default:
		since = t.AddDate(0, 0, -cfg.FirstRunDays)
	}

	merged := map[string]*Finding{}
	var order []string
	var errs []string
	var unavailable []string // sources down for now (timeout, 5xx): reported, not failed
	sourceFailed := false
	products := append([]*Product{}, cfg.Products...) // file products, then the web ones that run
	var web []*Product
	inFile := map[string]bool{}
	for _, p := range cfg.Products {
		inFile[p.Name] = true
	}
	silent := map[string]bool{}
	for _, p := range opt.Extra {
		if inFile[p.Name] {
			fmt.Fprintf(log, "web product %q skipped: the config file has one with that name\n", p.Name)
			continue
		}
		if err := p.compile(); err != nil {
			fmt.Fprintf(log, "web product skipped: %v\n", err)
			continue
		}
		products = append(products, p)
		web = append(web, p)
		if p.Silent {
			silent[p.Name] = true
		}
	}
	// a product whose own alert rule (min_score, before_analysis) is new or changed: this run
	// records what is already published instead of alerting on all of it
	oldRules, err := st.AlertRules()
	if err != nil {
		fmt.Fprintf(log, "state: %v\n", err)
		return 1
	}
	var settled, newRule []*Product
	for _, p := range cfg.Products {
		if r := p.rule(); r != "" && oldRules[p.Name] != r {
			newRule = append(newRule, p)
		} else {
			settled = append(settled, p)
		}
	}
	byName := map[string]*Product{}
	for _, p := range products {
		byName[p.Name] = p
	}
	srcs := cfg.EnabledSources()
	webFailed := map[string]bool{}
	nvdRead := true // the backlog of a new rule comes from NVD only: no other source holds its first run
	for _, name := range srcs {
		var found []*Finding
		var err error
		if name == "nvd" && len(newRule) > 0 && opt.Since == 0 {
			// the whole max_age_days window, so nothing old alerts later as if it were new
			first := t.AddDate(0, 0, -cfg.Source(name).Int("max_age_days", 90))
			if since.Before(first) {
				first = since
			}
			var more []*Finding
			if found, err = sources[name](settled, since, cfg.Source(name)); err == nil {
				more, err = sources[name](newRule, first, cfg.Source(name))
				found = append(found, more...)
			}
		} else {
			found, err = sources[name](cfg.Products, since, cfg.Source(name))
		}
		if name == "nvd" && err != nil {
			nvdRead = false
		}
		down := false
		switch {
		case err != nil && Unavailable(err):
			// the source is down for now: not our failure, so the run still ends well
			// (and says so); the window is re-scanned next time, nothing is lost
			down = true
			unavailable = append(unavailable, fmt.Sprintf("%s: %v", name, err))
			sourceFailed = true
			fmt.Fprintf(log, "source %s unavailable (re-scanned next run): %v\n", name, err)
			found = nil
		case err != nil: // one source down must not hide the others
			errs = append(errs, fmt.Sprintf("%s: %v", name, err))
			sourceFailed = true
			fmt.Fprintf(log, "source %s failed: %v\n", name, err)
			found = nil
		}
		// web products one by one: a broken one (a repo that does not exist, say) fails
		// alone, without failing the source for every product
		for _, p := range web {
			if down { // the source is down: do not ask it again per product
				webFailed[p.Name] = true
				continue
			}
			wf, err := sources[name]([]*Product{p}, since, cfg.Source(name))
			if err != nil && Unavailable(err) {
				webFailed[p.Name] = true // not seeded: its first run is not over
				sourceFailed = true      // hold the window: re-scanned next run
				unavailable = append(unavailable, fmt.Sprintf("web product %q: %s: %v", p.Name, name, err))
				fmt.Fprintf(log, "web product %q: source %s unavailable (re-scanned next run): %v\n", p.Name, name, err)
				continue
			}
			if err != nil {
				webFailed[p.Name] = true
				errs = append(errs, fmt.Sprintf("web product %q: %s: %v", p.Name, name, err))
				fmt.Fprintf(log, "web product %q: source %s failed: %v\n", p.Name, name, err)
				continue
			}
			found = append(found, wf...)
		}
		for _, f := range found {
			if f.Matched == nil {
				f.Matched = set(f.Product)
			}
			if p := byName[f.Product]; p != nil {
				f.Min = p.MinScore
			}
			key := f.ID
			for _, k := range append([]string{f.ID}, sortedKeys(f.Aliases)...) {
				if merged[k] != nil {
					key = k
					break
				}
			}
			if merged[key] != nil {
				merged[key].Merge(f)
			} else {
				merged[key] = f
				order = append(order, key)
			}
		}
	}

	var critical []*Finding
	for _, k := range order {
		if merged[k].Alerts() {
			critical = append(critical, merged[k])
		}
	}
	slices.SortStableFunc(critical, func(a, b *Finding) int {
		if a.Score != b.Score {
			if a.Score > b.Score {
				return -1
			}
			return 1
		}
		return strings.Compare(a.ID, b.ID)
	})
	seen, err := st.Seen()
	if err != nil {
		fmt.Fprintf(log, "state: %v\n", err)
		return 1
	}
	var fresh []*Finding
	for _, f := range critical {
		if r := Why(f, seen); r != "" {
			f.Reason = r
			fresh = append(fresh, f)
		}
	}
	if len(fresh) > 0 {
		if nvd, ok := cfg.Sources["nvd"]; !ok || nvd.Enabled() {
			EnrichNVD(fresh, cfg.Source("nvd"), log)
		}
		if deb, ok := cfg.Enrich["debian"]; !ok || deb.Enabled() {
			EnrichDebian(fresh, products, cfg.Enrich["debian"], log)
		}
	}
	// CVEs NVD has not analysed yet (panel only): read after the alerts went out, so a slow
	// or large read never holds them
	readPendingNow := func() ([]*Pending, []Reviewed, time.Time) {
		if !slices.Contains(srcs, "nvd") { // the same rule as the alert searches: listed and enabled
			return nil, nil, time.Time{}
		}
		return readPending(cfg, st, products, t, log)
	}
	high := ""
	if n := len(critical) - countCritical(critical); n > 0 {
		high = fmt.Sprintf(" %d high,", n)
	}
	fmt.Fprintf(out, "since %sZ: %d matched, %d critical,%s %d new\n", since.UTC().Format("2006-01-02 15:04"),
		len(merged), countCritical(critical), high, len(fresh))

	if opt.DryRun {
		for _, f := range fresh {
			fmt.Fprintf(out, "\n%s\n%s\n  sources=%s\n", Headline(f), FormatItem(f, 280, 0), strings.Join(f.SortedSources(), ","))
		}
		// on log, not out: out must stay what the Python version prints
		pending, _, _ := readPendingNow()
		for _, p := range pending {
			fmt.Fprintf(log, "not analysed by NVD yet: %s %.1f %s [%s]\n", p.ID, p.Score, p.Status, strings.Join(p.Products, ", "))
		}
		return exit(errs)
	}

	// a new web product's first run: record, do not alert
	var toSend, quiet []*Finding
	for _, f := range fresh {
		if allSilent(f, silent) || firstOfRule(f, byName, newRule) {
			f.Reason = "init"
			quiet = append(quiet, f)
		} else {
			toSend = append(toSend, f)
		}
	}
	notifiers := opt.Notifiers
	if notifiers == nil {
		notifiers = cfg.BuildNotifiers()
	}
	sentOK := true
	if len(toSend) > 0 && opt.Mute {
		fmt.Fprintf(out, "alerts held (muted): %d not sent yet\n", len(toSend))
	}
	if len(toSend) > 0 && !opt.Init && !opt.Mute {
		failures := 0
		for _, n := range notifiers {
			if err := n.Send(toSend); err != nil {
				failures++
				errs = append(errs, fmt.Sprintf("notify %s: %v", n.Name(), err))
				fmt.Fprintf(log, "notifier %s failed: %v\n", n.Name(), err)
			}
		}
		sentOK = failures < len(notifiers) || len(notifiers) == 0
	}
	pending, reviewed, pendingAt := readPendingNow()
	// the run log keeps the outages too (the panel counts them per source), but they do
	// not make the run fail
	res := &RunResult{At: t, Critical: critical, Silent: opt.Init, SetLastRun: !sourceFailed,
		OK: len(errs) == 0, Errors: append(slices.Clone(errs), unavailable...), Sources: srcs,
		Matched: len(merged), Products: cfg.Products, Pending: pending, Reviewed: reviewed, PendingAt: pendingAt}
	if sentOK && !opt.Mute { // if every notifier failed (or alerts are held), keep them unsent: the next run sends them
		res.Marked = fresh
	} else {
		res.Marked = quiet
	}
	for name := range silent { // seeded once its own searches all answered
		if !webFailed[name] {
			res.Seeded = append(res.Seeded, name)
		}
	}
	rules := map[string]string{}
	for _, p := range cfg.Products {
		switch r := p.rule(); {
		case r == "":
		case nvdRead || oldRules[p.Name] == r:
			rules[p.Name] = r
		}
	}
	if !maps.Equal(rules, oldRules) {
		res.Rules = rules
	}
	if err := st.Record(res); err != nil {
		errs = append(errs, "state: "+err.Error())
		fmt.Fprintf(log, "state: %v\n", err)
	}
	msg := strings.Join(errs, "; ")
	if msg == "" {
		msg = fmt.Sprintf("ok: %d new", len(fresh))
		if len(unavailable) > 0 {
			msg += "; unavailable, re-scanned next run: " + strings.Join(unavailable, "; ")
		}
	}
	Heartbeat(HeartbeatURL(cfg, log), len(errs) == 0, msg, log)
	return exit(errs)
}

// readPending reads the CVEs NVD has not analysed yet (FetchPending). It never fails the
// run: these are for the panel, and a failure only means the same window is read again
// next time.
func readPending(cfg *Config, st State, products []*Product, t time.Time, log io.Writer) ([]*Pending, []Reviewed, time.Time) {
	from, err := st.PendingRun()
	if err != nil {
		fmt.Fprintf(log, "state: %v\n", err)
		return nil, nil, time.Time{}
	}
	// never more than pendingFirstDays back: after a long stop the read skips ahead (the
	// alert searches still cover the gap), so it stays small
	if floor := t.AddDate(0, 0, -pendingFirstDays); from.IsZero() || from.Add(-overlap).Before(floor) {
		if !from.IsZero() {
			fmt.Fprintf(log, "CVEs not analysed by NVD yet: last read %s, reading the last %d days only\n", from.UTC().Format("2006-01-02"), pendingFirstDays)
		}
		from = floor
	} else {
		from = from.Add(-overlap)
	}
	pending, reviewed, err := FetchPending(products, from, cfg.Source("nvd"))
	if err != nil {
		fmt.Fprintf(log, "CVEs not analysed by NVD yet (panel only): read again next run: %v\n", err)
		return nil, nil, time.Time{}
	}
	return pending, reviewed, t
}

// allSilent: every product that matched the finding is a new web product on its first
// run. A finding a seeded product also matched is sent as usual.
func allSilent(f *Finding, silent map[string]bool) bool {
	if len(silent) == 0 {
		return false
	}
	for p := range f.Matched {
		if !silent[p] {
			return false
		}
	}
	return len(f.Matched) > 0
}

// firstOfRule: the finding is here only because of an alert rule on its first run (a high
// score, or a CVE NVD has not analysed). What the usual searches find critical is sent.
func firstOfRule(f *Finding, byName map[string]*Product, newRule []*Product) bool {
	if len(newRule) == 0 || f.KEV || (f.Critical() && !f.Early) {
		return false
	}
	first := false
	for name := range f.Matched {
		p := byName[name]
		if p == nil || p.rule() == "" {
			continue
		}
		if !slices.Contains(newRule, p) {
			return false // a rule already in force found it too
		}
		first = true
	}
	return first
}

func countCritical(findings []*Finding) int {
	n := 0
	for _, f := range findings {
		if f.Critical() {
			n++
		}
	}
	return n
}

func exit(errs []string) int {
	if len(errs) > 0 {
		return 1
	}
	return 0
}

// HeartbeatURL is the optional Uptime Kuma push URL. Configured but unset is most
// likely a mistake, so it warns (and the run goes on).
func HeartbeatURL(cfg *Config, log io.Writer) string {
	env := cfg.Heartbeat.Str("url_env", "")
	if env == "" {
		return ""
	}
	u := os.Getenv(env)
	if u == "" {
		fmt.Fprintf(log, "warning: [heartbeat] url_env is set but $%s is empty; running without heartbeat\n", env)
	}
	return u
}

// Heartbeat pushes up/down to Uptime Kuma. It never breaks the run.
func Heartbeat(rawURL string, ok bool, msg string, log io.Writer) {
	if rawURL == "" {
		return
	}
	sep := "?"
	if strings.Contains(rawURL, "?") {
		sep = "&"
	}
	status := "down"
	if ok {
		status = "up"
	}
	q := url.Values{"status": {status}, "msg": {cut(msg, 200)}}
	if _, _, err := do(rawURL+sep+q.Encode(), req{retries: 2}); err != nil {
		fmt.Fprintf(log, "heartbeat failed: %v\n", err)
	}
}

// TestNotifiers sends a fake finding to every enabled notifier.
func TestNotifiers(cfg *Config, out io.Writer) int {
	fake := &Finding{ID: "CVE-0000-00000", Product: "rastreia", Summary: "Test message, please ignore.",
		Score: 10.0, URLs: []string{"https://nvd.nist.gov/"}}
	code := 0
	for _, n := range cfg.BuildNotifiers() {
		if err := n.Send([]*Finding{fake}); err != nil {
			fmt.Fprintf(out, "notifier %s failed: %v\n", n.Name(), err)
			code = 1
			continue
		}
		fmt.Fprintf(out, "sent test via %s\n", n.Name())
	}
	return code
}
