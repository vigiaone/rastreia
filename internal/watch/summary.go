package watch

import (
	"fmt"
	"io"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata" // the container has no zoneinfo; without this the summary falls back to UTC
)

// DayReport is what happened in one day: alerts sent, checks run, and the CVEs NVD has
// not analysed yet first listed that day, per product.
type DayReport struct {
	Alerts, Runs, Failed int
	Pending              map[string]int
}

// pendingLines is how many products the summary names; the rest go in one line.
const pendingLines = 8

var dailyDefaults = map[string]string{
	"timezone": "UTC",
	"subject":  "daily summary {date}",
	"ok":       "✅ No critical security problems were found on {date} ({runs} checks).",
	"incomplete": "⚠️ cve-watch could not confirm {date}: {failed} of {runs} checks failed. " +
		"Critical problems may have been missed.",
	"no_runs": "⚠️ cve-watch did not run on {date}. Critical problems may have been missed.",
	"pending": "🔎 On {date} we found {count} CVEs about {product} that NVD has not analysed yet. " +
		"Check on the panel whether they matter: {url}",
	"pending_more": "🔎 And CVEs not analysed yet about {count} more products: {url}",
	"panel_url":    "", // the panel's address, for the links; empty = no link
}

func dailyConfig(cfg map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range dailyDefaults {
		out[k] = v
	}
	for k, v := range cfg {
		out[k] = v
	}
	return out
}

func fill(tmpl, date string, r DayReport) string {
	return strings.NewReplacer("{date}", date, "{alerts}", strconv.Itoa(r.Alerts),
		"{runs}", strconv.Itoa(r.Runs), "{failed}", strconv.Itoa(r.Failed)).Replace(tmpl)
}

// SummaryText is the daily message: how the checks went (left out when alerts were sent
// that day: they already said it), then one line per product with CVEs NVD has not
// analysed yet, first listed that day, linked to the panel. "" = nothing to say.
func SummaryText(r DayReport, date string, dcfg map[string]string) string {
	var parts []string
	if r.Alerts == 0 {
		key := "ok"
		switch {
		case r.Runs == 0:
			key = "no_runs"
		case r.Failed > 0:
			key = "incomplete"
		}
		parts = append(parts, fill(dcfg[key], date, r))
	}
	return strings.Join(append(parts, pendingText(r.Pending, date, dcfg)...), "\n\n")
}

// pendingText is one line per product, most CVEs first, the first pendingLines of them.
func pendingText(counts map[string]int, date string, dcfg map[string]string) []string {
	names := make([]string, 0, len(counts))
	for n, c := range counts {
		if c > 0 {
			names = append(names, n)
		}
	}
	slices.SortFunc(names, func(a, b string) int {
		if counts[a] != counts[b] {
			return counts[b] - counts[a]
		}
		return strings.Compare(strings.ToLower(a), strings.ToLower(b))
	})
	base := strings.TrimRight(dcfg["panel_url"], "/")
	link := func(product string) string {
		if base == "" {
			return ""
		}
		if product == "" {
			return base + "/#pending"
		}
		return base + "/?" + url.Values{"product": {product}}.Encode() + "#pending"
	}
	line := func(tmpl, product string, count int) string {
		s := strings.NewReplacer("{date}", date, "{product}", product, "{count}", strconv.Itoa(count),
			"{url}", link(product)).Replace(tmpl)
		return strings.TrimRight(s, " :") // no panel_url: no dangling ": "
	}
	var out []string
	for i, n := range names {
		if i == pendingLines {
			out = append(out, line(dcfg["pending_more"], "", len(names)-pendingLines))
			break
		}
		out = append(out, line(dcfg["pending"], n, counts[n]))
	}
	return out
}

// strftime understands the few directives a date format needs.
func strftime(t time.Time, f string) string {
	return strings.NewReplacer("%Y", t.Format("2006"), "%y", t.Format("06"), "%m", t.Format("01"),
		"%d", t.Format("02"), "%H", t.Format("15"), "%M", t.Format("04"), "%S", t.Format("05"),
		"%b", t.Format("Jan"), "%%", "%").Replace(f)
}

// DailySummary reports on yesterday (in the configured time zone): it says so when no
// critical alert was sent, or warns when checks failed or did not run.
// tz overrides [daily_summary] timezone (the schedule's zone); nil uses the config's.
// notifiers nil = the ones in config.toml.
func DailySummary(cfg *Config, st State, dryRun bool, tz *time.Location, notifiers []Notifier, out, log io.Writer) int {
	dcfg := dailyConfig(cfg.DailySummary)
	if tz == nil {
		var err error
		if tz, err = time.LoadLocation(dcfg["timezone"]); err != nil {
			fmt.Fprintf(log, "daily_summary: bad timezone %q\n", dcfg["timezone"])
			return 1
		}
	}
	local := now().In(tz)
	today := time.Date(local.Year(), local.Month(), local.Day(), 0, 0, 0, 0, tz)
	yesterday := today.AddDate(0, 0, -1)
	rep, err := st.DayReport(yesterday, today)
	if err != nil {
		fmt.Fprintf(log, "state: %v\n", err)
		return 1
	}
	date := strftime(yesterday, dcfg["date_format"])
	if dcfg["date_format"] == "" {
		date = yesterday.Format("2006-01-02")
	}
	text := SummaryText(rep, date, dcfg)
	fmt.Fprintf(out, "%s: %d alerts, %d checks, %d failed\n", yesterday.Format("2006-01-02"), rep.Alerts, rep.Runs, rep.Failed)
	if text == "" || dryRun {
		if text == "" {
			text = "alerts were sent that day; no summary"
		}
		fmt.Fprintln(out, text)
		return 0
	}
	code := 0
	if notifiers == nil {
		notifiers = cfg.BuildNotifiers()
	}
	for _, n := range notifiers {
		if err := n.SendText(fill(dcfg["subject"], date, rep), text, "daily-"+yesterday.Format("2006-01-02")); err != nil {
			code = 1
			fmt.Fprintf(log, "notifier %s failed: %v\n", n.Name(), err)
			continue
		}
		fmt.Fprintf(out, "sent summary via %s\n", n.Name())
	}
	return code
}
