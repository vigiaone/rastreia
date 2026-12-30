package watch

import (
	"fmt"
	"math"
	"regexp"
	"strings"
	"time"
	"unicode"
)

// Every length here counts characters (runes), as Mastodon does: a byte count would
// break the "always fits" guarantee on any accented summary.

// now is replaceable in tests.
var now = func() time.Time { return time.Now().UTC() }

// Label is the score part of an alert: "CVSS 9.1, KEV: exploited in the wild".
func Label(f *Finding) string {
	var bits []string
	switch {
	case f.Score > 0:
		bits = append(bits, fmt.Sprintf("CVSS %.1f", f.Score))
	case severityShape.MatchString(f.Severity):
		bits = append(bits, strings.ToUpper(f.Severity))
	default:
		bits = append(bits, "no score")
	}
	if f.Score > 0 && f.Score < 9.0 && strings.EqualFold(f.Severity, "CRITICAL") {
		bits = append(bits, "vendor rates it CRITICAL")
	}
	if f.Early {
		bits = append(bits, "not analysed by NVD yet")
	}
	if f.KEV {
		bits = append(bits, "KEV: exploited in the wild")
	}
	return strings.Join(bits, ", ")
}

// Feed fields that are not prose (advisory IDs, versions, severity) reach the alerts only
// in their expected shape: no space, newline or control character, no "/" or "@", so a
// feed entry can never add a line, a link or a mention, or break a request header (the ID
// is Mastodon's Idempotency-Key).
var (
	idShape       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)
	idHead        = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}`)
	versionShape  = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z.+~:_-]{0,63}$`)
	debianShape   = regexp.MustCompile(`^[a-z][a-z0-9-]{0,30} (not yet|[0-9A-Za-z][0-9A-Za-z.+~:_-]{0,63})$`)
	severityShape = regexp.MustCompile(`^[A-Za-z]{1,20}$`)
)

// SafeID is an advisory ID as it may appear in an alert: CVE-…, GHSA-… pass as they are;
// of anything else only the leading letters, digits, "-" and "_" (at most 64) are kept.
func SafeID(id string) string {
	if idShape.MatchString(id) {
		return id
	}
	if head := idHead.FindString(id); head != "" {
		return head
	}
	return "unknown-id"
}

// safeItems keeps the items in shape; the rest are left out (a feed's odd value never
// shows, and with none left the line says the fix is unknown).
func safeItems(xs []string, shape *regexp.Regexp) []string {
	var out []string
	for _, x := range xs {
		if shape.MatchString(x) {
			out = append(out, x)
		}
	}
	return out
}

const zwsp = "​"

// Defang neutralises @mentions in third-party text so it can't notify or add recipients.
func Defang(text string) string { return strings.ReplaceAll(text, "@", "@"+zwsp) }

const oldDays = 30 // published longer ago than this = "old" in the headline

// days is Python's timedelta.days: whole days, rounded down.
func days(d time.Duration) int { return int(math.Floor(d.Hours() / 24)) }

// HeadlineParts says why an alert fires now, so an old CVE does not look like a stale
// or repeated alert.
func HeadlineParts(f *Finding) (kind, why string) {
	t := now()
	switch f.Reason {
	case "kev":
		return "update", "now exploited in the wild (added to CISA KEV)"
	case "critical":
		return "update", "now rated critical"
	}
	if !f.Published.IsZero() && days(t.Sub(f.Published)) > oldDays {
		if !f.KEVAdded.IsZero() && days(t.Sub(f.KEVAdded)) <= 7 {
			return "old vulnerability", "just added to CISA KEV (exploited in the wild)"
		}
		if !f.Critical() {
			return "old high-severity vulnerability", "recently updated"
		}
		return "old vulnerability", "recently updated to critical"
	}
	if !f.Critical() {
		return "high-severity vulnerability", ""
	}
	return "critical vulnerability", ""
}

// Headline is the first line of a plain-text alert.
func Headline(f *Finding) string {
	kind, why := HeadlineParts(f)
	if why != "" {
		return sign(f) + kind + ", " + why
	}
	return sign(f) + kind
}

// sign opens an alert: the siren is for critical ones only.
func sign(f *Finding) string {
	if f.Critical() {
		return "🚨 "
	}
	return "⚠️ "
}

func runeLen(s string) int { return len([]rune(s)) }

// truncate cuts s to max characters, ending in "…"; trimRight runs on the cut text.
func truncate(s string, max int, trimRight func(string) string) string {
	if runeLen(s) <= max {
		return s
	}
	if max <= 1 {
		return ""
	}
	return trimRight(string([]rune(s)[:max-1])) + "…"
}

func rstrip(s string) string { return strings.TrimRightFunc(s, unicode.IsSpace) }

// safeRefs keeps the feed's links that are plain https URLs: no space, no markup, no "@"
// (a feed's text never makes a mention, a link label or a line of its own in an alert).
func safeRefs(urls []string) []string {
	var out []string
	for _, u := range urls {
		if bareURL.MatchString(u) && !strings.Contains(u, "@") && len(u) <= 300 {
			out = append(out, u)
		}
	}
	return out
}

func firstLine(s string) string {
	s = strings.ReplaceAll(strings.TrimSpace(s), "\r", "")
	return strings.SplitN(s, "\n", 2)[0]
}

// FormatItem is the plain-text alert body. maxLen (0 = none) caps the whole item; the
// summary shrinks so the date, fix and link always fit.
func FormatItem(f *Finding, maxSummary, maxLen int) string {
	title := Defang(fmt.Sprintf("%s: %s (%s)", f.Product, SafeID(f.ID), Label(f)))
	var tail []string
	link := ""
	if refs := safeRefs(f.URLs); len(refs) > 0 {
		link = refs[0]
	}
	for _, x := range []string{DateLine(f), Defang(FixLine(f, 5)), link} {
		if x != "" {
			tail = append(tail, x)
		}
	}
	if maxLen > 0 {
		room := maxLen - runeLen(title) - 1
		for _, x := range tail {
			room -= runeLen(x) + 1
		}
		maxSummary = min(maxSummary, room)
	}
	summary := truncate(Defang(firstLine(f.Summary)), maxSummary, rstrip)
	var out []string
	for _, x := range append([]string{title, summary}, tail...) {
		if x != "" {
			out = append(out, x)
		}
	}
	return strings.Join(out, "\n")
}

var mdSpecial = regexp.MustCompile("([\\\\`*_\\[\\]#<>|~])")

// MDEscape keeps third-party text from turning into markdown headings, links or emphasis.
func MDEscape(text string) string { return mdSpecial.ReplaceAllString(text, `\$1`) }

// FormatMarkdown is the alert with Event, DESC, IDs, timeline, status and ref sections
// (for servers that render text/markdown, e.g. glitch-soc). The description shrinks so
// everything else always fits in maxLen characters.
func FormatMarkdown(f *Finding, maxLen int) string {
	kind, why := HeadlineParts(f)
	sub := MDEscape(Defang(f.Product))
	if why != "" {
		sub += " · " + why
	}
	ids := []string{SafeID(f.ID)}
	for _, a := range f.SortedAliases() {
		ids = append(ids, SafeID(a))
	}
	for _, b := range strings.Split(Label(f), ", ") {
		ids = append(ids, strings.ReplaceAll(b, "KEV: exploited in the wild", "CISA KEV (exploited in the wild)"))
	}
	sections := []string{"## IDs\n\n" + bullets(ids, func(x string) string { return MDEscape(Defang(x)) })}
	var timeline []string
	for _, x := range strings.Split(DateLine(f), " · ") {
		if x != "" {
			timeline = append(timeline, strings.TrimSpace(x))
		}
	}
	if len(timeline) > 0 {
		sections = append(sections, "## timeline\n\n"+bullets(timeline, nil))
	}
	status := strings.Split(strings.TrimPrefix(FixLine(f, 5), "fix: "), " · ")
	sections = append(sections, "## status\n\n"+bullets(status, func(x string) string { return MDEscape(Defang(x)) }))
	if refs := safeRefs(f.URLs); len(refs) > 0 {
		sections = append(sections, "## ref\n\n"+bullets(refs[:min(2, len(refs))], nil))
	}
	head := "## Event\n\n" + sign(f) + kind + "\n\n" + sub + "\n\n## DESC\n\n"
	tail := "\n\n" + strings.Join(sections, "\n\n")
	desc := MDEscape(Defang(firstLine(f.Summary)))
	room := maxLen - runeLen(head) - runeLen(tail)
	desc = truncate(desc, room, func(s string) string { return strings.TrimRight(rstrip(s), `\`) })
	return head + desc + tail
}

func bullets(xs []string, esc func(string) string) string {
	lines := make([]string, len(xs))
	for i, x := range xs {
		if esc != nil {
			x = esc(x)
		}
		lines[i] = "- " + x
	}
	return strings.Join(lines, "\n")
}

func ago(d time.Time) string {
	n := days(now().Sub(d))
	when := fmt.Sprintf("%d days ago", n)
	switch {
	case n <= 0:
		when = "today"
	case n == 1:
		when = "1 day ago"
	}
	return d.Format("2006-01-02") + ", " + when
}

// DateLine is "published …, N days ago · updated … · in KEV since …".
func DateLine(f *Finding) string {
	var parts []string
	if !f.Published.IsZero() {
		parts = append(parts, "published "+ago(f.Published))
	}
	if !f.Updated.IsZero() && (f.Published.IsZero() || days(f.Updated.Sub(f.Published)) >= 1) {
		parts = append(parts, "updated "+ago(f.Updated))
	}
	if !f.KEVAdded.IsZero() {
		parts = append(parts, "in KEV since "+ago(f.KEVAdded))
	}
	return strings.Join(parts, " · ")
}

// FixLine is "fix: upstream 1.2.3 · debian trixie 1.2.3-1", or says it is unknown.
func FixLine(f *Finding, maxItems int) string {
	var parts []string
	fixed, debian := safeItems(f.Fixed, versionShape), safeItems(f.Debian, debianShape)
	switch {
	case len(fixed) > 0:
		shown := fixed[:min(maxItems, len(fixed))]
		more, tail := "", ""
		if len(fixed) > maxItems {
			more = fmt.Sprintf(" (+%d)", len(fixed)-maxItems)
		}
		if f.Unfixed {
			tail = ", some lines unfixed"
		}
		parts = append(parts, "upstream "+strings.Join(shown, ", ")+more+tail)
	case f.Unfixed:
		parts = append(parts, "no upstream fix yet")
	}
	if len(debian) > 0 {
		parts = append(parts, "debian "+strings.Join(debian, ", "))
	}
	if len(parts) == 0 {
		return "fix: unknown, check the advisory"
	}
	return "fix: " + strings.Join(parts, " · ")
}
