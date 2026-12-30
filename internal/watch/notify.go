package watch

import (
	"context"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"gitlab.gutocarvalho.net/open/base/goweb/notify"
)

// Channel kinds, their fields and transports are goweb/notify's; what rastreia adds is
// the text: how findings and summaries read on each kind. A new kind is a Kind in goweb
// plus a case in Channel.Send below.

func init() {
	notify.SetDefault("mattermost", "username", "rastreia")
	notify.SetDefault("email", "subject_prefix", "[rastreia]")
}

// Notifier sends alerts to one channel.
type Notifier interface {
	Name() string
	Send(findings []*Finding) error
	// SendText sends a plain message (daily summary); key makes retries idempotent where supported.
	SendText(subject, text, key string) error
}

// Channel formats rastreia's messages for one channel and hands them to its transport.
type Channel struct {
	kind string
	v    notify.Values
	t    notify.Transport
	err  error // a channel that could not be built fails every send with this
}

// NewChannel makes the notifier of a channel from its values (secrets already opened).
func NewChannel(kind string, v notify.Values) (Notifier, error) {
	k, ok := notify.KindByName(kind)
	if !ok {
		return nil, fmt.Errorf("no notifier for kind %q", kind)
	}
	notify.UserAgent = userAgent() // Version is set by main before any channel is built
	return &Channel{kind: kind, v: v, t: k.New(v)}, nil
}

// BuildNotifiers builds the enabled notifiers of the config file, in a stable order. One whose
// secret is missing fails when it sends, as before.
func (c *Config) BuildNotifiers() []Notifier {
	var out []Notifier
	for _, name := range []string{"mastodon", "mattermost", "email"} {
		t, ok := c.Notifiers[name]
		if !ok || !t.Enabled() {
			continue
		}
		v, err := FromConfig(name, t)
		if err != nil {
			out = append(out, &Channel{kind: name, err: err})
			continue
		}
		n, err := NewChannel(name, v)
		if err != nil {
			out = append(out, &Channel{kind: name, err: err})
			continue
		}
		out = append(out, n)
	}
	return out
}

// FromConfig reads a [notifiers.<kind>] table of the config file as channel values, with its
// *_env secrets read from the environment: what the legacy notifiers and "import from
// config file" use.
func FromConfig(kind string, t Table) (notify.Values, error) {
	k, ok := notify.KindByName(kind)
	if !ok {
		return nil, fmt.Errorf("unknown notifier %q", kind)
	}
	values := notify.Values{}
	for _, f := range k.Fields {
		switch f.Type {
		case notify.FSecret:
			if t.Str(f.Key+"_env", "") == "" {
				continue
			}
			v, err := t.Secret(f.Key)
			if err != nil {
				return nil, err
			}
			values[f.Key] = v
		case notify.FBool:
			if t.Bool(f.Key, false) {
				values[f.Key] = "1"
			}
		case notify.FInt:
			if _, ok := t[f.Key]; ok {
				values[f.Key] = strconv.Itoa(t.Int(f.Key, 0))
			}
		case notify.FEmails:
			values[f.Key] = strings.Join(t.Strings(f.Key, nil), "\n")
		default:
			if v := t.Str(f.Key, ""); v != "" {
				values[f.Key] = v
			}
		}
	}
	if kind == "email" {
		if _, set := values["subject_prefix"]; !set {
			values["subject_prefix"] = "[rastreia]"
		}
		if !t.Bool("starttls", true) { // not a panel field; the config file could turn it off
			values["starttls"] = "0"
		}
	}
	return values, nil
}

// Name is the kind.
func (c *Channel) Name() string { return c.kind }

// Send sends alerts: one post per finding on Mastodon, one message per run elsewhere.
func (c *Channel) Send(findings []*Finding) error {
	if c.err != nil {
		return c.err
	}
	ctx := context.Background()
	switch c.kind {
	case "mastodon":
		mention := c.v.Str("mention", "")
		limit := c.v.Int("max_chars", 500)
		markdown := c.v.Bool("markdown")
		for i, f := range findings {
			var text string
			if markdown {
				head := ""
				if mention != "" {
					head = mention + "\n\n"
				}
				text = head + FormatMarkdown(f, limit-runeLen(head))
			} else {
				head := Headline(f) + "\n\n"
				if mention != "" {
					head = mention + " " + head
				}
				text = head + FormatItem(f, limit, limit-runeLen(head))
			}
			if err := c.t.Send(ctx, notify.Message{Subject: SafeID(f.ID), Text: text, Markdown: markdown, Language: "en", Key: "cve-watch-" + SafeID(f.ID)}); err != nil {
				return err
			}
			if i < len(findings)-1 {
				sleep(time.Second)
			}
		}
		return nil
	case "mattermost":
		items := make([]string, len(findings))
		for i, f := range findings {
			items[i] = MMEscape(FormatItem(f, 500, 0))
		}
		text := fmt.Sprintf("#### :%s: %s\n\n%s", tag(findings), vulnerabilities(findings), strings.Join(items, "\n\n"))
		return c.t.Send(ctx, notify.Message{Subject: "alerts", Text: text})
	case "slack":
		items := make([]string, len(findings))
		for i, f := range findings {
			items[i] = SlackEscape(FormatItem(f, 500, 0))
		}
		text := fmt.Sprintf(":%s: *%s*\n\n%s", tag(findings), vulnerabilities(findings), strings.Join(items, "\n\n"))
		return c.t.Send(ctx, notify.Message{Subject: "alerts", Text: text})
	case "ntfy":
		var ids []string
		for _, f := range findings[:min(3, len(findings))] {
			ids = append(ids, SafeID(f.ID))
		}
		more := ""
		if len(findings) > 3 {
			more = " …"
		}
		items := make([]string, len(findings))
		for i, f := range findings {
			items[i] = FormatItem(f, 400, 0)
		}
		priority := "urgent"
		if countCritical(findings) == 0 {
			priority = "high"
		}
		return c.t.Send(ctx, notify.Message{Subject: fmt.Sprintf("%s: %s%s", counts(findings), strings.Join(ids, ", "), more),
			Text: strings.Join(items, "\n\n"), Priority: priority, Tags: []string{tag(findings)}})
	case "email":
		var ids []string
		for _, f := range findings[:min(3, len(findings))] {
			ids = append(ids, SafeID(f.ID))
		}
		more := ""
		if len(findings) > 3 {
			more = " …"
		}
		items := make([]string, len(findings))
		for i, f := range findings {
			items[i] = FormatItem(f, 1000, 0)
		}
		return c.t.Send(ctx, notify.Message{Subject: fmt.Sprintf("%s: %s%s", counts(findings), strings.Join(ids, ", "), more), Text: strings.Join(items, "\n\n") + "\n"})
	}
	return fmt.Errorf("%s: alerts have no format for this kind yet", c.kind)
}

// counts is "2 critical", "1 high" or "2 critical, 1 high".
func counts(findings []*Finding) string {
	crit := countCritical(findings)
	high := len(findings) - crit
	switch {
	case high == 0:
		return fmt.Sprintf("%d critical", crit)
	case crit == 0:
		return fmt.Sprintf("%d high", high)
	}
	return fmt.Sprintf("%d critical, %d high", crit, high)
}

func vulnerabilities(findings []*Finding) string {
	if len(findings) == 1 {
		return counts(findings) + " vulnerability"
	}
	return counts(findings) + " vulnerabilities"
}

// tag is the emoji name: the siren only when something is critical.
func tag(findings []*Finding) string {
	if countCritical(findings) > 0 {
		return "rotating_light"
	}
	return "warning"
}

// SlackEscape keeps third-party text from becoming Slack markup: &, < and > are the only
// characters Slack reads as control (links, mentions such as <!channel>).
func SlackEscape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
}

// SendText sends a plain message (summary, failure notice, test). The text carries
// product names people typed and lines of the check's output, so it is neutralised like
// an alert: "@" defanged (no mention, no extra recipient of a direct message) and, on the
// kinds that read markup, escaped. The channel's own mention is added after.
func (c *Channel) SendText(subject, text, key string) error {
	if c.err != nil {
		return c.err
	}
	m := notify.Message{Subject: subject, Text: Defang(text), Key: "cve-watch-" + key}
	switch c.kind {
	case "mastodon":
		if mention := c.v.Str("mention", ""); mention != "" {
			m.Text = mention + " " + m.Text
		}
	case "mattermost":
		m.Text = mmEscapeWords(m.Text)
	case "email":
		m.Text = text + "\n" // plain text: nothing reads markup or mentions
	case "slack":
		m.Text = SlackEscape(m.Text)
	}
	return c.t.Send(context.Background(), m)
}

var word = regexp.MustCompile(`\S+`)

// mmEscapeWords is MMEscape word by word: a bare https URL (the panel's link in the
// summary) stays clickable wherever it is on the line, everything else is escaped.
func mmEscapeWords(text string) string {
	return word.ReplaceAllStringFunc(text, func(w string) string {
		if bareURL.MatchString(w) {
			return w
		}
		return mmSpecial.ReplaceAllString(w, `\$1`)
	})
}

// mmSpecial and bareURL: see MMEscape.
var mmSpecial = regexp.MustCompile("([\\\\`*_{}\\[\\]()#+!|>~-])")

// bareURL is a line that is only a link with no markdown in it. A line from a source
// that starts with https:// but carries [ ] ( ) or the like is escaped like any text.
var bareURL = regexp.MustCompile("^https://[^\\s\\[\\]()<>!*`\\\\]+$")

// MMEscape escapes Markdown so third-party text can't inject links, images or
// formatting. Bare URL lines (our own advisory links) stay clickable.
func MMEscape(text string) string {
	lines := strings.Split(text, "\n")
	for i, l := range lines {
		if !bareURL.MatchString(l) {
			lines[i] = mmSpecial.ReplaceAllString(l, `\$1`)
		}
	}
	return strings.Join(lines, "\n")
}

// cut keeps the first n runes.
func cut(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n])
	}
	return s
}
