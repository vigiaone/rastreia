package watch

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"gitlab.gutocarvalho.net/open/base/goweb/notify"
)

type capture struct{ got []notify.Message }

func (c *capture) Send(_ context.Context, m notify.Message) error {
	c.got = append(c.got, m)
	return nil
}

// Product names people typed reach the failure notices and the daily summary: they mention
// nobody and make no markdown link, and the panel's link stays clickable on Mattermost.
func TestNoticesNeutraliseProductNames(t *testing.T) {
	failure := fmt.Sprintf("⚠️ rastreia: the check had problems:\n- web product %q: ghsa: HTTP 404 from https://api.github.com", "@victim@mastodon.social @all")
	link := "[Login required](https://evil.example)"
	summary := SummaryText(DayReport{Runs: 1, Pending: map[string]int{link: 3}}, "2026-12-17",
		dailyConfig(map[string]string{"panel_url": "https://rastreia.example"}))
	for _, kind := range []string{"mastodon", "mattermost", "slack", "ntfy"} {
		c := &capture{}
		ch := &Channel{kind: kind, v: notify.Values{"mention": "@guto"}, t: c}
		for _, text := range []string{failure, summary} {
			if err := ch.SendText("s", text, "k"); err != nil {
				t.Fatal(err)
			}
		}
		for _, m := range c.got {
			for _, bad := range []string{"@victim", "@all", "@mastodon.social"} {
				if strings.Contains(m.Text, bad) {
					t.Errorf("%s: %q left live in %q", kind, bad, m.Text)
				}
			}
		}
		if kind == "mastodon" && !strings.HasPrefix(c.got[0].Text, "@guto ") {
			t.Errorf("the channel's own mention must stay: %q", c.got[0].Text)
		}
		if kind == "mattermost" {
			if strings.Contains(c.got[1].Text, "](") || !strings.Contains(c.got[1].Text, `\[Login required\]`) {
				t.Errorf("markdown link left in the summary: %q", c.got[1].Text)
			}
			if !strings.Contains(c.got[1].Text, " https://rastreia.example/#pending") {
				t.Errorf("the panel's link must stay clickable: %q", c.got[1].Text)
			}
		}
	}
}

// A feed's ID, fixed versions and severity cannot add a line, a link or a mention to an
// alert, and an ID with a control character does not block a Mastodon post.
func TestFeedIDsAndVersionsInShape(t *testing.T) {
	f := &Finding{ID: "CVE-2026-1\nhttps://evil.example/login", Product: "p", Summary: "s", Score: 9.8,
		Severity: "CRITICAL\nhttps://evil.example/sev", Aliases: set("GHSA-x\r\n@all"),
		Fixed:  []string{"https://phish.example/patch", "1.2.3", "2.0\nhttps://evil.example/v"},
		Debian: []string{"trixie 1.0\nhttps://evil.example/d", "bookworm 1:2.3-1", "sid not yet"},
		URLs:   []string{"https://nvd.nist.gov/vuln/detail/CVE-2026-1"}}
	for name, text := range map[string]string{
		"item":     FormatItem(f, 280, 0),
		"markdown": FormatMarkdown(f, 2000),
	} {
		for _, bad := range []string{"evil", "phish", "@all"} {
			if strings.Contains(text, bad) {
				t.Errorf("%s: %q reached the alert:\n%s", name, bad, text)
			}
		}
		for _, good := range []string{"CVE-2026-1", "1.2.3", "bookworm 1:2.3-1", "sid not yet"} {
			if !strings.Contains(text, good) {
				t.Errorf("%s: %q missing:\n%s", name, good, text)
			}
		}
	}
	noScore := &Finding{ID: "CVE-2026-4", Product: "p", Summary: "s", Severity: "critical\nhttps://evil.example/sev"}
	if text := FormatItem(noScore, 280, 0) + FormatMarkdown(noScore, 1000); strings.Contains(strings.ToLower(text), "evil") {
		t.Errorf("a severity in the wrong shape reached the alert:\n%s", text)
	}
	if n := strings.Count(FormatItem(f, 280, 0), "\n"); n != 3 { // title, summary, fix, link
		t.Errorf("%d lines in the plain alert", n+1)
	}
	defer NoRetryWaits()()
	defer func(old func(time.Duration)) { notify.Sleep = old }(notify.Sleep)
	notify.Sleep = func(time.Duration) {}
	posts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		posts++
		w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	n, err := NewChannel("mastodon", notify.Values{"instance": srv.URL, "token": "t"})
	if err != nil {
		t.Fatal(err)
	}
	bad := &Finding{ID: "CVE-2026-2\x01", Product: "p", Summary: "s", Score: 9.8}
	if err := n.Send([]*Finding{bad, {ID: "CVE-2026-3", Product: "p", Summary: "s", Score: 9.8}}); err != nil || posts != 2 {
		t.Fatalf("a control character in an ID: %v, %d posts", err, posts)
	}
}
