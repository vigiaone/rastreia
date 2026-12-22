package watch

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"gitlab.gutocarvalho.net/open/base/goweb/notify"
)

// TestNotifierRequestsGolden pins exactly what the notifiers send (body and the headers that
// matter), so moving them into a shared module cannot change a message. The first run writes
// testdata/notifier-requests.golden; later runs must match it byte for byte.
func TestNotifierRequestsGolden(t *testing.T) {
	sleep = func(time.Duration) {}
	notify.Sleep = func(time.Duration) {}
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var v map[string]any
		_ = json.Unmarshal(b, &v)
		norm, _ := json.Marshal(v) // keys sorted
		if ua := r.Header.Get("User-Agent"); ua != userAgent() {
			t.Errorf("User-Agent %q", ua)
		}
		got = append(got, r.Method+" "+r.URL.Path+" auth="+r.Header.Get("Authorization")+" idem="+r.Header.Get("Idempotency-Key")+" ctype="+r.Header.Get("Content-Type")+"\n"+string(norm))
		w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	t.Setenv("G_TOKEN", "tok")
	t.Setenv("G_HOOK", srv.URL+"/hooks/x")
	pub := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	now = func() time.Time { return time.Date(2026, 11, 11, 12, 0, 0, 0, time.UTC) }
	defer func() { now = func() time.Time { return time.Now().UTC() } }()
	fs := []*Finding{
		{ID: "CVE-2026-1", Product: "Linux kernel", Summary: "Ação *perigosa* @admin " + strings.Repeat("é", 300), Score: 9.8, KEV: true,
			Published: pub, KEVAdded: pub, Fixed: []string{"6.12.1"}, Debian: []string{"trixie not yet"}, URLs: []string{"https://nvd.nist.gov/vuln/detail/CVE-2026-1"}, Reason: "new"},
		{ID: "GHSA-x", Product: "Rancher", Summary: "short [x](y)", Severity: "critical", URLs: []string{"https://github.com/a"}, Reason: "critical"},
	}
	for _, md := range []bool{true, false} {
		m := legacy(t, "mastodon", Table{"instance": srv.URL, "token_env": "G_TOKEN", "mention": "@guto", "visibility": "direct", "max_chars": int64(500), "markdown": md})
		if err := m.Send(fs); err != nil {
			t.Fatal(err)
		}
		if err := m.SendText("daily summary 2026-11-10", "✅ No critical security problems were found on 2026-11-10 (4 checks).", "daily-2026-11-10"); err != nil {
			t.Fatal(err)
		}
	}
	mm := legacy(t, "mattermost", Table{"webhook_url_env": "G_HOOK", "username": "rastreia", "channel": "town"})
	if err := mm.Send(fs); err != nil {
		t.Fatal(err)
	}
	if err := mm.SendText("s", "plain text", "k"); err != nil {
		t.Fatal(err)
	}
	out := strings.Join(got, "\n---\n")
	const file = "testdata/notifier-requests.golden"
	want, err := os.ReadFile(file)
	if os.IsNotExist(err) {
		os.MkdirAll("testdata", 0o755)
		if err := os.WriteFile(file, []byte(out), 0o644); err != nil {
			t.Fatal(err)
		}
		t.Skip("golden written; run again")
	}
	if string(want) != out {
		t.Fatalf("notifier requests changed:\n%s", out)
	}
}

// legacy builds a config file notifier the way a run does.
func legacy(t *testing.T, kind string, tab Table) Notifier {
	t.Helper()
	c := &Config{Notifiers: map[string]Table{kind: tab}}
	ns := c.BuildNotifiers()
	if len(ns) != 1 {
		t.Fatalf("%s: %d notifiers", kind, len(ns))
	}
	return ns[0]
}
