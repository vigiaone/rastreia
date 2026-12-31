package main

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"gitlab.gutocarvalho.net/open/base/goweb/notify"
	"gitlab.gutocarvalho.net/open/base/goweb/seal"
	"gitlab.gutocarvalho.net/open/vigia/rastreia/internal/watch"
)

// fakeUpstreams: a KEV feed whose CVE id the test changes, a Mastodon instance and a
// Mattermost webhook that count what they get.
type fakeUpstreams struct {
	mu       sync.Mutex
	cve      string
	mastodon []string // Authorization headers
	mm       int
	srv      *httptest.Server
}

func newFakeUpstreams(t *testing.T) *fakeUpstreams {
	f := &fakeUpstreams{cve: "CVE-2026-11"}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		switch {
		case r.URL.Path == "/kev":
			w.Write([]byte(`{"vulnerabilities":[{"cveID":"` + f.cve + `","vendorProject":"Linux","product":"Kernel","vulnerabilityName":"x","shortDescription":"x","dateAdded":"` + time.Now().UTC().Format("2006-01-02") + `"}]}`))
		case r.URL.Path == "/api/v1/statuses":
			f.mastodon = append(f.mastodon, r.Header.Get("Authorization"))
			w.Write([]byte(`{}`))
		case strings.HasPrefix(r.URL.Path, "/hooks/"):
			f.mm++
			w.Write([]byte(`ok`))
		}
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeUpstreams) counts() (int, int, []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.mastodon), f.mm, append([]string{}, f.mastodon...)
}

// channelWorker: a worker on lastDB whose the config file has a Mattermost notifier (the
// legacy path) and the fake KEV feed.
func channelWorker(t *testing.T, up *fakeUpstreams) *worker {
	t.Helper()
	t.Setenv("TEST_MM_HOOK", up.srv.URL+"/hooks/legacy")
	p := filepath.Join(t.TempDir(), "rastreia.yaml")
	os.WriteFile(p, []byte(`database: x.db
sources:
  nvd: {enabled: false}
  kev: {url: "`+up.srv.URL+`/kev"}
enrich:
  debian: {enabled: false}
notifiers:
  mattermost: {webhook_url_env: TEST_MM_HOOK}
products:
  - name: Linux kernel
    kev: ["^Linux Kernel"]
`), 0o600)
	cfg, err := watch.LoadConfig(p)
	if err != nil {
		t.Fatal(err)
	}
	priv, _ := seal.NewPrivate()
	key, _ := seal.ParsePrivate(priv)
	// from 10:00 to 10:10 UTC the daily summary is due on a first start, and would be one more post: that hour runs as 11:00
	now := func() time.Time {
		n := time.Now()
		if n.UTC().Hour() == 10 {
			n = n.Add(time.Hour)
		}
		return n
	}
	return &worker{cfg: cfg, st: lastDB, key: key, now: now, log: io.Discard}
}

func checkNow(t *testing.T, w *worker) {
	t.Helper()
	if err := w.st.Enqueue("check", "check@manual", "ana", time.Now(), time.Now()); err != nil {
		t.Fatal(err)
	}
	w.tick(context.Background())
}

func TestChannelsEndToEnd(t *testing.T) {
	up := newFakeUpstreams(t)
	ts := testServerAs(t, "gcn", "admin")
	w := channelWorker(t, up)
	w.tick(context.Background()) // publishes the key
	checkNow(t, w)               // alerts via the config file (no channel yet)
	if _, mm, _ := up.counts(); mm != 1 {
		t.Fatalf("legacy notifier first: mm=%d", mm)
	}

	// an admin creates a Mastodon channel on the panel
	const token = "MASTO-SECRET-42"
	v := url.Values{"kind": {"mastodon"}, "name": {"DM do @alertas"}, "enabled": {"1"}, "receives": {"alerts", "summary"},
		"f_instance": {up.srv.URL}, "f_token": {token}, "f_mention": {"@guto"}, "f_visibility": {"direct"}, "f_max_chars": {"1200"}}
	res, body := post(t, ts.URL+"/settings/notifications/save", v)
	if res.Header.Get("Location") != "/settings/notifications?done=ch_created" {
		// http:// to 127.0.0.1 is allowed for tests (secureURL)
		t.Fatalf("create: %d %s", res.StatusCode, body)
	}
	chans, _ := lastDB.Channels()
	if len(chans) != 1 || strings.Contains(chans[0].Sealed["token"], token) || chans[0].Settings["token"] != "" {
		t.Fatalf("stored: %+v", chans)
	}
	if _, body := get(t, ts.URL+"/settings/notifications"); strings.Contains(body, token) || !strings.Contains(body, "DM do @alertas") {
		t.Fatal("the page lists the channel, never its secret")
	}

	// a new CVE: it goes through the channel with the saved token; the config file no longer counts
	up.mu.Lock()
	up.cve = "CVE-2026-12"
	up.mu.Unlock()
	checkNow(t, w)
	n, mm, auths := up.counts()
	if n != 1 || auths[0] != "Bearer "+token || mm != 1 {
		t.Fatalf("channel path: mastodon=%d mm=%d auth=%v", n, mm, auths)
	}
	ds, _ := lastDB.Deliveries(5)
	if len(ds) == 0 || !ds[0].OK || !strings.Contains(ds[0].What, "CVE-2026-12") {
		t.Fatalf("delivery: %+v", ds)
	}

	// send test
	id := chans[0].ID
	post(t, ts.URL+"/settings/notifications/state", url.Values{"id": {itoa(id)}, "op": {"test"}})
	w.tick(context.Background())
	if n, _, _ := up.counts(); n != 2 {
		t.Fatalf("test message: %d", n)
	}

	// edit with the secret left empty keeps it
	v.Set("id", itoa(id))
	v.Set("f_token", "")
	v.Set("name", "DM renamed")
	if res, _ := post(t, ts.URL+"/settings/notifications/save", v); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("edit: %d", res.StatusCode)
	}
	c, _ := lastDB.Channel(id)
	if c.Name != "DM renamed" || c.Sealed["token"] != chans[0].Sealed["token"] {
		t.Fatal("an empty secret field keeps the stored one")
	}

	// turned off: no channel takes alerts -> held, not marked as sent to nobody
	if res, _ := post(t, ts.URL+"/settings/notifications/state", url.Values{"id": {itoa(id)}, "op": {"delete"}}); res.StatusCode != http.StatusConflict {
		t.Fatalf("deleting an enabled channel: %d", res.StatusCode)
	}
	post(t, ts.URL+"/settings/notifications/state", url.Values{"id": {itoa(id)}, "op": {"disable"}})
	up.mu.Lock()
	up.cve = "CVE-2026-13"
	up.mu.Unlock()
	checkNow(t, w)
	seen, _ := lastDB.Seen()
	if _, sent := seen["CVE-2026-13"]; sent {
		t.Fatal("with no channel for alerts the CVE must be held")
	}
	if _, body := get(t, ts.URL+"/settings/notifications"); !strings.Contains(body, "No enabled channel receives alerts") {
		t.Error("the page warns that nobody gets alerts")
	}
	post(t, ts.URL+"/settings/notifications/state", url.Values{"id": {itoa(id)}, "op": {"enable"}})
	checkNow(t, w)
	if seen, _ = lastDB.Seen(); seen["CVE-2026-13"] == (watch.Seen{}) {
		t.Fatal("held alert sent once a channel takes alerts again")
	}
}

func TestChannelsImportFromConfig(t *testing.T) {
	up := newFakeUpstreams(t)
	ts := testServerAs(t, "gcn", "admin")
	w := channelWorker(t, up)
	w.tick(context.Background())
	if _, body := get(t, ts.URL+"/settings/notifications"); !strings.Contains(body, `value="import"`) {
		t.Fatal("with no channel and a worker key, the import button shows")
	}
	post(t, ts.URL+"/settings/notifications/state", url.Values{"op": {"import"}})
	w.tick(context.Background())
	chans, _ := lastDB.Channels()
	if len(chans) != 1 || chans[0].Kind != "mattermost" || chans[0].Sealed["webhook_url"] == "" || chans[0].CreatedBy != "ana" {
		t.Fatalf("imported: %+v", chans)
	}
	if strings.Contains(chans[0].Sealed["webhook_url"], "/hooks/legacy") {
		t.Fatal("the webhook URL is sealed")
	}
	// the imported channel works (its sealed URL opens to the same webhook)
	_, before, _ := up.counts()
	up.mu.Lock()
	up.cve = "CVE-2026-21"
	up.mu.Unlock()
	checkNow(t, w)
	if _, after, _ := up.counts(); after != before+1 {
		t.Fatalf("imported channel sends: %d -> %d", before, after)
	}
}

func TestChannelsPermissions(t *testing.T) {
	es := testServerAs(t, "gcn", "editor")
	if res, body := get(t, es.URL+"/settings/notifications"); res.StatusCode != 200 || strings.Contains(body, "/settings/notifications/form") {
		t.Fatal("an editor sees channels, no edit links")
	}
	if res, _ := get(t, es.URL+"/settings/notifications/form?kind=mastodon"); res.StatusCode != http.StatusForbidden {
		t.Fatalf("editor form: %d", res.StatusCode)
	}
	if res, _ := post(t, es.URL+"/settings/notifications/save", url.Values{"kind": {"mastodon"}}); res.StatusCode != http.StatusForbidden {
		t.Fatalf("editor save: %d", res.StatusCode)
	}
	as := testServerAs(t, "gcn", "admin")
	lastDB.SetMeta("worker_pubkey", strings.Repeat("ab", 32))
	res, body := post(t, as.URL+"/settings/notifications/save", url.Values{"kind": {"mastodon"}, "name": {"x"}, "f_instance": {"http://evil.example"}, "f_token": {"SECRET-XYZ"}})
	if res.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(body, "https://") || strings.Contains(body, "SECRET-XYZ") {
		t.Fatalf("invalid URL refused, secret not echoed: %d", res.StatusCode)
	}
	if res, _ := get(t, as.URL+"/settings/notifications/form?kind=telegram"); res.StatusCode != http.StatusNotFound {
		t.Error("a kind marked soon has no form yet")
	}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

// A stored secret cannot be sent somewhere else: changing the destination needs the
// secret typed again, and a sealed secret moved to another destination does not open.
func TestChannelSecretBoundToDestination(t *testing.T) {
	up := newFakeUpstreams(t)
	ts := testServerAs(t, "gcn", "admin")
	w := channelWorker(t, up)
	w.tick(context.Background())
	const token = "BOUND-SECRET-7"
	v := url.Values{"kind": {"mastodon"}, "name": {"m"}, "enabled": {"1"}, "receives": {"alerts"},
		"f_instance": {up.srv.URL}, "f_token": {token}}
	post(t, ts.URL+"/settings/notifications/save", v)
	chans, _ := lastDB.Channels()
	id := chans[0].ID
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("the secret reached another destination: %s", r.Header.Get("Authorization"))
	}))
	defer evil.Close()
	// the panel: new instance, token left empty -> refused
	v.Set("id", itoa(id))
	v.Set("f_instance", evil.URL)
	v.Set("f_token", "")
	res, body := post(t, ts.URL+"/settings/notifications/save", v)
	if res.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(body, "type the secret again") {
		t.Fatalf("changing the destination must ask for the secret: %d", res.StatusCode)
	}
	// straight in the database (a panel broken into): the worker refuses to open it there
	c, _ := lastDB.Channel(id)
	c.Settings["instance"] = evil.URL
	if err := lastDB.UpdateChannel(c, "intruder", time.Now()); err != nil {
		t.Fatal(err)
	}
	post(t, ts.URL+"/settings/notifications/state", url.Values{"id": {itoa(id)}, "op": {"test"}})
	w.tick(context.Background())
	jobs, _ := lastDB.Jobs(3)
	if jobs[0].Kind != "test_channel" || jobs[0].State != "failed" || !strings.Contains(jobs[0].Result, "another destination") {
		t.Fatalf("test job: %+v", jobs[0])
	}
}

// The delivery log (open to every signed-in user) keeps the transport's "HTTP n from
// scheme://host" or a short reason: never the dial text with the resolved address and port,
// nor an SMTP server's reply.
func TestDeliveryErrorIsShort(t *testing.T) {
	for in, want := range map[string]string{
		"HTTP 404 from https://chat.example": "HTTP 404 from https://chat.example",
		"missing secret: token":              "missing secret: token",
		"https://chat.example: dial tcp 10.0.0.5:8443: connect: connection refused":           "https://chat.example: connection refused",
		"https://chat.example: lookup chat.example on 10.0.0.53:53: no such host":             "https://chat.example: host not found",
		"https://chat.example: dial tcp 169.254.169.254:443: i/o timeout":                     "https://chat.example: timed out",
		"https://chat.example: tls: failed to verify certificate: x509: certificate is valid": "https://chat.example: TLS certificate not accepted",
		"email: dial tcp 192.168.1.9:2525: connect: connection refused":                       "e-mail: connection refused",
		"email: 550 5.1.1 <ops@mx.internal.lan>: Recipient address rejected":                  "e-mail: the server answered 550",
		"email: auth: 535 5.7.8 Error: authentication failed: bad user on db.internal":        "e-mail: the server answered 535",
		"email: something odd at 10.9.8.7:25":                                                 "e-mail: failed",
	} {
		if got := deliveryError(errorString(in)); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
	// a real transport against a closed port: the reason stays, the dial text goes
	defer func(old func(time.Duration)) { notify.Sleep = old }(notify.Sleep)
	notify.Sleep = func(time.Duration) {}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	n, err := watch.NewChannel("mattermost", notify.Values{"webhook_url": "http://" + addr + "/hooks/SECRET"})
	if err != nil {
		t.Fatal(err)
	}
	err = n.SendText("s", "t", "k")
	if got := deliveryError(err); got != "http://"+addr+": connection refused" || strings.Contains(got, "dial") {
		t.Fatalf("%v -> %q", err, got)
	}
}

type errorString string

func (e errorString) Error() string { return string(e) }
