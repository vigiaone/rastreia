package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"gitlab.gutocarvalho.net/open/gcn/cve-watch/internal/seal"
	"gitlab.gutocarvalho.net/open/gcn/cve-watch/internal/watch"
)

// The whole path: the worker publishes its key, an admin saves the NVD key on the panel,
// the worker tests it and uses it on a real run; the value is never on a page or in the
// database in clear.
func TestCredentialsEndToEnd(t *testing.T) {
	const secret = "nvd-secret-key-0123"
	var mu sync.Mutex
	var seen []string
	nvd := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Header.Get("apiKey"))
		mu.Unlock()
		w.Write([]byte(`{"resultsPerPage":0,"totalResults":0,"vulnerabilities":[]}`))
	}))
	defer nvd.Close()

	ts := testServerAs(t, "gcn", "admin")
	if _, body := get(t, ts.URL+"/settings/credentials"); !strings.Contains(body, "has not published its key") {
		t.Fatal("without the worker's key nothing can be saved, and the page says so")
	}
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.toml")
	os.WriteFile(cfgPath, []byte(`database = "x.db"
[sources.nvd]
url = "`+nvd.URL+`"
api_key_env = "UNSET_NVD_VAR"
[enrich.debian]
enabled = false
[[products]]
name = "Linux kernel"
cpes = ["cpe:2.3:o:linux:linux_kernel"]
`), 0o600)
	cfg, err := watch.LoadConfig(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	priv, _ := seal.NewPrivate()
	key, _ := seal.ParsePrivate(priv)
	w := &worker{cfg: cfg, st: lastDB, key: key, now: time.Now, log: io.Discard}
	w.tick(context.Background()) // publishes the key (and runs the due check, without a key)

	res, _ := post(t, ts.URL+"/settings/credentials", url.Values{"service": {"nvd"}, "op": {"save"}, "value": {secret}})
	if res.Header.Get("Location") != "/settings/credentials?done=cred_saved" {
		t.Fatalf("save: %d", res.StatusCode)
	}
	sealed, _ := lastDB.SealedCredentials()
	if sealed["nvd"] == "" || strings.Contains(sealed["nvd"], secret) {
		t.Fatal("stored sealed, never in clear")
	}
	w.tick(context.Background()) // runs the queued test
	creds, _ := lastDB.Credentials(watch.CredentialServices)
	if !creds[0].Saved || !creds[0].CheckOK || creds[0].InUse != "web" || creds[0].SavedBy != "ana" {
		t.Fatalf("nvd state: %+v", creds[0])
	}
	_, body := get(t, ts.URL+"/settings/credentials")
	if strings.Contains(body, secret) || !strings.Contains(body, "the one saved here") {
		t.Fatal("the page shows the state, never the value")
	}
	// a check now: the run uses the saved key
	lastDB.Enqueue("check", "check@manual", "ana", time.Now(), time.Now())
	mu.Lock()
	seen = nil
	mu.Unlock()
	w.tick(context.Background())
	mu.Lock()
	defer mu.Unlock()
	if len(seen) == 0 || seen[len(seen)-1] != secret {
		t.Fatalf("the run must use the saved key: %q", seen)
	}
	jobs, _ := lastDB.Jobs(20)
	for _, j := range jobs {
		if strings.Contains(j.Result, secret) || strings.Contains(j.Payload, secret) {
			t.Fatal("a job shows the secret")
		}
	}
}

func TestCredentialsPermissionsAndValidation(t *testing.T) {
	es := testServerAs(t, "gcn", "editor")
	if res, body := get(t, es.URL+"/settings/credentials"); res.StatusCode != 200 || strings.Contains(body, `name="value"`) {
		t.Fatal("an editor sees the state, no form")
	}
	if res, _ := post(t, es.URL+"/settings/credentials", url.Values{"service": {"nvd"}, "op": {"save"}, "value": {"abcdefgh12"}}); res.StatusCode != http.StatusForbidden {
		t.Fatalf("editor save: %d", res.StatusCode)
	}
	as := testServerAs(t, "gcn", "admin")
	lastDB.SetMeta("worker_pubkey", strings.Repeat("ab", 32))
	for _, v := range []url.Values{
		{"service": {"nvd"}, "op": {"save"}, "value": {"short"}},
		{"service": {"nvd"}, "op": {"save"}, "value": {"has space inside"}},
	} {
		if res, _ := post(t, as.URL+"/settings/credentials", v); res.StatusCode != http.StatusUnprocessableEntity {
			t.Errorf("%v: %d", v, res.StatusCode)
		}
	}
	if res, _ := post(t, as.URL+"/settings/credentials", url.Values{"service": {"gitlab"}, "op": {"save"}, "value": {"abcdefgh12"}}); res.StatusCode != http.StatusBadRequest {
		t.Errorf("unknown service: %d", res.StatusCode)
	}
}
