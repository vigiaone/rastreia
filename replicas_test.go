package main

import (
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gitlab.gutocarvalho.net/open/base/goweb/auth"
	"gitlab.gutocarvalho.net/open/vigia/rastreia/internal/store/storetest"
)

type replica struct {
	*httptest.Server
	cutAuth func() // cuts it from the sign-in database
}

// startPanel starts one replica the way serve does, with its own connections.
func startPanel(t *testing.T) replica {
	t.Helper()
	cfg, st, _, err := startConfig()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	closeAuth, err := signInDB(cfg.authDB, &cfg.auth, cfg.tokens)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(closeAuth)
	t.Cleanup(cfg.tokens.Wait)
	tmpl, err := parseTemplates()
	if err != nil {
		t.Fatal(err)
	}
	s, err := newServer(cfg, tmpl, st)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewTLSServer(s.routes())
	t.Cleanup(ts.Close)
	return replica{ts, closeAuth}
}

// TestReplicas: with RASTREIA_AUTH_DB two panels answer as one, the command line included, and
// what the data directory held is there (decision 0016).
func TestReplicas(t *testing.T) {
	t.Run("sign_in", func(t *testing.T) { testReplicas(t, "    type: local\n") })
	t.Run("providers_file", func(t *testing.T) { // production's shape
		file := filepath.Join(t.TempDir(), "auth.yaml")
		if err := os.WriteFile(file, []byte("auth:\n  providers:\n    - {id: team, type: local, totp_level: \"off\"}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		testReplicas(t, "    providers_file: "+file+"\n")
	})
}

func testReplicas(t *testing.T, signInYAML string) {
	clearAppEnv(t)
	const pw = "a good long password"
	dir := t.TempDir()
	conf := filepath.Join(dir, "rastreia.yaml")
	writeConfig(t, conf, "panel:\n  base_url: https://x.example\n  sign_in:\n"+signInYAML)
	t.Setenv("RASTREIA_CONFIG", conf)
	t.Setenv("RASTREIA_DATA", dir)
	t.Setenv("RASTREIA_DB", storetest.Target(t))
	t.Setenv("RASTREIA_SECRET", strings.Repeat("s", 32))
	t.Setenv("RASTREIA_AUTH_KEY", strings.Repeat("k", 32))
	user := func(args ...string) {
		t.Helper()
		get, err := commandGetenv()
		if err != nil {
			t.Fatal(err)
		}
		if err := userCLI(args, get, strings.NewReader(pw+"\n"), io.Discard); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
	}
	token := func(name string) string { // through the real command, which prints it
		t.Helper()
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		stdout := os.Stdout
		os.Stdout = w
		code := tokens([]string{"add", name, "--days", "1"})
		os.Stdout = stdout
		w.Close()
		out, _ := io.ReadAll(r)
		if code != 0 {
			t.Fatalf("token add: %d", code)
		}
		return strings.TrimSpace(string(out))
	}
	// made while everything was in files
	user("add", "ana", "editor", "--password-stdin")
	old := token("old")

	t.Setenv("RASTREIA_AUTH_DB", storetest.Target(t))
	a, b := startPanel(t), startPanel(t)
	jar, _ := cookiejar.New(nil) // cookies don't look at the port: one browser, two replicas
	browser := &http.Client{Jar: jar, Transport: a.Client().Transport}
	do := func(method, u, bearer string, form url.Values) *http.Response {
		t.Helper()
		req, _ := http.NewRequest(method, u, strings.NewReader(form.Encode()))
		c := browser
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
			c = &http.Client{Transport: a.Client().Transport}
		}
		if method == http.MethodPost {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("Sec-Fetch-Site", "same-origin")
		}
		res, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, res.Body)
		res.Body.Close()
		return res
	}
	signIn := func(r replica) {
		t.Helper()
		if res := do("POST", r.URL+"/login", "", url.Values{"name": {"ana"}, "password": {pw}, "next": {"/"}}); res.StatusCode != 200 {
			t.Fatalf("sign-in: %d", res.StatusCode)
		}
	}
	in := func(r replica) bool {
		t.Helper()
		res := do("GET", r.URL+"/account", "", nil)
		return res.StatusCode == 200 && res.Request.URL.Path == "/account"
	}
	signIn(a)
	if !in(a) || !in(b) {
		t.Fatal("signed in at one replica, unknown at the other")
	}
	do("POST", b.URL+"/logout", "", nil)
	if in(a) || in(b) {
		t.Fatal("signed out at one replica, still in")
	}
	// tokens: the old file's, and one made on the command line now
	fresh := token("new")
	for i, r := range []replica{a, b} {
		for _, tok := range []string{old, fresh} {
			if res := do("GET", r.URL+"/api/v1/findings", tok, nil); res.StatusCode != 200 {
				t.Fatalf("replica %d: a token answers %d", i, res.StatusCode)
			}
		}
		if res := do("GET", r.URL+"/readyz", "", nil); res.StatusCode != 200 {
			t.Fatalf("readyz: %d", res.StatusCode)
		}
	}
	// the command line disables the account under the open session
	signIn(b)
	user("disable", "ana")
	if in(a) || in(b) {
		t.Fatal("a disabled account is still in")
	}
	// nothing went to the files any more
	if accs, err := (&auth.FileStore{Path: filepath.Join(dir, "users.json")}).List(); err != nil || len(accs) != 1 || accs[0].Disabled {
		t.Fatalf("the old file changed: %+v %v", accs, err)
	}
	// a replica that lost the sign-in database takes no requests; the other goes on
	b.cutAuth()
	time.Sleep(1100 * time.Millisecond) // /readyz repeats its answer for a second
	for r, want := range map[*replica]int{&a: 200, &b: 503} {
		if res := do("GET", r.URL+"/readyz", "", nil); res.StatusCode != want {
			t.Fatalf("readyz: %d, want %d", res.StatusCode, want)
		}
	}
}

// The worker refuses the panel's sign-in database.
func TestWorkerRefusesAuthDB(t *testing.T) {
	clearAppEnv(t)
	t.Setenv("RASTREIA_AUTH_DB", filepath.Join(t.TempDir(), "auth.db"))
	var out strings.Builder
	if code := runWorker([]string{"--once"}, &out); code != 2 || !strings.Contains(out.String(), "RASTREIA_AUTH_DB") {
		t.Fatalf("%d %q", code, out.String())
	}
}
