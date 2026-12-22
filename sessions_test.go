package main

import (
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"gitlab.gutocarvalho.net/open/base/goweb/auth"
)

// TestLogoutEndsTheSession: after sign-out a copy of the session cookie no longer opens a
// page, and the revocation is kept in <data>/sessions.json (goweb 0015).
func TestLogoutEndsTheSession(t *testing.T) {
	ts := testServer(t)
	u, _ := url.Parse(ts.URL)
	copied := testClient.Jar.Cookies(u)
	if len(copied) == 0 {
		t.Fatal("no session cookie")
	}
	withCopy := func() *http.Response {
		req, _ := http.NewRequest("GET", ts.URL+"/", nil)
		for _, c := range copied {
			req.AddCookie(c)
		}
		res, err := anon.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res
	}
	if res := withCopy(); res.StatusCode != 200 {
		t.Fatalf("the copy before sign-out: %d", res.StatusCode)
	}
	req, _ := http.NewRequest("POST", ts.URL+"/logout", nil)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	res, err := testClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res := withCopy(); res.StatusCode != http.StatusFound || !strings.HasPrefix(res.Header.Get("Location"), "/login") {
		t.Fatalf("a copied cookie survived sign-out: %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	path := lastServer.cfg.auth.SessionsFile
	if filepath.Base(path) != "sessions.json" {
		t.Fatalf("sessions file: %q", path)
	}
	if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("sessions file not written: %v", err)
	}
}

// TestUserDeleteRevokesTokens: deleting a local account with `rastreia user delete` revokes
// the API tokens it made on the web (goweb 0015).
func TestUserDeleteRevokesTokens(t *testing.T) {
	ts := testServerAs(t, "gcn", "viewer")
	form := url.Values{"action": {"create"}, "name": {"script"}, "days": {"7"}}
	req, _ := http.NewRequest("POST", ts.URL+"/api-docs", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	res, err := testClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(res.Body)
	res.Body.Close()
	tok := regexp.MustCompile(`cve-watch_[0-9a-f]{16}_[A-Za-z0-9_-]+`).FindString(string(raw))
	if tok == "" {
		t.Fatal("no token made")
	}
	if code, _ := apiGet(t, ts.URL+"/api/v1/findings", tok); code != 200 {
		t.Fatalf("the token reads: %d", code)
	}
	clearAppEnv(t)
	data := filepath.Dir(lastTokens.Path)
	conf := filepath.Join(data, "rastreia.yaml")
	writeConfig(t, conf, "panel:\n  base_url: https://x.example\n  sign_in: {type: local}\n")
	t.Setenv("RASTREIA_CONFIG", conf)
	t.Setenv("RASTREIA_DATA", data)
	t.Setenv("RASTREIA_DB", filepath.Join(data, "cli.db"))
	t.Setenv("RASTREIA_SECRET", strings.Repeat("s", 32))
	t.Setenv("RASTREIA_AUTH_KEY", strings.Repeat("k", 32))
	if code := users([]string{"delete", "ana"}); code != 0 {
		t.Fatalf("user delete: %d", code)
	}
	if toks, err := lastTokens.List(); err != nil || len(toks) != 0 {
		t.Fatalf("the account's tokens are still stored: %v %+v", err, toks)
	}
	if code, _ := apiGet(t, ts.URL+"/api/v1/findings", tok); code != http.StatusUnauthorized {
		t.Fatalf("a deleted account's token still reads: %d", code)
	}
}

// TestUserCLI: with the sign-in in panel.sign_in.providers_file, `rastreia user` manages the
// accounts of the file's local provider (its id, users_file and totp_level), the ones the
// panel signs in with, and its tokens are owned under that provider's id.
func TestUserCLI(t *testing.T) {
	dir := t.TempDir()
	users := filepath.Join(dir, "team-users.json")
	authFile := filepath.Join(dir, "auth.yaml")
	yml := "auth:\n  providers:\n    - {id: team, type: local, totp_level: \"off\", users_file: " + users + "}\n"
	if err := os.WriteFile(authFile, []byte(yml), 0o600); err != nil {
		t.Fatal(err)
	}
	// the panel's view (commandGetenv): providers_file from the file, the key and the data
	// directory from the environment; the CLI needs neither the address nor the cookie secret
	view := map[string]string{"RASTREIA_AUTH_CONFIG": authFile, "RASTREIA_AUTH_KEY": strings.Repeat("k", 32), "RASTREIA_DATA": dir}
	get := func(k string) string {
		if v, ok := view[k]; ok {
			return v
		}
		return os.Getenv(k) // X_ID, X_SECRET: names the providers file chose
	}
	run := func(args ...string) (string, error) {
		var out strings.Builder
		err := userCLI(args, get, strings.NewReader("a good long password\n"), &out)
		return out.String(), err
	}
	if _, err := run("add", "ana", "admin", "--password-stdin"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(users); err != nil {
		t.Fatalf("the account is not in the file's users_file: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "users.json")); err == nil {
		t.Fatal("the account went to the variables' users.json, not the file's provider")
	}
	if out, err := run("list"); err != nil || !strings.Contains(out, "ana") {
		t.Fatalf("list: %v %q", err, out)
	}
	tk, err := apiTokens(dir, get)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := tk.CreateOwned("team:ana", auth.Admin, "web", 7, []string{"read"}); err != nil {
		t.Fatal(err)
	}
	if _, err := run("delete", "ana"); err != nil {
		t.Fatal(err)
	}
	if toks, _ := tk.Owned("team:ana"); len(toks) != 0 {
		t.Fatalf("the deleted account's tokens survived: %+v", toks)
	}

	// A file with no local provider: accounts live at the provider, the CLI says so.
	yml = "auth:\n  providers:\n    - {id: m, type: mastodon, instance: https://bolha.us, client_id_env: X_ID, client_secret_env: X_SECRET, roles: {Admins: admin}}\n"
	t.Setenv("X_ID", "id")
	t.Setenv("X_SECRET", "secret")
	if err := os.WriteFile(authFile, []byte(yml), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := run("list"); err == nil || !strings.Contains(err.Error(), "no local provider") {
		t.Fatalf("no local provider: %v", err)
	}
}
