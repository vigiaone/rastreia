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
	t.Setenv("CVE_WATCH_DATA", filepath.Dir(lastTokens.Path))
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
