package watch

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCheckCredential(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/nvd":
			if r.Header.Get("apiKey") != "good-nvd-key" {
				http.NotFound(w, r)
				return
			}
			w.Write([]byte(`{}`))
		case "/rate_limit":
			switch r.Header.Get("Authorization") {
			case "Bearer noscope":
				w.Header().Set("X-OAuth-Scopes", "")
			case "Bearer tok-wide":
				w.Header().Set("X-OAuth-Scopes", "admin:org, repo")
			case "Bearer finegrained":
			default:
				http.Error(w, "bad", 401)
				return
			}
			w.Write([]byte(`{}`))
		}
	}))
	defer srv.Close()
	cfg := &Config{Sources: map[string]Table{"nvd": {"url": srv.URL + "/nvd"}, "ghsa": {"api": srv.URL}}}
	ctx := context.Background()
	cases := []struct {
		svc, secret string
		ok          bool
		detail      string
	}{
		{"nvd", "good-nvd-key", true, "key accepted"},
		{"nvd", "wrong", false, "HTTP 404"},
		{"github", "noscope", true, "no scopes"},
		{"github", "finegrained", true, "fine-grained"},
		{"github", "tok-wide", false, "admin:org, repo"},
		{"github", "nope", false, "HTTP 401"},
	}
	for _, c := range cases {
		ok, detail := CheckCredential(ctx, c.svc, c.secret, cfg)
		if ok != c.ok || !strings.Contains(detail, c.detail) || strings.Contains(detail, c.secret) {
			t.Errorf("%s %s: %v %q", c.svc, c.secret, ok, detail)
		}
	}
}

func TestWithCredentials(t *testing.T) {
	t.Setenv("ENV_NVD", "from-env")
	cfg := &Config{Sources: map[string]Table{"nvd": {"api_key_env": "ENV_NVD"}, "ghsa": {"token_env": "UNSET_GH_VAR"}}}
	c2, inUse := cfg.WithCredentials(map[string]string{"github": "from-web"})
	if inUse["nvd"] != "env" || inUse["github"] != "web" || nvdKey(c2.Source("nvd")) != "from-env" || c2.Source("ghsa")[keyField] != "from-web" {
		t.Fatalf("%v %v", inUse, c2.Sources)
	}
	if _, set := cfg.Source("ghsa")[keyField]; set {
		t.Fatal("the original config must not change (a deleted credential stops being used)")
	}
	c3, inUse := cfg.WithCredentials(map[string]string{"nvd": "from-web"})
	if inUse["nvd"] != "web" || nvdKey(c3.Source("nvd")) != "from-web" || inUse["github"] != "none" {
		t.Fatalf("web wins over env: %v", inUse)
	}
	if _, ok := (&Config{}).WithCredentials(nil); ok["nvd"] != "none" {
		t.Fatal("none")
	}
}
