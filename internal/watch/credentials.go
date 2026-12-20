package watch

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// Credentials the sources use, as the panel offers them. Adding one: a service here, a
// check in CheckCredential, and where the source reads it (keyField in its table).
var CredentialServices = []string{"nvd", "github"}

// CredentialSource maps a credential to the source table that uses it.
var CredentialSource = map[string]string{"nvd": "nvd", "github": "ghsa"}

var githubAPI = "https://api.github.com"

// WithCredentials returns a copy of the config whose source tables carry the credentials
// saved on the panel (already opened by the worker); they win over the *_env variables.
// The original is not changed, so a credential deleted on the panel stops being used on
// the next run. It also reports, per service, what is in use: "web", "env" or "none".
func (c *Config) WithCredentials(creds map[string]string) (*Config, map[string]string) {
	cp := *c
	cp.Sources = map[string]Table{}
	for name, t := range c.Sources {
		cp.Sources[name] = t
	}
	inUse := map[string]string{}
	for _, svc := range CredentialServices {
		src := CredentialSource[svc]
		t := Table{}
		for k, v := range c.Source(src) {
			t[k] = v
		}
		if creds[svc] != "" {
			t[keyField] = creds[svc]
		}
		switch {
		case creds[svc] != "":
			inUse[svc] = "web"
		case svc == "nvd" && nvdKey(t) != "", svc == "github" && os.Getenv(t.Str("token_env", "GITHUB_TOKEN")) != "":
			inUse[svc] = "env"
		default:
			inUse[svc] = "none"
		}
		if _, configured := c.Sources[src]; configured {
			cp.Sources[src] = t
		}
	}
	return &cp, inUse
}

// CheckCredential tests one credential against its service, never echoing it. For
// GitHub it also reads the token's scopes: any scope is refused (the sources only read
// public advisories, and a token with scopes is a risk if it leaks).
func CheckCredential(ctx context.Context, service, secret string, cfg *Config) (bool, string) {
	client := newClient(20 * time.Second) // never follows a redirect to another host with the key
	var r *http.Request
	switch service {
	case "nvd":
		base := cfg.Source("nvd").Str("url", nvdAPI)
		r, _ = http.NewRequestWithContext(ctx, http.MethodGet, base+"?"+url.Values{"cveId": {"CVE-2021-44228"}}.Encode(), nil)
		r.Header.Set("apiKey", secret)
	case "github":
		r, _ = http.NewRequestWithContext(ctx, http.MethodGet, cfg.Source("ghsa").Str("api", githubAPI)+"/rate_limit", nil)
		r.Header.Set("Authorization", "Bearer "+secret)
		r.Header.Set("Accept", "application/vnd.github+json")
	default:
		return false, "unknown service"
	}
	r.Header.Set("User-Agent", userAgent())
	resp, err := client.Do(r)
	if err != nil {
		return false, "no answer from " + Where(r.URL.String())
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Sprintf("refused (HTTP %d)", resp.StatusCode)
	}
	if service == "github" {
		scopes, classic := resp.Header["X-Oauth-Scopes"]
		switch {
		case !classic:
			return true, "valid · fine-grained token"
		case strings.TrimSpace(strings.Join(scopes, "")) == "":
			return true, "valid · no scopes (public read only)"
		default:
			return false, "valid but has scopes: " + strings.Join(scopes, ", ") + " · use a token without scopes"
		}
	}
	return true, "valid · key accepted"
}
