package main

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"gitlab.gutocarvalho.net/open/base/goweb/auth"
)

// The fixed test secrets of TestProductionIdentity.
var (
	idSecret  = strings.Repeat("s", 40)
	idAuthKey = strings.Repeat("k", 40)
)

// idAuthYAML is production's auth.yaml (infra-config cve-watch/web-setup.sh), with test values;
// clientEnv is the prefix of the two variables it names (client_id_env, client_secret_env).
func idAuthYAML(t *testing.T, dir, clientEnv string) string {
	t.Helper()
	p := filepath.Join(dir, "auth.yaml")
	yml := `auth:
  providers:
    - id: local
      type: local
      label: Conta local
      users_file: ` + filepath.Join(dir, "users.json") + `
      totp_level: "off"
      trusted_proxies: ["10.99.0.0/24"]
    - id: vigia
      type: oidc
      label: Vigia
      issuer: https://central.vigia.example
      client_id_env: ` + clientEnv + `LOGIN_CLIENT_ID
      client_secret_env: ` + clientEnv + `LOGIN_CLIENT_SECRET
      scopes: [openid, profile, email]
      roles_claim: "urn:zitadel:iam:org:project:1:roles"
      roles_org: "2"
      roles: {owner: admin, admin: admin, editor: editor, viewer: viewer}
      end_session: true
`
	if err := os.WriteFile(p, []byte(yml), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// TestProductionIdentity: production's shape (web.env and db.env with RASTREIA_* names, the
// settings in rastreia.yaml's panel: section, as web-setup.sh writes them, both sign-in shapes)
// builds the panel 0.24.3 built from its CVE_WATCH_* environment: the same TOTP sealing key,
// session secret, files, provider ids, levels and proxies; the same token prefix and cookie
// names. Pinned as literals too, not only compared with 0.24.3's own call. Keep this test as it
// is across renames: it is the proof that existing accounts, sessions and tokens keep working.
func TestProductionIdentity(t *testing.T) {
	configSettle = -1
	for _, vigia := range []bool{false, true} {
		t.Run(fmt.Sprint("vigia=", vigia), func(t *testing.T) {
			clearAppEnv(t)
			dir := t.TempDir()
			// web.env + db.env
			t.Setenv("RASTREIA_SECRET", idSecret)
			t.Setenv("RASTREIA_AUTH_KEY", idAuthKey)
			t.Setenv("RASTREIA_DATA", dir)
			t.Setenv("RASTREIA_NVD_API_KEY", "nvd-test-key")
			t.Setenv("RASTREIA_DB", filepath.Join(dir, "cve-watch.db"))
			signIn := "    type: local\n    local: {users_file: " + filepath.Join(dir, "users.json") + ", totp_level: \"off\"}\n"
			if vigia {
				signIn = "    providers_file: " + idAuthYAML(t, dir, "RASTREIA_") + "\n"
				t.Setenv("RASTREIA_LOGIN_CLIENT_ID", "client-id")
				t.Setenv("RASTREIA_LOGIN_CLIENT_SECRET", "client-secret")
			}
			path := filepath.Join(dir, "conf", "rastreia.yaml")
			if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
				t.Fatal(err)
			}
			writeConfig(t, path, "panel:\n  base_url: https://rastreia.example\n  lang: pt\n  family: gcn\n  timezone: America/Manaus\n"+
				"  trusted_proxies: [\"10.99.0.0/24\"]\n  sign_in:\n"+signIn)
			t.Setenv("RASTREIA_CONFIG", path)
			c, st, _, err := startConfig()
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { st.Close() })

			// literals
			if c.listen != ":8080" || c.lang != "pt" || c.family != "gcn" || c.data != dir || c.tz.String() != "America/Manaus" || c.keys.NVD != "nvd-test-key" || c.keys.GitHub != "" {
				t.Fatalf("settings: %s", snapshot(t, c))
			}
			if c.auth.BaseURL != "https://rastreia.example" || c.auth.SessionsFile != filepath.Join(dir, "sessions.json") || !bytes.Equal(c.auth.Secret, []byte(idSecret)) {
				t.Fatalf("sign-in: %s", snapshot(t, c))
			}
			if c.tokens.Prefix != "cve-watch" || c.tokens.Path != filepath.Join(dir, "tokens.json") || fmt.Sprint(c.tokens.TrustedProxies) != "[10.99.0.0/24]" {
				t.Fatalf("API tokens: %s", snapshot(t, c))
			}
			l, ok := localProvider(c.auth)
			if !ok || usersPath(l) != filepath.Join(dir, "users.json") || l.RequireTOTP != auth.TOTPOff || fmt.Sprint(l.TrustedProxies) != "[10.99.0.0/24]" {
				t.Fatalf("local accounts: %s", snapshot(t, c))
			}
			// sha256 of the AUTH_KEY: the key the TOTP secrets in users.json are sealed with
			if got := hex.EncodeToString(l.Key); got != "dc4c5d17d972b66638dd360cf701ca3d0d7ef3b06c5156cd4de5da931555d567" {
				t.Fatalf("TOTP sealing key %s", got)
			}
			if vigia {
				var ids []string
				for _, p := range c.auth.Providers {
					switch p := p.(type) {
					case *auth.Local:
						ids = append(ids, p.ID)
					case *auth.OIDC:
						ids = append(ids, p.ID)
					}
				}
				if fmt.Sprint(ids) != "[local vigia]" {
					t.Fatalf("provider ids %v", ids)
				}
			}

			// the same as 0.24.3's own call on its CVE_WATCH_* environment (secrets compared,
			// never printed)
			old := map[string]string{
				"CVE_WATCH_AUTH": "local", "CVE_WATCH_TOTP_LEVEL": "off", "CVE_WATCH_BASE_URL": "https://rastreia.example",
				"CVE_WATCH_SECRET": idSecret, "CVE_WATCH_AUTH_KEY": idAuthKey, "CVE_WATCH_TRUSTED_PROXIES": "10.99.0.0/24",
				"CVE_WATCH_DATA": dir,
			}
			if vigia {
				delete(old, "CVE_WATCH_AUTH")
				delete(old, "CVE_WATCH_TOTP_LEVEL")
				old["CVE_WATCH_AUTH_CONFIG"] = idAuthYAML(t, t.TempDir(), "CVE_WATCH_")
				old["CVE_WATCH_LOGIN_CLIENT_ID"] = "client-id"
				old["CVE_WATCH_LOGIN_CLIENT_SECRET"] = "client-secret"
			}
			oc, err := auth.FromEnv("CVE_WATCH", func(k string) string { return old[k] }, dir)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(oc.Secret, c.auth.Secret) || fmt.Sprint(oc.GlobalAdmins) != fmt.Sprint(c.auth.GlobalAdmins) || oc.SessionTTL != c.auth.SessionTTL || oc.SessionsFile != c.auth.SessionsFile {
				t.Fatal("sign-in differs from 0.24.3's")
			}
			ol, _ := localProvider(oc)
			if !bytes.Equal(ol.Key, l.Key) || ol.RequireTOTP != l.RequireTOTP || filepath.Base(usersPath(ol)) != filepath.Base(usersPath(l)) || ol.ID != l.ID {
				t.Fatal("local provider differs from 0.24.3's (TOTP sealing key, level, file or id)")
			}

			// the cookies: __Host-rastreia* since 0.17 (newServer's app name), and the language's
			tmpl, err := parseTemplates()
			if err != nil {
				t.Fatal(err)
			}
			s, err := newServer(c, tmpl, st)
			if err != nil {
				t.Fatal(err)
			}
			rec := httptest.NewRecorder()
			s.routes().ServeHTTP(rec, httptest.NewRequest("GET", "https://rastreia.example/login", nil))
			if cs := rec.Header().Values("Set-Cookie"); !slices.ContainsFunc(cs, func(v string) bool { return strings.HasPrefix(v, "__Host-rastreia") }) {
				t.Fatalf("cookies %v", cs)
			}
			if langCookie != "cve-watch-lang" {
				t.Fatalf("language cookie %s", langCookie)
			}
		})
	}
}
