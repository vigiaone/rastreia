package watch

import (
	"slices"
	"strings"
)

// rastreia's variables are RASTREIA_*. Up to 0.25 each one was also read under its old name,
// CVE_WATCH_* (from cve-watch, the name before 0.17); 1.0 reads none of them and refuses to
// start while one is set, so a forgotten rename is never silently ignored (decision 0015).
// Only rastreia's own variables count: a name a configuration chooses (a *_env key, goweb's
// client_id_env in a sign-in file) is read exactly as written, CVE_WATCH_ or not.
const (
	EnvPrefix = "RASTREIA_"
	OldPrefix = "CVE_WATCH_"
)

// AppVars are the suffixes rastreia read under the old prefix up to 0.25: the panel's, goweb's
// sign-in ones, the worker's and the database. RASTREIA_CONFIG never had an old name.
var AppVars = []string{
	"LISTEN", "DB", "DATA", "LANG", "FAMILY", "TZ", "NVD_API_KEY", "GITHUB_TOKEN", "TRUSTED_PROXIES",
	"WORKER_KEY", "INSTANCE_NAME",
	// goweb auth.FromEnv
	"AUTH", "AUTH_CONFIG", "BASE_URL", "SECRET", "AUTH_KEY", "SESSION_TTL", "SESSIONS_FILE", "ROLES",
	"INSTANCE", "CLIENT_ID", "CLIENT_SECRET", "OIDC_ISSUER", "OIDC_SCOPES", "OIDC_ROLES_CLAIM",
	"OIDC_ROLES_ORG", "OIDC_ORG_ROLES_CLAIM", "OIDC_END_SESSION", "OIDC_PROMPT", "GLOBAL_ADMINS",
	"USERS_FILE", "TOTP_LEVEL",
}

// OldName tells whether k is one of the old names rastreia used to read, and its suffix
// (CVE_WATCH_DB → DB). CVE_WATCH_LOGIN_CLIENT_ID, a name a sign-in file chose, is not one.
func OldName(k string) (string, bool) {
	s, ok := strings.CutPrefix(k, OldPrefix)
	return s, ok && slices.Contains(AppVars, s)
}

// OldNames are the old names set (not empty) in environ (os.Environ's shape), in AppVars'
// order. Values are never looked at beyond being empty or not.
func OldNames(environ []string) []string {
	set := map[string]bool{}
	for _, kv := range environ {
		k, v, _ := strings.Cut(kv, "=")
		if strings.TrimSpace(v) != "" {
			set[k] = true
		}
	}
	var out []string
	for _, s := range AppVars {
		if set[OldPrefix+s] {
			out = append(out, OldPrefix+s)
		}
	}
	return out
}
