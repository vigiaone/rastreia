package watch

import (
	"os"
	"slices"
	"strings"
)

// rastreia's variables are RASTREIA_*; until 1.0 each one is also read under its old name,
// CVE_WATCH_* (from cve-watch, the name before 0.17), when the new one is not set (decision
// 0014). Only rastreia's own variables are mapped: a name the configuration chooses (a *_env
// key, goweb's client_id_env in a sign-in file) is read exactly as written.
const (
	EnvPrefix = "RASTREIA_"
	OldPrefix = "CVE_WATCH_"
)

// AppVars are the suffixes of rastreia's own variables: the panel's, goweb's sign-in ones it
// reads with the prefix, the worker's and the database. RASTREIA_CONFIG is new in 0.25 and has
// no old name.
var AppVars = []string{
	"LISTEN", "DB", "DATA", "LANG", "FAMILY", "TZ", "NVD_API_KEY", "GITHUB_TOKEN", "TRUSTED_PROXIES",
	"WORKER_KEY", "INSTANCE_NAME",
	// goweb auth.FromEnv
	"AUTH", "AUTH_CONFIG", "BASE_URL", "SECRET", "AUTH_KEY", "SESSION_TTL", "SESSIONS_FILE", "ROLES",
	"INSTANCE", "CLIENT_ID", "CLIENT_SECRET", "OIDC_ISSUER", "OIDC_SCOPES", "OIDC_ROLES_CLAIM",
	"OIDC_ROLES_ORG", "OIDC_ORG_ROLES_CLAIM", "OIDC_END_SESSION", "OIDC_PROMPT", "GLOBAL_ADMINS",
	"USERS_FILE", "TOTP_LEVEL",
}

// appSuffix is the suffix of one of rastreia's own variables, under either prefix.
func appSuffix(k string) (string, bool) {
	for _, p := range []string{EnvPrefix, OldPrefix} {
		if s, ok := strings.CutPrefix(k, p); ok && slices.Contains(AppVars, s) {
			return s, true
		}
	}
	return "", false
}

// IsAppVar tells whether k is one of rastreia's own variables, by its new or its old name.
func IsAppVar(k string) bool {
	_, ok := appSuffix(k)
	return ok
}

// AppEnv is getenv with the old names behind the new ones: asked for RASTREIA_X (or
// CVE_WATCH_X), it answers RASTREIA_X when set, else CVE_WATCH_X. Any other name is passed
// through as is.
func AppEnv(getenv func(string) string) func(string) string {
	return func(k string) string {
		s, ok := appSuffix(k)
		if !ok {
			return getenv(k)
		}
		if v := getenv(EnvPrefix + s); strings.TrimSpace(v) != "" {
			return v
		}
		return getenv(OldPrefix + s)
	}
}

// Env reads one of rastreia's variables from the process environment, old name included.
func Env(k string) string { return AppEnv(os.Getenv)(k) }

// OldNames are the old names set in environ (os.Environ's shape): used, the ones whose new
// name is not set; ignored, the ones a new name shadows. Values are never looked at beyond
// being empty or not.
func OldNames(environ []string) (used, ignored []string) {
	set := map[string]bool{}
	for _, kv := range environ {
		k, v, _ := strings.Cut(kv, "=")
		if strings.TrimSpace(v) != "" {
			set[k] = true
		}
	}
	for _, s := range AppVars {
		if !set[OldPrefix+s] {
			continue
		}
		if set[EnvPrefix+s] {
			ignored = append(ignored, OldPrefix+s)
		} else {
			used = append(used, OldPrefix+s)
		}
	}
	return used, ignored
}
