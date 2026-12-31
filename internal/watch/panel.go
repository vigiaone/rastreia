package watch

import (
	"gitlab.gutocarvalho.net/open/base/goweb/feedback"
	"gitlab.gutocarvalho.net/open/base/goweb/metrics"
	"gitlab.gutocarvalho.net/open/base/goweb/release"
)

// Panel is the panel's section of rastreia.yaml (decision 0014): the settings of `rastreia
// serve` and of the user and token commands. The worker decodes it only to refuse a mistyped
// key, as for the rest of the file, and never uses it. Every key stands for one RASTREIA_*
// variable; the panel reads them in config_file.go (package main). Pointers tell a key the file
// sets from one it leaves to the environment.
type Panel struct {
	BaseURL        *string      `yaml:"base_url,omitempty"`
	Lang           *string      `yaml:"lang,omitempty"`
	Family         *string      `yaml:"family,omitempty"`
	TimeZone       *string      `yaml:"timezone,omitempty"`
	TrustedProxies []string     `yaml:"trusted_proxies,omitempty"`
	NVDAPIKeyEnv   *string      `yaml:"nvd_api_key_env,omitempty"`
	GitHubTokenEnv *string      `yaml:"github_token_env,omitempty"`
	SignIn         *PanelSignIn `yaml:"sign_in,omitempty"`
	// Metrics is the /metrics listener (goweb metrics, its decision 0018); the worker, which
	// reads this file too, opens none.
	Metrics metrics.Config `yaml:"metrics,omitempty"`
	// Feedback: the links to report a problem or ask for a feature (goweb feedback, its decision 0029)
	Feedback feedback.Config `yaml:"feedback,omitempty"`
	// Updates: the daily lookup of new versions, by the panel (goweb release, its decision 0022).
	Updates release.Config `yaml:"updates,omitempty"`
}

// PanelSignIn is goweb's sign-in, one key per variable auth.FromEnv reads (centraliza's
// sign_in section, the same shape). providers_file is goweb's own YAML file of providers
// (panel.sign_in.providers_file); it is not inlined here.
type PanelSignIn struct {
	Type            *string  `yaml:"type,omitempty"`
	ProvidersFile   *string  `yaml:"providers_file,omitempty"`
	SessionTTL      *string  `yaml:"session_ttl,omitempty"`
	SessionsFile    *string  `yaml:"sessions_file,omitempty"`
	GlobalAdmins    []string `yaml:"global_admins,omitempty"`
	Roles           []string `yaml:"roles,omitempty"`
	ClientID        *string  `yaml:"client_id,omitempty"`
	ClientSecretEnv *string  `yaml:"client_secret_env,omitempty"`
	OIDC            *struct {
		Issuer        *string  `yaml:"issuer,omitempty"`
		Scopes        []string `yaml:"scopes,omitempty"`
		RolesClaim    *string  `yaml:"roles_claim,omitempty"`
		OrgRolesClaim *string  `yaml:"org_roles_claim,omitempty"`
		RolesOrg      *string  `yaml:"roles_org,omitempty"`
		EndSession    *bool    `yaml:"end_session,omitempty"`
		Prompt        *string  `yaml:"prompt,omitempty"`
	} `yaml:"oidc,omitempty"`
	Mastodon *struct {
		Instance *string `yaml:"instance,omitempty"`
	} `yaml:"mastodon,omitempty"`
	Local *struct {
		UsersFile *string `yaml:"users_file,omitempty"`
		TOTPLevel *string `yaml:"totp_level,omitempty"`
	} `yaml:"local,omitempty"`
}

// EnvNames are the variables the worker's sections name with *_env keys, each with where it
// is named; the defaults of the two source keys count (the panel may share them, never the
// others: config_file.go).
func (c *Config) EnvNames() map[string]string {
	out := map[string]string{}
	add := func(where, name string) {
		if name != "" {
			if _, ok := out[name]; !ok {
				out[name] = where
			}
		}
	}
	if t, ok := c.Sources["nvd"]; ok {
		add("sources.nvd.api_key_env", t.Str("api_key_env", "NVD_API_KEY"))
	}
	if t, ok := c.Sources["ghsa"]; ok {
		add("sources.ghsa.token_env", t.Str("token_env", "GITHUB_TOKEN"))
	}
	for section, tables := range map[string]map[string]Table{"sources": c.Sources, "enrich": c.Enrich, "notifiers": c.Notifiers, "": {"heartbeat": c.Heartbeat}} {
		for name, t := range tables {
			for k, v := range t {
				if s, ok := v.(string); ok && len(k) > 4 && k[len(k)-4:] == "_env" {
					w := section + "." + name + "." + k
					if section == "" {
						w = name + "." + k
					}
					add(w, s)
				}
			}
		}
	}
	for _, f := range envNameHooks { // optional parts (report.go: vigia_central.token_env)
		for where, name := range f(c) {
			add(where, name)
		}
	}
	return out
}

// envNameHooks add the *_env names of optional parts' sections.
var envNameHooks []func(*Config) map[string]string
