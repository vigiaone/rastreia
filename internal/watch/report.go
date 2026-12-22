package watch

import (
	"strings"

	"gitlab.gutocarvalho.net/open/base/goweb/report"
)

// vigia_central, the config file's part of reporting to vigia (decision 0012; the rest is in
// the main package's report.go and internal/store's). It plugs in through init; nothing else
// calls it. Removing reporting deletes this file with the other report.go files and the
// VigiaCentral line in Config.

func init() {
	configChecks = append(configChecks, func(c *Config) error { return c.Central().Check("vigia_central") })
	envNameHooks = append(envNameHooks, func(c *Config) map[string]string {
		if c.VigiaCentral == nil {
			return nil
		}
		return map[string]string{"vigia_central.token_env": c.VigiaCentral.TokenEnv}
	})
}

// Central is the vigia_central table: the platform's URL, the variable with the token and the
// worker's name there (instance_name; empty or left out = the host's name). Until 1.1 the name
// was the variable RASTREIA_INSTANCE_NAME, which now refuses start (retiredEnv).
type Central struct {
	URL          string `toml:"url" yaml:"url"`
	TokenEnv     string `toml:"token_env" yaml:"token_env"`
	InstanceName string `toml:"instance_name" yaml:"instance_name,omitempty"`
}

// Central is the settings of vigia_central (zero = reporting off).
func (c *Config) Central() report.Settings {
	if c.VigiaCentral == nil {
		return report.Settings{}
	}
	return report.Settings{URL: c.VigiaCentral.URL, TokenEnv: c.VigiaCentral.TokenEnv}
}

// InstanceName is vigia_central.instance_name, trimmed; empty when unset (the caller falls back
// to the host's name).
func (c *Config) InstanceName() string {
	if c.VigiaCentral == nil {
		return ""
	}
	return strings.TrimSpace(c.VigiaCentral.InstanceName)
}
