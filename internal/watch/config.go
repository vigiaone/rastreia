package watch

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"gitlab.gutocarvalho.net/open/base/goweb/confkit"
	"gitlab.gutocarvalho.net/open/base/goweb/notify"
)

// Table is one [section] whose keys depend on the source or notifier.
type Table map[string]any

// Str reads a string key with a fallback.
func (t Table) Str(key, fallback string) string {
	if v, ok := t[key].(string); ok {
		return v
	}
	return fallback
}

// Int reads an integer key with a fallback.
func (t Table) Int(key string, fallback int) int {
	switch v := t[key].(type) {
	case int:
		return v
	case int64:
		return int(v)
	case float64:
		return int(v)
	}
	return fallback
}

// Bool reads a boolean key with a fallback.
func (t Table) Bool(key string, fallback bool) bool {
	if v, ok := t[key].(bool); ok {
		return v
	}
	return fallback
}

// Strings reads a list of strings.
func (t Table) Strings(key string, fallback []string) []string {
	raw, ok := t[key].([]any)
	if !ok {
		return fallback
	}
	out := make([]string, 0, len(raw))
	for _, x := range raw {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// Enabled is true unless the table says enabled = false.
func (t Table) Enabled() bool { return t.Bool("enabled", true) }

// Secret reads the secret named by key+"_env" from the environment, never from the file.
// A channel made on the panel carries its secret already opened by the worker under
// "_"+key (the file refuses keys starting with "_", so a file can never do this).
func (t Table) Secret(key string) (string, error) {
	if v, ok := t["_"+key].(string); ok && v != "" {
		return v, nil
	}
	env := t.Str(key+"_env", "")
	if v := os.Getenv(env); env != "" && v != "" {
		return v, nil
	}
	if env == "" {
		env = strings.ToUpper(key)
	}
	return "", fmt.Errorf("missing secret: set $%s", env)
}

// Config is the configuration file, rastreia.yaml (decisions 0010, 0015; TOML is no longer
// read since 1.0). Secrets are never in it: *_env keys name environment variables.
type Config struct {
	StateFile    string            `yaml:"state_file,omitempty"` // the Python version's state, imported once
	Database     string            `yaml:"database,omitempty"`   // RASTREIA_DB wins (a DSN has a password)
	FirstRunDays int               `yaml:"first_run_days,omitempty"`
	Heartbeat    Table             `yaml:"heartbeat,omitempty"`
	DailySummary map[string]string `yaml:"daily_summary,omitempty"`
	Sources      map[string]Table  `yaml:"sources,omitempty"`
	Enrich       map[string]Table  `yaml:"enrich,omitempty"`
	Notifiers    map[string]Table  `yaml:"notifiers,omitempty"`
	Products     []*Product        `yaml:"products,omitempty"`
	// VigiaCentral sends the stored findings to a central platform (goweb/report, decision
	// 0012); the token only by the name of its variable, which starts with VIGIA_CENTRAL_.
	// Its type and check are in report.go.
	VigiaCentral *Central `yaml:"vigia_central,omitempty"` // remove this line with report.go
	// Panel is the panel's section (decision 0014); the worker checks its shape and never uses
	// it.
	Panel *Panel `yaml:"panel,omitempty" json:"-"`
}

// configChecks are the optional parts' checks (report.go: vigia_central), after the products
// are there and before they compile; an error names the file.
var configChecks []func(*Config) error

// IsYAML tells a YAML file name (.yaml, .yml) from any other, a .toml one included.
func IsYAML(path string) bool {
	ext := strings.ToLower(filepath.Ext(path))
	return ext == ".yaml" || ext == ".yml"
}

// sourceOrder keeps the Python run order (it follows the file; these are the known ones).
var sourceOrder = []string{"nvd", "kev", "ghsa"}

// LoadConfig reads and checks the configuration file: unknown keys, bad regexes and unknown
// sources or notifiers fail here, with the name of what is wrong.
func LoadConfig(path string) (*Config, error) {
	if err := yamlName(path); err != nil {
		return nil, err
	}
	data, err := confkit.Read(path)
	if err != nil {
		return nil, err
	}
	return ParseConfig(path, data)
}

// yamlName refuses a file that is not YAML by its name, a config.toml first of all: 1.0 reads
// rastreia.yaml only (decision 0015).
func yamlName(name string) error {
	if IsYAML(name) {
		return nil
	}
	if strings.EqualFold(filepath.Ext(name), ".toml") {
		return fmt.Errorf("%s: TOML is no longer read since rastreia 1.0; convert it once with rastreia 0.25 (`rastreia config import %s > rastreia.yaml`) and point -c or RASTREIA_CONFIG at the .yaml (decision 0015)", name, filepath.Base(name))
	}
	return fmt.Errorf("%s: the configuration file is YAML, named .yaml or .yml", name)
}

// ParseConfig checks a configuration file's content; name must be a YAML file's (it goes in
// errors).
func ParseConfig(name string, data []byte) (*Config, error) {
	if err := yamlName(name); err != nil {
		return nil, err
	}
	var c Config
	if err := confkit.Decode(data, &c); err != nil {
		return nil, fmt.Errorf("%s: %v", name, err)
	}
	return c.check(name)
}

// check fills the defaults and validates the file.
func (c *Config) check(path string) (*Config, error) {
	// RASTREIA_DB wins over the file: a PostgreSQL DSN carries a password,
	// and secrets never go in the config file (rule 1). The web server reads the same variable.
	if v := os.Getenv("RASTREIA_DB"); v != "" {
		c.Database = v
	}
	if c.Database == "" {
		c.Database = "cve-watch.db"
	}
	if c.FirstRunDays == 0 {
		c.FirstRunDays = 30
	}
	if len(c.Products) == 0 {
		return nil, fmt.Errorf("%s: no products", path)
	}
	for _, check := range configChecks {
		if err := check(c); err != nil {
			return nil, fmt.Errorf("%s: %v", path, err)
		}
	}
	seen := map[string]bool{}
	for _, p := range c.Products {
		if err := p.compile(); err != nil {
			return nil, err
		}
		if seen[p.Name] {
			return nil, fmt.Errorf("product %q is listed twice", p.Name)
		}
		seen[p.Name] = true
	}
	for name, t := range c.Sources {
		for k := range t {
			if strings.HasPrefix(k, "_") {
				return nil, fmt.Errorf("[sources.%s]: %s is not a setting (secrets go in *_env variables)", name, k)
			}
		}
		if !slices.Contains(sourceOrder, name) {
			return nil, fmt.Errorf("unknown source [sources.%s] (known: %s)", name, strings.Join(sourceOrder, ", "))
		}
	}
	for name, t := range c.Notifiers {
		if _, ok := notify.KindByName(name); !ok {
			return nil, fmt.Errorf("unknown notifier [notifiers.%s]", name)
		}
		for k := range t {
			if strings.HasPrefix(k, "_") {
				return nil, fmt.Errorf("[notifiers.%s]: %s is not a setting (secrets go in *_env variables)", name, k)
			}
		}
	}
	// a *_env setting names a variable: a value that is not a name is likely a pasted secret
	for section, tables := range map[string]map[string]Table{"sources": c.Sources, "enrich": c.Enrich, "notifiers": c.Notifiers, "": {"heartbeat": c.Heartbeat}} {
		for name, t := range tables {
			for k, v := range t {
				if !strings.HasSuffix(k, "_env") {
					continue
				}
				s, _ := v.(string)
				where := strings.TrimPrefix(section+"."+name+"."+k, ".")
				if confkit.CheckEnvName(where, s) != nil {
					// not the value in the message: it may be a pasted secret
					return nil, fmt.Errorf("%s: not a variable name (A-Z, 0-9, _); it names the variable that holds the secret", where)
				}
				if _, ok := OldName(s); ok {
					return nil, fmt.Errorf("%s: %s is an old rastreia variable, no longer read since 1.0; name another variable", where, s)
				}
			}
		}
	}
	if p := c.Panel; p != nil { // the panel's *_env keys are names too (decision 0014)
		names := map[string]*string{"panel.nvd_api_key_env": p.NVDAPIKeyEnv, "panel.github_token_env": p.GitHubTokenEnv}
		if p.SignIn != nil {
			names["panel.sign_in.client_secret_env"] = p.SignIn.ClientSecretEnv
		}
		for where, v := range names {
			if v != nil {
				if err := confkit.CheckEnvName(where, *v); err != nil {
					return nil, err
				}
			}
		}
	}
	return c, nil
}

// EnabledSources lists the configured, enabled sources in run order.
func (c *Config) EnabledSources() []string {
	var out []string
	for _, n := range sourceOrder {
		if t, ok := c.Sources[n]; ok && t.Enabled() {
			out = append(out, n)
		}
	}
	return out
}

// Source returns a source's table (empty when absent).
func (c *Config) Source(name string) Table {
	if t := c.Sources[name]; t != nil {
		return t
	}
	return Table{}
}
