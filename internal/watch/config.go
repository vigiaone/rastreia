package watch

import (
	"bytes"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/BurntSushi/toml"
	"gitlab.gutocarvalho.net/open/base/goweb/confkit"
	"gitlab.gutocarvalho.net/open/base/goweb/notify"
	"go.yaml.in/yaml/v3"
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
		return v // YAML
	case int64:
		return int(v) // TOML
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
// "_"+key (config.toml refuses keys starting with "_", so a file can never do this).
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

// Config is the configuration file: rastreia.yaml (decision 0010), or config.toml, deprecated
// since 0.25 and gone in 1.0 (decision 0014). Secrets are never in it: *_env keys name
// environment variables.
type Config struct {
	StateFile    string            `toml:"state_file" yaml:"state_file,omitempty"` // the Python version's state, imported once
	Database     string            `toml:"database" yaml:"database,omitempty"`     // RASTREIA_DB wins (a DSN has a password)
	FirstRunDays int               `toml:"first_run_days" yaml:"first_run_days,omitempty"`
	Heartbeat    Table             `toml:"heartbeat" yaml:"heartbeat,omitempty"`
	DailySummary map[string]string `toml:"daily_summary" yaml:"daily_summary,omitempty"`
	Sources      map[string]Table  `toml:"sources" yaml:"sources,omitempty"`
	Enrich       map[string]Table  `toml:"enrich" yaml:"enrich,omitempty"`
	Notifiers    map[string]Table  `toml:"notifiers" yaml:"notifiers,omitempty"`
	Products     []*Product        `toml:"products" yaml:"products,omitempty"`
	// VigiaCentral sends the stored findings to a central platform (goweb/report, decision
	// 0012); the token only by the name of its variable, which starts with VIGIA_CENTRAL_.
	// Its type and check are in report.go.
	VigiaCentral *Central `toml:"vigia_central" yaml:"vigia_central,omitempty"` // remove this line with report.go
	// Panel is the panel's section (decision 0014), YAML only; the worker checks its shape and
	// never uses it. Not part of the TOML format, nor of what `config import` writes.
	Panel *Panel `toml:"-" yaml:"panel,omitempty" json:"-"`
}

// configChecks are the optional parts' checks (report.go: vigia_central), after the products
// are there and before they compile; an error names the file.
var configChecks []func(*Config) error

// IsYAML tells a YAML config file from a TOML one, by its name.
func IsYAML(path string) bool {
	ext := strings.ToLower(filepath.Ext(path))
	return ext == ".yaml" || ext == ".yml"
}

// sourceOrder keeps the Python run order (it follows the file; these are the known ones).
var sourceOrder = []string{"nvd", "kev", "ghsa"}

// LoadConfig reads and checks the configuration file (YAML or TOML, by its name): unknown keys,
// bad regexes and unknown sources or notifiers fail here, with the name of what is wrong.
func LoadConfig(path string) (*Config, error) {
	data, err := confkit.Read(path)
	if err != nil {
		return nil, err
	}
	return ParseConfig(path, data)
}

// ParseConfig checks a configuration file's content; name says the format (and goes in errors).
func ParseConfig(name string, data []byte) (*Config, error) {
	if IsYAML(name) {
		var c Config
		if err := confkit.Decode(data, &c); err != nil {
			return nil, fmt.Errorf("%s: %v", name, err)
		}
		return c.check(name)
	}
	tomlOnce.Do(func() {
		log.Printf("config: %s is TOML, deprecated since 0.25 and no longer read from 1.0: convert it once with `rastreia config import %s > rastreia.yaml` (decision 0014)", name, name)
	})
	return parseTOML(name, data)
}

// tomlOnce says the TOML deprecation once per process (the worker parses the file every time
// it changes).
var tomlOnce sync.Once

func parseTOML(path string, data []byte) (*Config, error) {
	var c Config
	md, err := toml.Decode(string(data), &c)
	if err != nil {
		return nil, fmt.Errorf("%s: %v", path, err)
	}
	if und := md.Undecoded(); len(und) > 0 {
		var bad []string
		for _, k := range und {
			// tables with free-form keys are decoded as maps; only typed parts can be unknown
			if len(k) > 0 && slices.Contains([]string{"heartbeat", "sources", "enrich", "notifiers"}, k[0]) {
				continue
			}
			bad = append(bad, k.String())
		}
		if len(bad) > 0 {
			return nil, fmt.Errorf("%s: unknown keys: %s", path, strings.Join(bad, ", "))
		}
	}
	return c.check(path)
}

// check fills the defaults and validates what both formats share.
func (c *Config) check(path string) (*Config, error) {
	// RASTREIA_DB (or CVE_WATCH_DB) wins over the file: a PostgreSQL DSN carries a password,
	// and secrets never go in the config file (rule 1). The web server reads the same variable.
	if v := Env("RASTREIA_DB"); v != "" {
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

// YAML writes the configuration as rastreia.yaml: what `rastreia config import` prints. The
// values are the same; the TOML file's comments are not carried over.
func (c *Config) YAML() ([]byte, error) {
	var buf bytes.Buffer
	buf.WriteString("# rastreia configuration (decision 0010). Secrets are never here: settings ending in _env\n")
	buf.WriteString("# hold the NAME of an environment variable. RASTREIA_DB wins over database.\n")
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	out := *c
	if Env("RASTREIA_DB") == c.Database {
		out.Database = "" // came from the environment (maybe a DSN with a password): never into the file
	}
	if err := enc.Encode(&out); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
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
