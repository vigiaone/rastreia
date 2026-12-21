package watch

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/BurntSushi/toml"
	"gitlab.gutocarvalho.net/open/base/goweb/confkit"
	"gitlab.gutocarvalho.net/open/base/goweb/notify"
	"gitlab.gutocarvalho.net/open/base/goweb/report"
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

// Config is the configuration file: rastreia.yaml (decision 0010), or config.toml until every
// install has moved. Secrets are never in it: *_env keys name environment variables.
type Config struct {
	StateFile    string            `toml:"state_file" yaml:"state_file,omitempty"` // the Python version's state, imported once
	Database     string            `toml:"database" yaml:"database,omitempty"`     // CVE_WATCH_DB wins (a DSN has a password)
	FirstRunDays int               `toml:"first_run_days" yaml:"first_run_days,omitempty"`
	Heartbeat    Table             `toml:"heartbeat" yaml:"heartbeat,omitempty"`
	DailySummary map[string]string `toml:"daily_summary" yaml:"daily_summary,omitempty"`
	Sources      map[string]Table  `toml:"sources" yaml:"sources,omitempty"`
	Enrich       map[string]Table  `toml:"enrich" yaml:"enrich,omitempty"`
	Notifiers    map[string]Table  `toml:"notifiers" yaml:"notifiers,omitempty"`
	Products     []*Product        `toml:"products" yaml:"products,omitempty"`
	// VigiaCentral sends the stored findings to a central platform (goweb/report, decision
	// 0012); the token only by the name of its variable, which starts with VIGIA_CENTRAL_
	VigiaCentral *Central `toml:"vigia_central" yaml:"vigia_central,omitempty"`
}

// Central is the vigia_central table: the platform's URL and the variable with the token.
type Central struct {
	URL      string `toml:"url" yaml:"url"`
	TokenEnv string `toml:"token_env" yaml:"token_env"`
}

// Central is the settings of vigia_central (zero = reporting off).
func (c *Config) Central() report.Settings {
	if c.VigiaCentral == nil {
		return report.Settings{}
	}
	return report.Settings{URL: c.VigiaCentral.URL, TokenEnv: c.VigiaCentral.TokenEnv}
}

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
	return parseTOML(name, data)
}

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
	// CVE_WATCH_DB wins over the file: a PostgreSQL DSN carries a password, and secrets never
	// go in the config file (rule 1). The web server reads the same variable.
	if v := os.Getenv("CVE_WATCH_DB"); v != "" {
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
	if err := c.Central().Check("vigia_central"); err != nil {
		return nil, fmt.Errorf("%s: %v", path, err)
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
	return c, nil
}

// YAML writes the configuration as rastreia.yaml: what `rastreia config import` prints. The
// values are the same; the TOML file's comments are not carried over.
func (c *Config) YAML() ([]byte, error) {
	var buf bytes.Buffer
	buf.WriteString("# rastreia configuration (decision 0010). Secrets are never here: settings ending in _env\n")
	buf.WriteString("# hold the NAME of an environment variable. CVE_WATCH_DB wins over database.\n")
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	out := *c
	if os.Getenv("CVE_WATCH_DB") == c.Database {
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
