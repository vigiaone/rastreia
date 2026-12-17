package watch

import (
	"fmt"
	"gitlab.gutocarvalho.net/open/gcn/goweb/notify"
	"os"
	"slices"
	"strings"

	"github.com/BurntSushi/toml"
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

// Config is config.toml. Secrets are never in it: *_env keys name environment variables.
type Config struct {
	StateFile    string            `toml:"state_file"` // the Python version's state, imported once
	Database     string            `toml:"database"`
	FirstRunDays int               `toml:"first_run_days"`
	Heartbeat    Table             `toml:"heartbeat"`
	DailySummary map[string]string `toml:"daily_summary"`
	Sources      map[string]Table  `toml:"sources"`
	Enrich       map[string]Table  `toml:"enrich"`
	Notifiers    map[string]Table  `toml:"notifiers"`
	Products     []*Product        `toml:"products"`
}

// sourceOrder keeps the Python run order (it follows the file; these are the known ones).
var sourceOrder = []string{"nvd", "kev", "ghsa"}

// LoadConfig reads and checks config.toml: unknown keys, bad regexes and unknown
// sources or notifiers fail here, with the name of what is wrong.
func LoadConfig(path string) (*Config, error) {
	var c Config
	md, err := toml.DecodeFile(path, &c)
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
	// CVE_WATCH_DB wins over the file: a PostgreSQL DSN carries a password, and secrets never
	// go in config.toml (rule 1). The web server reads the same variable.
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
		return nil, fmt.Errorf("%s: no [[products]]", path)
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
	return &c, nil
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
