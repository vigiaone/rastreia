package store

import (
	"encoding/json"
	"slices"
	"time"

	"gitlab.gutocarvalho.net/open/base/goweb/creds"
	"gitlab.gutocarvalho.net/open/base/goweb/jobs"
	"gitlab.gutocarvalho.net/open/base/goweb/notify"
)

// The worker's types, from goweb.
type (
	Job          = jobs.Job
	Credential   = creds.Credential
	LogEntry     = jobs.LogEntry
	ScheduleMeta = jobs.ScheduleMeta
	Channel      = notify.Channel
	Delivery     = notify.Delivery
)

var (
	ErrQueued    = jobs.ErrQueued
	ErrNoChannel = notify.ErrNoChannel
)

// Receives are what a rastreia channel can get.
var Receives = []string{"alerts", "summary", "failures"}

// receivesOnly keeps the known values, in Receives order.
func receivesOnly(r []string) []string {
	var out []string
	for _, x := range Receives {
		if slices.Contains(r, x) {
			out = append(out, x)
		}
	}
	return out
}

// CreateChannel saves a new channel, keeping only rastreia's receives.
func (s *Store) CreateChannel(c Channel, by string, at time.Time) (int64, error) {
	c.Receives = receivesOnly(c.Receives)
	return s.ChannelStore.CreateChannel(c, by, at)
}

// UpdateChannel saves a channel, keeping only rastreia's receives.
func (s *Store) UpdateChannel(c Channel, by string, at time.Time) error {
	c.Receives = receivesOnly(c.Receives)
	return s.ChannelStore.UpdateChannel(c, by, at)
}

// SetMeta writes a small value the worker reports to the panel.
func (s *Store) SetMeta(key, value string) error {
	_, err := s.db.Exec(`INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, key, value)
	return err
}

// Meta reads one of those values ("" when unset).
func (s *Store) Meta(key string) (string, error) { return s.meta(key) }

// ConfigStatus is the config file as the worker last saw it, for the panel and the API (the
// panel reads only its panel: section). Error never carries a value from the file (confkit hides them).
type ConfigStatus struct {
	Path         string     `json:"path"`
	Format       string     `json:"format"` // yaml (toml before 1.0)
	Digest       string     `json:"digest"` // short hash of the body in force
	LoadedAt     *time.Time `json:"loaded_at"`
	FromLastGood bool       `json:"from_last_good"` // started on the copy kept in the database
	Products     int        `json:"products"`
	Error        string     `json:"error,omitempty"` // the last refusal; the config in force stays
	ErrorAt      *time.Time `json:"error_at,omitempty"`
	SeenAt       time.Time  `json:"seen_at"` // when the worker wrote this
}

const configStatusKey = "config_status"

// SetConfigStatus records the worker's view of the config file.
func (s *Store) SetConfigStatus(c ConfigStatus) error {
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	return s.SetMeta(configStatusKey, string(b))
}

// GetConfigStatus reads it; ok is false before a worker of 0.20+ has written it.
func (s *Store) GetConfigStatus() (c ConfigStatus, ok bool, err error) {
	v, err := s.meta(configStatusKey)
	if err != nil || v == "" {
		return c, false, err
	}
	return c, json.Unmarshal([]byte(v), &c) == nil, nil
}
