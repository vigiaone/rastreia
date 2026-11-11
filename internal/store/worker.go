package store

import (
	"slices"
	"time"

	"gitlab.gutocarvalho.net/open/gcn/goweb/creds"
	"gitlab.gutocarvalho.net/open/gcn/goweb/jobs"
	"gitlab.gutocarvalho.net/open/gcn/goweb/notify"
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

// Receives are what a cve-watch channel can get.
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

// CreateChannel saves a new channel, keeping only cve-watch's receives.
func (s *Store) CreateChannel(c Channel, by string, at time.Time) (int64, error) {
	c.Receives = receivesOnly(c.Receives)
	return s.ChannelStore.CreateChannel(c, by, at)
}

// UpdateChannel saves a channel, keeping only cve-watch's receives.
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
