package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"
)

// Notification channels made on the panel. Plain settings are JSON; secrets are sealed
// for the worker (internal/seal) and kept apart, so the panel can show and edit the rest
// without ever holding a secret. Deliveries are the log of what was sent where.

const channelsSchema = `
CREATE TABLE IF NOT EXISTS channels (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  kind TEXT NOT NULL,
  name TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1,
  settings TEXT NOT NULL DEFAULT '{}',   -- plain fields
  sealed TEXT NOT NULL DEFAULT '{}',     -- secret fields, sealed for the worker
  receives TEXT NOT NULL DEFAULT 'alerts,summary',
  created_by TEXT NOT NULL DEFAULT '',
  created_at TEXT,
  updated_by TEXT NOT NULL DEFAULT '',
  updated_at TEXT
);
CREATE TABLE IF NOT EXISTS deliveries (
  at TEXT NOT NULL,
  channel_id INTEGER,
  channel TEXT NOT NULL,
  what TEXT NOT NULL,
  ok INTEGER NOT NULL,
  error TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS deliveries_at ON deliveries (at);
`

// Receives are what a channel can get.
var Receives = []string{"alerts", "summary", "failures"}

// Channel is a notification channel. Sealed holds secrets the panel cannot open.
type Channel struct {
	ID        int64
	Kind      string
	Name      string
	Enabled   bool
	Settings  map[string]string
	Sealed    map[string]string
	Receives  []string
	CreatedBy string
	CreatedAt time.Time
	UpdatedBy string
	UpdatedAt time.Time
	LastAt    time.Time // last delivery
	LastOK    bool
	LastError string
}

// Gets says whether the channel receives something (alerts, summary, failures).
func (c Channel) Gets(what string) bool { return slices.Contains(c.Receives, what) }

// ErrNoChannel: no such channel.
var ErrNoChannel = errors.New("no such channel")

func cleanReceives(r []string) string {
	var out []string
	for _, x := range Receives {
		if slices.Contains(r, x) {
			out = append(out, x)
		}
	}
	return strings.Join(out, ",")
}

// Channels lists every channel with its last delivery.
func (s *Store) Channels() ([]Channel, error) {
	rows, err := s.db.Query(`SELECT c.id, c.kind, c.name, c.enabled, c.settings, c.sealed, c.receives, c.created_by, c.created_at,
  c.updated_by, c.updated_at, d.at, d.ok, d.error
FROM channels c LEFT JOIN (
  SELECT channel_id, max(at) AS at FROM deliveries GROUP BY channel_id
) last ON last.channel_id = c.id
LEFT JOIN deliveries d ON d.channel_id = c.id AND d.at = last.at
GROUP BY c.id ORDER BY c.id`)
	if err != nil {
		if strings.Contains(err.Error(), "no such table") {
			return nil, nil
		}
		return nil, err
	}
	defer rows.Close()
	var out []Channel
	for rows.Next() {
		var c Channel
		var settings, sealed, receives string
		var created, updated, lastAt sql.NullString
		var lastOK sql.NullBool
		var lastErr sql.NullString
		if err := rows.Scan(&c.ID, &c.Kind, &c.Name, &c.Enabled, &settings, &sealed, &receives, &c.CreatedBy, &created,
			&c.UpdatedBy, &updated, &lastAt, &lastOK, &lastErr); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(settings), &c.Settings)
		_ = json.Unmarshal([]byte(sealed), &c.Sealed)
		if receives != "" {
			c.Receives = strings.Split(receives, ",")
		}
		c.CreatedAt, c.UpdatedAt, c.LastAt = parse(created), parse(updated), parse(lastAt)
		c.LastOK, c.LastError = lastOK.Bool, lastErr.String
		out = append(out, c)
	}
	return out, rows.Err()
}

// Channel returns one channel.
func (s *Store) Channel(id int64) (Channel, error) {
	all, err := s.Channels()
	if err != nil {
		return Channel{}, err
	}
	for _, c := range all {
		if c.ID == id {
			return c, nil
		}
	}
	return Channel{}, ErrNoChannel
}

// CreateChannel adds a channel and returns its id.
func (s *Store) CreateChannel(c Channel, by string, at time.Time) (int64, error) {
	settings, _ := json.Marshal(nonNil(c.Settings))
	sealed, _ := json.Marshal(nonNil(c.Sealed))
	res, err := s.db.Exec(`INSERT INTO channels (kind, name, enabled, settings, sealed, receives, created_by, created_at, updated_by, updated_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, c.Kind, c.Name, c.Enabled, string(settings), string(sealed), cleanReceives(c.Receives),
		by, fmtTime(at), by, fmtTime(at))
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// UpdateChannel changes name, settings, receives and enabled; sealed secrets given here
// replace those keys, the others are kept (an empty secret field means "keep").
func (s *Store) UpdateChannel(c Channel, by string, at time.Time) error {
	old, err := s.Channel(c.ID)
	if err != nil {
		return err
	}
	merged := nonNil(old.Sealed)
	for k, v := range c.Sealed {
		merged[k] = v
	}
	settings, _ := json.Marshal(nonNil(c.Settings))
	sealed, _ := json.Marshal(merged)
	_, err = s.db.Exec(`UPDATE channels SET name = ?, enabled = ?, settings = ?, sealed = ?, receives = ?, updated_by = ?, updated_at = ?
WHERE id = ?`, c.Name, c.Enabled, string(settings), string(sealed), cleanReceives(c.Receives), by, fmtTime(at), c.ID)
	return err
}

// SetChannelEnabled turns a channel on or off.
func (s *Store) SetChannelEnabled(id int64, on bool, by string, at time.Time) error {
	res, err := s.db.Exec(`UPDATE channels SET enabled = ?, updated_by = ?, updated_at = ? WHERE id = ?`, on, by, fmtTime(at), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNoChannel
	}
	return nil
}

// DeleteChannel removes a channel (its deliveries stay, under its name).
func (s *Store) DeleteChannel(id int64) error {
	res, err := s.db.Exec(`DELETE FROM channels WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNoChannel
	}
	return nil
}

// Delivery is one message sent (or not) through a channel.
type Delivery struct {
	At        time.Time
	ChannelID int64
	Channel   string
	What      string
	OK        bool
	Error     string
}

// RecordDelivery logs a send. The error must already be free of secrets (Where()).
func (s *Store) RecordDelivery(d Delivery) error {
	_, err := s.db.Exec(`INSERT INTO deliveries (at, channel_id, channel, what, ok, error) VALUES (?, ?, ?, ?, ?, ?)`,
		fmtTime(d.At), d.ChannelID, d.Channel, d.What, d.OK, d.Error)
	if err == nil {
		_, err = s.db.Exec(`DELETE FROM deliveries WHERE at < ?`, fmtTime(d.At.AddDate(-1, 0, 0)))
	}
	return err
}

// Deliveries lists the latest sends, newest first.
func (s *Store) Deliveries(limit int) ([]Delivery, error) {
	rows, err := s.db.Query(`SELECT at, coalesce(channel_id, 0), channel, what, ok, error FROM deliveries ORDER BY at DESC, rowid DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Delivery
	for rows.Next() {
		var d Delivery
		var at sql.NullString
		if err := rows.Scan(&at, &d.ChannelID, &d.Channel, &d.What, &d.OK, &d.Error); err != nil {
			return nil, err
		}
		d.At = parse(at)
		out = append(out, d)
	}
	return out, rows.Err()
}

func nonNil(m map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range m {
		out[k] = v
	}
	return out
}
