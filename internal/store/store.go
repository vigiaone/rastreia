// Package store keeps findings, runs and products in one SQLite file, next to goweb's
// worker tables. The worker writes; the web server reads, and writes only what the panel
// edits. WAL mode lets both use the file at once.
package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"gitlab.gutocarvalho.net/open/gcn/cve-watch/internal/watch"
	"gitlab.gutocarvalho.net/open/gcn/goweb/creds"
	"gitlab.gutocarvalho.net/open/gcn/goweb/jobs"
	"gitlab.gutocarvalho.net/open/gcn/goweb/notify"
	"gitlab.gutocarvalho.net/open/gcn/goweb/sqlitekit"
)

// ts is how every time is stored: UTC, second precision, so text order is time order.
const ts = "2006-01-02T15:04:05Z"

func fmtTime(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return t.UTC().Format(ts)
}

func parse(s sql.NullString) time.Time {
	if !s.Valid {
		return time.Time{}
	}
	t, _ := time.Parse(ts, s.String)
	return t
}

const schema = `
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS findings (
  id TEXT PRIMARY KEY,
  product TEXT NOT NULL,
  summary TEXT NOT NULL DEFAULT '',
  score REAL NOT NULL DEFAULT 0,
  severity TEXT NOT NULL DEFAULT '',
  kev INTEGER NOT NULL DEFAULT 0,
  kev_added TEXT,
  published TEXT,
  updated TEXT,
  fixed TEXT NOT NULL DEFAULT '[]',
  unfixed INTEGER NOT NULL DEFAULT 0,
  debian TEXT NOT NULL DEFAULT '[]',
  urls TEXT NOT NULL DEFAULT '[]',
  aliases TEXT NOT NULL DEFAULT '[]',
  sources TEXT NOT NULL DEFAULT '[]',
  first_seen TEXT NOT NULL,
  last_seen TEXT NOT NULL,
  notified_at TEXT,          -- last alert (or --init mark); NULL = never sent
  first_notified_at TEXT,
  notified_kev INTEGER NOT NULL DEFAULT 0,      -- state when last sent: decides re-sending
  notified_critical INTEGER NOT NULL DEFAULT 0,
  reason TEXT NOT NULL DEFAULT '',              -- new | kev | critical | init | imported
  imported INTEGER NOT NULL DEFAULT 0           -- came from the Python state.json (no details)
);
CREATE INDEX IF NOT EXISTS findings_when ON findings (coalesce(notified_at, first_seen));
CREATE TABLE IF NOT EXISTS runs (
  at TEXT NOT NULL,
  ok INTEGER NOT NULL,
  errors TEXT NOT NULL DEFAULT '[]',
  sources TEXT NOT NULL DEFAULT '[]',
  matched INTEGER NOT NULL DEFAULT 0,
  critical INTEGER NOT NULL DEFAULT 0,
  new INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS runs_at ON runs (at);
-- CVEs NVD has not analysed yet that name a watched product: listed on the panel, never sent
CREATE TABLE IF NOT EXISTS pending (
  id TEXT PRIMARY KEY,
  products TEXT NOT NULL DEFAULT '[]',
  summary TEXT NOT NULL DEFAULT '',
  score REAL NOT NULL DEFAULT 0,
  severity TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT '',
  published TEXT,
  updated TEXT,
  first_seen TEXT NOT NULL,
  last_seen TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS products (
  name TEXT PRIMARY KEY,
  position INTEGER NOT NULL,
  origin TEXT NOT NULL DEFAULT 'file',
  detail TEXT NOT NULL DEFAULT '{}'
);
`

// The worker's tables come from goweb: the schedule and job queue (jobs), sealed
// credentials (creds), notification channels and deliveries (notify). Embedded under
// their own names so their methods are the store's.
type (
	JobStore     = jobs.Store
	CredStore    = creds.Store
	ChannelStore = notify.Store
)

// Store is the SQLite file.
type Store struct {
	db *sql.DB
	*JobStore
	*CredStore
	*ChannelStore
}

// Open opens (and, unless readOnly, creates and migrates) the database.
func Open(path string, readOnly bool) (*Store, error) {
	db, err := sqlitekit.Open(path, readOnly, schema, jobs.Schema, creds.Schema, notify.Schema)
	if err != nil {
		return nil, err
	}
	if !readOnly {
		if err := sqlitekit.AddColumns(db, "products", productColumns); err != nil {
			db.Close()
			return nil, fmt.Errorf("%s: %v", path, err)
		}
	}
	return &Store{db: db, JobStore: &jobs.Store{DB: db}, CredStore: &creds.Store{DB: db}, ChannelStore: &notify.Store{DB: db}}, nil
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

func (s *Store) meta(key string) (string, error) {
	var v string
	err := s.db.QueryRow(`SELECT value FROM meta WHERE key = ?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return v, err
}

// LastRun is when the last complete check finished (zero = never).
func (s *Store) LastRun() (time.Time, error) {
	v, err := s.meta("last_run")
	if err != nil || v == "" {
		return time.Time{}, err
	}
	return time.Parse(ts, v)
}

// PendingRun is when CVEs NVD has not analysed yet were last read (zero = never).
func (s *Store) PendingRun() (time.Time, error) {
	v, err := s.meta("pending_run")
	if err != nil || v == "" {
		return time.Time{}, err
	}
	return time.Parse(ts, v)
}

// pendingKeepDays: a CVE NVD never gets to leaves the list after this.
const pendingKeepDays = 120

// recordPending stores the CVEs NVD has not analysed yet and drops the ones it has, unless
// they score 9 or more: those stay until an alert covers them (the alert searches filter on
// NVD's CVSS v3 severity, so a CVSS v4-only 9.2 can still be missed).
func recordPending(tx *sql.Tx, r *watch.RunResult, at any) error {
	for _, p := range r.Pending {
		if _, err := tx.Exec(`
INSERT INTO pending (id, products, summary, score, severity, status, published, updated, first_seen, last_seen)
VALUES (?,?,?,?,?,?,?,?,?,?)
ON CONFLICT(id) DO UPDATE SET
  products  = excluded.products,
  summary   = CASE WHEN excluded.summary <> '' THEN excluded.summary ELSE summary END,
  score     = excluded.score,
  severity  = excluded.severity,
  status    = excluded.status,
  published = coalesce(published, excluded.published),
  updated   = coalesce(excluded.updated, updated),
  last_seen = excluded.last_seen`,
			p.ID, js(p.Products), p.Summary, p.Score, p.Severity, p.Status, fmtTime(p.Published), fmtTime(p.Updated), at, at); err != nil {
			return fmt.Errorf("pending %s: %v", p.ID, err)
		}
	}
	for _, v := range r.Reviewed {
		q, args := `DELETE FROM pending WHERE id = ?`, []any{v.ID}
		if v.Score >= 9.0 {
			q, args = `UPDATE pending SET status = ?, score = max(score, ?), last_seen = ? WHERE id = ?`, []any{v.Status, v.Score, at, v.ID}
		}
		if _, err := tx.Exec(q, args...); err != nil {
			return fmt.Errorf("pending %s: %v", v.ID, err)
		}
	}
	if _, err := tx.Exec(`DELETE FROM pending WHERE id IN (SELECT id FROM findings)
  OR coalesce(published, first_seen) < ?`, fmtTime(r.At.AddDate(0, 0, -pendingKeepDays))); err != nil {
		return err
	}
	if r.PendingAt.IsZero() {
		return nil
	}
	_, err := tx.Exec(`INSERT INTO meta (key, value) VALUES ('pending_run', ?)
  ON CONFLICT(key) DO UPDATE SET value = excluded.value`, fmtTime(r.PendingAt))
	return err
}

// Seen is the state of every finding when it was last sent.
func (s *Store) Seen() (map[string]watch.Seen, error) {
	rows, err := s.db.Query(`SELECT id, notified_kev, notified_critical FROM findings WHERE notified_at IS NOT NULL`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]watch.Seen{}
	for rows.Next() {
		var id string
		var sn watch.Seen
		if err := rows.Scan(&id, &sn.KEV, &sn.Critical); err != nil {
			return nil, err
		}
		out[id] = sn
	}
	return out, rows.Err()
}

func js(v any) string {
	b, _ := json.Marshal(v)
	if string(b) == "null" {
		return "[]"
	}
	return string(b)
}

func list(m map[string]bool) []string {
	out := []string{}
	for k := range m {
		out = append(out, k)
	}
	return out
}

// Record stores one run in a single transaction: every critical finding (details are
// only ever added, never wiped by a source that knows less), which ones were sent, the
// run log and the product list.
func (s *Store) Record(r *watch.RunResult) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	at := fmtTime(r.At)
	for _, f := range r.Critical {
		_, err := tx.Exec(`
INSERT INTO findings (id, product, summary, score, severity, kev, kev_added, published, updated,
  fixed, unfixed, debian, urls, aliases, sources, first_seen, last_seen)
VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
ON CONFLICT(id) DO UPDATE SET
  summary   = CASE WHEN length(excluded.summary) > length(summary) THEN excluded.summary ELSE summary END,
  score     = max(score, excluded.score),
  severity  = CASE WHEN excluded.severity <> '' THEN excluded.severity ELSE severity END,
  kev       = max(kev, excluded.kev),
  kev_added = coalesce(kev_added, excluded.kev_added),
  published = coalesce(published, excluded.published),
  updated   = coalesce(excluded.updated, updated),
  fixed     = CASE WHEN excluded.fixed <> '[]' THEN excluded.fixed ELSE fixed END,
  unfixed   = excluded.unfixed,
  debian    = CASE WHEN excluded.debian <> '[]' THEN excluded.debian ELSE debian END,
  urls      = CASE WHEN excluded.urls <> '[]' THEN excluded.urls ELSE urls END,
  aliases   = CASE WHEN excluded.aliases <> '[]' THEN excluded.aliases ELSE aliases END,
  sources   = CASE WHEN excluded.sources <> '[]' THEN excluded.sources ELSE sources END,
  last_seen = excluded.last_seen,
  imported  = 0`,
			f.ID, f.Product, f.Summary, f.Score, f.Severity, f.KEV, fmtTime(f.KEVAdded), fmtTime(f.Published),
			fmtTime(f.Updated), js(f.Fixed), f.Unfixed, js(f.Debian), js(f.URLs), js(list(f.Aliases)),
			js(list(f.Sources)), at, at)
		if err != nil {
			return fmt.Errorf("finding %s: %v", f.ID, err)
		}
	}
	for _, f := range r.Marked {
		reason := f.Reason // "init" for a new web product's first run
		if r.Silent {
			reason = "init"
		}
		if _, err := tx.Exec(`UPDATE findings SET notified_at = ?, first_notified_at = coalesce(first_notified_at, ?),
  notified_kev = ?, notified_critical = ?, reason = ? WHERE id = ?`,
			at, at, f.KEV, f.Critical(), reason, f.ID); err != nil {
			return fmt.Errorf("mark %s: %v", f.ID, err)
		}
	}
	if err := recordPending(tx, r, at); err != nil {
		return err
	}
	if r.SetLastRun {
		if _, err := tx.Exec(`INSERT INTO meta (key, value) VALUES ('last_run', ?)
  ON CONFLICT(key) DO UPDATE SET value = excluded.value`, at); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`INSERT INTO runs (at, ok, errors, sources, matched, critical, new) VALUES (?,?,?,?,?,?,?)`,
		at, r.OK, js(r.Errors), js(r.Sources), r.Matched, len(r.Critical), len(r.Marked)); err != nil {
		return err
	}
	// runs are small; keep about a year for the panel's source health
	if _, err := tx.Exec(`DELETE FROM runs WHERE at < ?`, fmtTime(r.At.AddDate(-1, 0, -7))); err != nil {
		return err
	}
	if len(r.Products) > 0 {
		if _, err := tx.Exec(`DELETE FROM products WHERE origin = 'file'`); err != nil {
			return err
		}
		for i, p := range r.Products {
			detail := detailOf(p)
			// a name in config.toml wins over a web product with the same name
			if _, err := tx.Exec(`INSERT INTO products (name, position, origin, detail) VALUES (?,?,'file',?)
  ON CONFLICT(name) DO UPDATE SET position = excluded.position, detail = excluded.detail, origin = 'file', paused = 0, seeded = 1`, p.Name, i, detail); err != nil {
				return err
			}
		}
	}
	for _, name := range r.Seeded {
		if _, err := tx.Exec(`UPDATE products SET seeded = 1 WHERE name = ? AND origin = 'web'`, name); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// DayReport counts alerts and checks in [start, end), like the Python run log.
func (s *Store) DayReport(start, end time.Time) (watch.DayReport, error) {
	var r watch.DayReport
	a, b := fmtTime(start), fmtTime(end)
	if err := s.db.QueryRow(`SELECT count(*) FROM findings WHERE notified_at >= ? AND notified_at < ?`, a, b).Scan(&r.Alerts); err != nil {
		return r, err
	}
	if err := s.db.QueryRow(`SELECT count(*), coalesce(sum(1 - ok), 0) FROM runs WHERE at >= ? AND at < ?`, a, b).Scan(&r.Runs, &r.Failed); err != nil {
		return r, err
	}
	rows, err := s.db.Query(`SELECT products FROM pending WHERE first_seen >= ? AND first_seen < ?`, a, b)
	if err != nil {
		return r, err
	}
	defer rows.Close()
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return r, err
		}
		var names []string
		_ = json.Unmarshal([]byte(raw), &names)
		for _, n := range names {
			if r.Pending == nil {
				r.Pending = map[string]int{}
			}
			r.Pending[n]++
		}
	}
	return r, rows.Err()
}

// ImportPythonState loads the Python version's state.json once: the sent ids (with
// product, score and dates; no summary, it never stored one), the run log and the last
// run. It does nothing if the file is missing or was already imported.
func (s *Store) ImportPythonState(path string) (int, error) {
	if done, err := s.meta("imported_state"); err != nil || done != "" {
		return 0, err
	}
	raw, err := os.ReadFile(path) // #nosec G304 -- path comes from the operator's config
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	var st struct {
		LastRun *string `json:"last_run"`
		Seen    map[string]struct {
			KEV      bool     `json:"kev"`
			Critical bool     `json:"critical"`
			Score    *float64 `json:"score"`
			Product  string   `json:"product"`
			At       string   `json:"at"`
		} `json:"seen"`
		Runs []struct {
			At string `json:"at"`
			OK bool   `json:"ok"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(raw, &st); err != nil {
		return 0, fmt.Errorf("%s: %v", path, err)
	}
	pyTime := func(s string) any {
		t, err := time.Parse(time.RFC3339Nano, s)
		if err != nil {
			return nil
		}
		return fmtTime(t)
	}
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	n := 0
	for id, v := range st.Seen {
		at := pyTime(v.At)
		if at == nil {
			continue
		}
		score := 0.0
		if v.Score != nil {
			score = *v.Score
		}
		product := v.Product
		if product == "" {
			product = "?"
		}
		res, err := tx.Exec(`INSERT INTO findings (id, product, score, kev, first_seen, last_seen, notified_at,
  first_notified_at, notified_kev, notified_critical, reason, imported) VALUES (?,?,?,?,?,?,?,?,?,?,'imported',1)
  ON CONFLICT(id) DO NOTHING`, id, product, score, v.KEV, at, at, at, at, v.KEV, v.Critical)
		if err != nil {
			return 0, err
		}
		if k, _ := res.RowsAffected(); k > 0 {
			n++
		}
	}
	for _, r := range st.Runs {
		if at := pyTime(r.At); at != nil {
			if _, err := tx.Exec(`INSERT INTO runs (at, ok) VALUES (?, ?)`, at, r.OK); err != nil {
				return 0, err
			}
		}
	}
	if st.LastRun != nil {
		if at := pyTime(*st.LastRun); at != nil {
			if _, err := tx.Exec(`INSERT INTO meta (key, value) VALUES ('last_run', ?) ON CONFLICT(key) DO NOTHING`, at); err != nil {
				return 0, err
			}
		}
	}
	if _, err := tx.Exec(`INSERT INTO meta (key, value) VALUES ('imported_state', ?)`, strings.TrimSpace(path)); err != nil {
		return 0, err
	}
	return n, tx.Commit()
}
