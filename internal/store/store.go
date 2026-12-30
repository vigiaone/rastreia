// Package store keeps findings, runs and products in one database, next to goweb's worker
// tables: PostgreSQL in production (a postgres:// DSN), or a SQLite file (tests, development,
// and the source of `rastreia db import`). The worker writes; the web server reads, and writes
// only what the panel edits. SQL is written once with ? and rebound for PostgreSQL (rdb).
package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"gitlab.gutocarvalho.net/open/base/goweb/confkit"
	"gitlab.gutocarvalho.net/open/base/goweb/creds"
	"gitlab.gutocarvalho.net/open/base/goweb/dbkit"
	"gitlab.gutocarvalho.net/open/base/goweb/jobs"
	"gitlab.gutocarvalho.net/open/base/goweb/notify"
	"gitlab.gutocarvalho.net/open/base/goweb/pgkit"
	"gitlab.gutocarvalho.net/open/base/goweb/sqlitekit"
	"gitlab.gutocarvalho.net/open/vigia/rastreia/internal/watch"
)

// ts is how every time is written: UTC, second precision. SQLite keeps it as text (text order
// is time order); PostgreSQL parses it into a timestamptz column. The meta values stay text.
const ts = dbkit.TimeLayout

func fmtTime(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return t.UTC().Format(ts)
}

// parse reads a time column on either database (text on SQLite, timestamptz on PostgreSQL).
func parse(s sql.NullString) time.Time { return dbkit.ParseTime(s) }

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

// pgSchema is schema on PostgreSQL: real types (BOOLEAN, DOUBLE PRECISION, TIMESTAMPTZ), the
// products columns that SQLite gets from AddColumns, and instr (SQLite's substring search, used
// by the panel's search) as strpos. A released migration is never edited: add rastreia-2.
var pgSchema = []pgkit.Migration{{Name: "rastreia-1", SQL: `
CREATE FUNCTION instr(text, text) RETURNS integer LANGUAGE sql IMMUTABLE PARALLEL SAFE
  AS $$ SELECT strpos($1, $2) $$;
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE findings (
  id TEXT PRIMARY KEY,
  product TEXT NOT NULL,
  summary TEXT NOT NULL DEFAULT '',
  score DOUBLE PRECISION NOT NULL DEFAULT 0,
  severity TEXT NOT NULL DEFAULT '',
  kev BOOLEAN NOT NULL DEFAULT FALSE,
  kev_added TIMESTAMPTZ,
  published TIMESTAMPTZ,
  updated TIMESTAMPTZ,
  fixed TEXT NOT NULL DEFAULT '[]',
  unfixed BOOLEAN NOT NULL DEFAULT FALSE,
  debian TEXT NOT NULL DEFAULT '[]',
  urls TEXT NOT NULL DEFAULT '[]',
  aliases TEXT NOT NULL DEFAULT '[]',
  sources TEXT NOT NULL DEFAULT '[]',
  first_seen TIMESTAMPTZ NOT NULL,
  last_seen TIMESTAMPTZ NOT NULL,
  notified_at TIMESTAMPTZ,
  first_notified_at TIMESTAMPTZ,
  notified_kev BOOLEAN NOT NULL DEFAULT FALSE,
  notified_critical BOOLEAN NOT NULL DEFAULT FALSE,
  reason TEXT NOT NULL DEFAULT '',
  imported BOOLEAN NOT NULL DEFAULT FALSE
);
CREATE INDEX findings_when ON findings (coalesce(notified_at, first_seen));
CREATE TABLE runs (
  at TIMESTAMPTZ NOT NULL,
  ok BOOLEAN NOT NULL,
  errors TEXT NOT NULL DEFAULT '[]',
  sources TEXT NOT NULL DEFAULT '[]',
  matched INTEGER NOT NULL DEFAULT 0,
  critical INTEGER NOT NULL DEFAULT 0,
  new INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX runs_at ON runs (at);
CREATE TABLE pending (
  id TEXT PRIMARY KEY,
  products TEXT NOT NULL DEFAULT '[]',
  summary TEXT NOT NULL DEFAULT '',
  score DOUBLE PRECISION NOT NULL DEFAULT 0,
  severity TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT '',
  published TIMESTAMPTZ,
  updated TIMESTAMPTZ,
  first_seen TIMESTAMPTZ NOT NULL,
  last_seen TIMESTAMPTZ NOT NULL
);
CREATE TABLE products (
  name TEXT PRIMARY KEY,
  position INTEGER NOT NULL,
  origin TEXT NOT NULL DEFAULT 'file',
  detail TEXT NOT NULL DEFAULT '{}',
  note TEXT NOT NULL DEFAULT '',
  paused BOOLEAN NOT NULL DEFAULT FALSE,
  seeded BOOLEAN NOT NULL DEFAULT TRUE,
  created_by TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMPTZ,
  updated_by TEXT NOT NULL DEFAULT '',
  updated_at TIMESTAMPTZ
);
`}}

// Migrations are every PostgreSQL migration the store needs, goweb's first. New ones go at the
// end: pgkit applies them by name, and released ones never move.
func Migrations() []pgkit.Migration {
	var m []pgkit.Migration
	for _, x := range [][]pgkit.Migration{jobs.PostgresMigrations, creds.PostgresMigrations, notify.PostgresMigrations, pgSchema, confkit.PostgresMigrations, optionalPG} {
		m = append(m, x...)
	}
	return m
}

// IsDSN tells a PostgreSQL DSN from a SQLite path.
func IsDSN(target string) bool {
	return strings.HasPrefix(target, "postgres://") || strings.HasPrefix(target, "postgresql://")
}

// rdb and rtx rebind each query for the database (? to $n on PostgreSQL), so the SQL in this
// package is written once.
type rdb struct{ *sql.DB }

func (d rdb) q(query string) string { return dbkit.Rebind(d.DB, query) }
func (d rdb) Exec(query string, args ...any) (sql.Result, error) {
	return d.DB.Exec(d.q(query), args...)
}
func (d rdb) Query(query string, args ...any) (*sql.Rows, error) {
	return d.DB.Query(d.q(query), args...)
}
func (d rdb) QueryRow(query string, args ...any) *sql.Row { return d.DB.QueryRow(d.q(query), args...) }
func (d rdb) Begin() (rtx, error) {
	tx, err := d.DB.Begin()
	return rtx{tx, d}, err
}

type rtx struct {
	*sql.Tx
	d rdb
}

func (t rtx) Exec(query string, args ...any) (sql.Result, error) {
	return t.Tx.Exec(t.d.q(query), args...)
}

// The worker's tables come from goweb: the schedule and job queue (jobs), sealed
// credentials (creds), notification channels and deliveries (notify). Embedded under
// their own names so their methods are the store's.
type (
	JobStore     = jobs.Store
	CredStore    = creds.Store
	ChannelStore = notify.Store
)

// Store is the database.
type Store struct {
	db rdb
	*JobStore
	*CredStore
	*ChannelStore
	// the reporting state (report.go: the queue to a central platform)
	rep reporting // remove this line with report.go
}

// The optional parts plug in from their own file's init (report.go does): their tables after
// the store's own, and what they do in Record's transaction (each may return a function to
// run after the commit).
var (
	optionalSQLite []string
	optionalPG     []pgkit.Migration
	recordHooks    []func(s *Store, tx rtx, r *watch.RunResult) (after func(), err error)
)

// Open opens (and, unless readOnly, creates and migrates) the database: target is a
// postgres:// DSN or a SQLite file path.
func Open(target string, readOnly bool) (*Store, error) {
	if IsDSN(target) {
		db, err := pgkit.Open(target, pgkit.Options{ReadOnly: readOnly}, Migrations()...)
		if err != nil {
			return nil, err
		}
		return wrap(db), nil
	}
	path := target
	db, err := sqlitekit.Open(path, readOnly, append([]string{schema, jobs.Schema, creds.Schema, notify.Schema, confkit.Schema}, optionalSQLite...)...)
	if err != nil {
		return nil, err
	}
	if !readOnly {
		if err := sqlitekit.AddColumns(db, "products", productColumns); err != nil {
			db.Close()
			return nil, fmt.Errorf("%s: %v", path, err)
		}
	}
	return wrap(db), nil
}

func wrap(db *sql.DB) *Store {
	return &Store{db: rdb{db}, JobStore: &jobs.Store{DB: db}, CredStore: &creds.Store{DB: db}, ChannelStore: &notify.Store{DB: db}}
}

// LastGood keeps the last config file the worker accepted, so a restart on a broken file starts
// on that copy instead of failing (decision 0010).
func (s *Store) LastGood() confkit.LastGood { return confkit.DBLastGood{DB: s.db.DB} }

// IsPostgres tells which database the store is on.
func (s *Store) IsPostgres() bool { return dbkit.IsPostgres(s.db.DB) }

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

// AlertRules are the products' own alert rules (min_score, before_analysis) whose first, silent
// run is over.
func (s *Store) AlertRules() (map[string]string, error) {
	out := map[string]string{}
	v, err := s.meta("alert_rules")
	if err != nil || v == "" {
		return out, err
	}
	return out, json.Unmarshal([]byte(v), &out)
}

// pendingKeepDays: a CVE NVD never gets to leaves the list after this.
const pendingKeepDays = 120

// recordPending stores the CVEs NVD has not analysed yet and drops the ones it has, unless
// they score 9 or more: those stay until an alert covers them (the alert searches filter on
// NVD's CVSS v3 severity, so a CVSS v4-only 9.2 can still be missed).
func recordPending(tx rtx, r *watch.RunResult, at any) error {
	for _, p := range r.Pending {
		if _, err := tx.Exec(`
INSERT INTO pending (id, products, summary, score, severity, status, published, updated, first_seen, last_seen)
VALUES (?,?,?,?,?,?,?,?,?,?)
ON CONFLICT(id) DO UPDATE SET
  products  = excluded.products,
  summary   = CASE WHEN excluded.summary <> '' THEN excluded.summary ELSE pending.summary END,
  score     = excluded.score,
  severity  = excluded.severity,
  status    = excluded.status,
  published = coalesce(pending.published, excluded.published),
  updated   = coalesce(excluded.updated, pending.updated),
  last_seen = excluded.last_seen`,
			p.ID, js(p.Products), p.Summary, p.Score, p.Severity, p.Status, fmtTime(p.Published), fmtTime(p.Updated), at, at); err != nil {
			return fmt.Errorf("pending %s: %v", p.ID, err)
		}
	}
	for _, v := range r.Reviewed {
		q, args := `DELETE FROM pending WHERE id = ?`, []any{v.ID}
		if v.Score >= 9.0 {
			q, args = `UPDATE pending SET status = ?, score = CASE WHEN score > ? THEN score ELSE ? END, last_seen = ? WHERE id = ?`,
				[]any{v.Status, v.Score, v.Score, at, v.ID}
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
	owed, err := owedIDs(s.meta("alerts_owed"))
	if err != nil {
		return nil, err
	}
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
		sn.Owed = owed[id]
		out[id] = sn
	}
	return out, rows.Err()
}

// owedIDs reads the findings whose alert waits for NVD's analysis (watch.Seen.Owed), kept as
// one meta row: they are few, and most installations have none.
func owedIDs(raw string, err error) (map[string]bool, error) {
	out := map[string]bool{}
	if err != nil || raw == "" {
		return out, err
	}
	return out, json.Unmarshal([]byte(raw), &out)
}

// recordOwed updates that row with what a run marked: true owes, false no longer does.
func recordOwed(tx rtx, marked map[string]bool) error {
	var raw string
	if err := tx.Tx.QueryRow(`SELECT value FROM meta WHERE key = 'alerts_owed'`).Scan(&raw); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	owed, err := owedIDs(raw, nil)
	if err != nil {
		return err
	}
	changed := false
	for id, owes := range marked {
		if owes == owed[id] {
			continue
		}
		changed = true
		if owes {
			owed[id] = true
		} else {
			delete(owed, id)
		}
	}
	if !changed {
		return nil
	}
	_, err = tx.Exec(`INSERT INTO meta (key, value) VALUES ('alerts_owed', ?)
  ON CONFLICT(key) DO UPDATE SET value = excluded.value`, js(owed))
	return err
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
  summary   = CASE WHEN length(excluded.summary) > length(findings.summary) THEN excluded.summary ELSE findings.summary END,
  score     = CASE WHEN excluded.score > findings.score THEN excluded.score ELSE findings.score END,
  severity  = CASE WHEN excluded.severity <> '' THEN excluded.severity ELSE findings.severity END,
  kev       = (findings.kev OR excluded.kev),
  kev_added = coalesce(findings.kev_added, excluded.kev_added),
  published = coalesce(findings.published, excluded.published),
  updated   = coalesce(excluded.updated, findings.updated),
  fixed     = CASE WHEN excluded.fixed <> '[]' THEN excluded.fixed ELSE findings.fixed END,
  unfixed   = excluded.unfixed,
  debian    = CASE WHEN excluded.debian <> '[]' THEN excluded.debian ELSE findings.debian END,
  urls      = CASE WHEN excluded.urls <> '[]' THEN excluded.urls ELSE findings.urls END,
  aliases   = CASE WHEN excluded.aliases <> '[]' THEN excluded.aliases ELSE findings.aliases END,
  sources   = CASE WHEN excluded.sources <> '[]' THEN excluded.sources ELSE findings.sources END,
  last_seen = excluded.last_seen,
  imported  = FALSE`,
			f.ID, f.Product, f.Summary, f.Score, f.Severity, f.KEV, fmtTime(f.KEVAdded), fmtTime(f.Published),
			fmtTime(f.Updated), js(f.Fixed), f.Unfixed, js(f.Debian), js(f.URLs), js(list(f.Aliases)),
			js(list(f.Sources)), at, at)
		if err != nil {
			return fmt.Errorf("finding %s: %v", f.ID, err)
		}
	}
	owe := map[string]bool{} // of the marked ones: watch.Owes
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
		owe[f.ID] = watch.Owes(f, reason == "init")
	}
	if err := recordOwed(tx, owe); err != nil {
		return err
	}
	if err := recordPending(tx, r, at); err != nil {
		return err
	}
	if r.Rules != nil {
		if _, err := tx.Exec(`INSERT INTO meta (key, value) VALUES ('alert_rules', ?)
  ON CONFLICT(key) DO UPDATE SET value = excluded.value`, js(r.Rules)); err != nil {
			return err
		}
	}
	if r.SetLastRun {
		if _, err := tx.Exec(`INSERT INTO meta (key, value) VALUES ('last_run', ?)
  ON CONFLICT(key) DO UPDATE SET value = excluded.value`, at); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`INSERT INTO runs (at, ok, errors, sources, matched, critical, new) VALUES (?,?,?,?,?,?,?)`,
		at, r.OK, js(r.Errors), js(r.Sources), r.Matched, r.Criticals(), len(r.Marked)); err != nil {
		return err
	}
	// runs are small; keep about a year for the panel's source health
	if _, err := tx.Exec(`DELETE FROM runs WHERE at < ?`, fmtTime(r.At.AddDate(-1, 0, -7))); err != nil {
		return err
	}
	if err := syncFileProducts(tx, r.Products); err != nil {
		return err
	}
	for _, name := range r.Seeded {
		if _, err := tx.Exec(`UPDATE products SET seeded = TRUE WHERE name = ? AND origin = 'web'`, name); err != nil {
			return err
		}
	}
	var after []func()
	for _, h := range recordHooks { // optional parts (report.go)
		f, err := h(s, tx, r)
		if err != nil {
			return err
		}
		if f != nil {
			after = append(after, f)
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	for _, f := range after {
		f()
	}
	return nil
}

// SyncFileProducts writes the config file's products as they are now, outside a check: the
// worker calls it at start and on each reload, so the panel and the API lock a name the file
// has as soon as the file has it (decision 0011), not only after the next run.
func (s *Store) SyncFileProducts(ps []*watch.Product) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // after Commit it is a no-op
	if err := syncFileProducts(tx, ps); err != nil {
		return err
	}
	return tx.Commit()
}

// syncFileProducts replaces the "file" products with ps (none: left as they are, so a run
// without the config's products changes nothing). A name in the file wins over a web product
// with the same name: the row becomes the file's.
func syncFileProducts(tx rtx, ps []*watch.Product) error {
	if len(ps) == 0 {
		return nil
	}
	if _, err := tx.Exec(`DELETE FROM products WHERE origin = 'file'`); err != nil {
		return err
	}
	for i, p := range ps {
		if _, err := tx.Exec(`INSERT INTO products (name, position, origin, detail) VALUES (?,?,'file',?)
  ON CONFLICT(name) DO UPDATE SET position = excluded.position, detail = excluded.detail, origin = 'file', paused = FALSE, seeded = TRUE`, p.Name, i, detailOf(p)); err != nil {
			return err
		}
	}
	return nil
}

// DayReport counts alerts and checks in [start, end), like the Python run log.
func (s *Store) DayReport(start, end time.Time) (watch.DayReport, error) {
	var r watch.DayReport
	a, b := fmtTime(start), fmtTime(end)
	if err := s.db.QueryRow(`SELECT count(*) FROM findings WHERE notified_at >= ? AND notified_at < ?`, a, b).Scan(&r.Alerts); err != nil {
		return r, err
	}
	if err := s.db.QueryRow(`SELECT count(*), coalesce(sum(CASE WHEN ok THEN 0 ELSE 1 END), 0) FROM runs WHERE at >= ? AND at < ?`, a, b).Scan(&r.Runs, &r.Failed); err != nil {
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
  first_notified_at, notified_kev, notified_critical, reason, imported) VALUES (?,?,?,?,?,?,?,?,?,?,'imported',TRUE)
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
