package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"gitlab.gutocarvalho.net/open/gcn/cve-watch/internal/watch"
)

// The worker's schedule (settings) and its queue (jobs). The panel writes settings and
// queues "check now"; the worker reads settings, queues what is due and runs the queue.

const scheduleSchema = `
CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL,
  updated_by TEXT NOT NULL DEFAULT '',
  updated_at TEXT
);
CREATE TABLE IF NOT EXISTS settings_log (
  at TEXT NOT NULL,
  by TEXT NOT NULL,
  change TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS jobs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  kind TEXT NOT NULL,                 -- check | summary
  payload TEXT NOT NULL DEFAULT '{}',
  unique_key TEXT UNIQUE,             -- check@<slot>, summary@<date>, check@manual: never twice
  run_at TEXT NOT NULL,
  state TEXT NOT NULL DEFAULT 'queued', -- queued | running | done | failed
  attempts INTEGER NOT NULL DEFAULT 0,
  lease_until TEXT,
  created_by TEXT NOT NULL DEFAULT '',  -- "schedule" or the person who asked
  created_at TEXT NOT NULL,
  started_at TEXT,
  finished_at TEXT,
  result TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS jobs_queue ON jobs (state, run_at);
`

const scheduleKey = "schedule"

// Schedule returns the stored schedule, or ok=false when none was saved yet.
func (s *Store) Schedule() (watch.Schedule, bool, error) {
	var raw string
	err := s.db.QueryRow(`SELECT value FROM settings WHERE key = ?`, scheduleKey).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) || (err != nil && strings.Contains(err.Error(), "no such table")) {
		return watch.Schedule{}, false, nil
	}
	if err != nil {
		return watch.Schedule{}, false, err
	}
	var sc watch.Schedule
	if err := json.Unmarshal([]byte(raw), &sc); err != nil {
		return watch.Schedule{}, false, fmt.Errorf("schedule: %v", err)
	}
	return sc, true, nil
}

// ScheduleMeta is who changed the schedule and when.
type ScheduleMeta struct {
	By string
	At time.Time
}

// ScheduleChanged says who saved the schedule last.
func (s *Store) ScheduleChanged() (ScheduleMeta, error) {
	var m ScheduleMeta
	var at sql.NullString
	err := s.db.QueryRow(`SELECT updated_by, updated_at FROM settings WHERE key = ?`, scheduleKey).Scan(&m.By, &at)
	if errors.Is(err, sql.ErrNoRows) {
		return m, nil
	}
	m.At = parse(at)
	return m, err
}

// SaveSchedule stores the schedule and logs the change in words.
func (s *Store) SaveSchedule(sc watch.Schedule, by, change string, at time.Time) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	raw, _ := json.Marshal(sc)
	if _, err := tx.Exec(`INSERT INTO settings (key, value, updated_by, updated_at) VALUES (?, ?, ?, ?)
  ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_by = excluded.updated_by, updated_at = excluded.updated_at`,
		scheduleKey, string(raw), by, fmtTime(at)); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO settings_log (at, by, change) VALUES (?, ?, ?)`, fmtTime(at), by, change); err != nil {
		return err
	}
	return tx.Commit()
}

// LogEntry is one schedule change.
type LogEntry struct {
	At     time.Time
	By     string
	Change string
}

// ScheduleLog lists the latest schedule changes, newest first.
func (s *Store) ScheduleLog(limit int) ([]LogEntry, error) {
	rows, err := s.db.Query(`SELECT at, by, change FROM settings_log ORDER BY at DESC, rowid DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []LogEntry
	for rows.Next() {
		var e LogEntry
		var at sql.NullString
		if err := rows.Scan(&at, &e.By, &e.Change); err != nil {
			return nil, err
		}
		e.At = parse(at)
		out = append(out, e)
	}
	return out, rows.Err()
}

// Job is one queued or finished task.
type Job struct {
	ID         int64
	Kind       string
	Payload    string // a few words for the job, e.g. the service to test
	UniqueKey  string
	State      string
	Attempts   int
	CreatedBy  string
	RunAt      time.Time
	CreatedAt  time.Time
	StartedAt  time.Time
	FinishedAt time.Time
	Result     string
}

// ErrQueued: a job with that key exists already (that slot, or a manual check, is queued).
var ErrQueued = errors.New("already queued")

// Enqueue adds a job. A key already used (a slot already queued or done) is ErrQueued.
func (s *Store) Enqueue(kind, key, by string, runAt, now time.Time) error {
	return s.EnqueueWith(kind, key, "", by, runAt, now)
}

// EnqueueWith adds a job carrying a payload (never a secret: jobs show on the panel).
func (s *Store) EnqueueWith(kind, key, payload, by string, runAt, now time.Time) error {
	var k any
	if key != "" {
		k = key
	}
	res, err := s.db.Exec(`INSERT INTO jobs (kind, unique_key, payload, run_at, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?)
  ON CONFLICT(unique_key) DO NOTHING`, kind, k, payload, fmtTime(runAt), by, fmtTime(now))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrQueued
	}
	return nil
}

// Claim takes the next due job, holding it until lease. It returns nil when nothing is due.
func (s *Store) Claim(now time.Time, lease time.Duration) (*Job, error) {
	var j Job
	var by string
	err := s.db.QueryRow(`UPDATE jobs SET state = 'running', lease_until = ?, started_at = ?, attempts = attempts + 1
WHERE id = (SELECT id FROM jobs WHERE state = 'queued' AND run_at <= ? ORDER BY run_at, id LIMIT 1)
RETURNING id, kind, payload, coalesce(unique_key, ''), created_by, attempts`,
		fmtTime(now.Add(lease)), fmtTime(now), fmtTime(now)).Scan(&j.ID, &j.Kind, &j.Payload, &j.UniqueKey, &by, &j.Attempts)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	j.CreatedBy, j.State, j.StartedAt = by, "running", now
	return &j, nil
}

// Finish records how a job ended. A manual check frees its key so another can be asked for.
func (s *Store) Finish(id int64, ok bool, result string, now time.Time) error {
	state := "done"
	if !ok {
		state = "failed"
	}
	_, err := s.db.Exec(`UPDATE jobs SET state = ?, result = ?, finished_at = ?, lease_until = NULL,
  unique_key = CASE WHEN unique_key = 'check@manual' OR unique_key LIKE 'test@%' THEN NULL ELSE unique_key END WHERE id = ?`,
		state, result, fmtTime(now), id)
	return err
}

// MarkDone records a job as done without running it (by its key): the worker's first
// start marks today's summary as sent already.
func (s *Store) MarkDone(kind, key, result string, now time.Time) error {
	_, err := s.db.Exec(`INSERT INTO jobs (kind, unique_key, run_at, state, created_by, created_at, finished_at, result)
VALUES (?, ?, ?, 'done', 'schedule', ?, ?, ?) ON CONFLICT(unique_key) DO NOTHING`,
		kind, key, fmtTime(now), fmtTime(now), fmtTime(now), result)
	return err
}

// Requeue puts back jobs whose worker died mid-run (lease over). After 3 tries a job fails.
func (s *Store) Requeue(now time.Time) (int, error) {
	if _, err := s.db.Exec(`UPDATE jobs SET state = 'failed', result = 'gave up after 3 tries', finished_at = ?, lease_until = NULL,
  unique_key = CASE WHEN unique_key = 'check@manual' THEN NULL ELSE unique_key END
  WHERE state = 'running' AND lease_until < ? AND attempts >= 3`, fmtTime(now), fmtTime(now)); err != nil {
		return 0, err
	}
	res, err := s.db.Exec(`UPDATE jobs SET state = 'queued', lease_until = NULL WHERE state = 'running' AND lease_until < ?`, fmtTime(now))
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

// HasKind says whether any job of a kind was ever queued (the worker's first start).
func (s *Store) HasKind(kind string) (bool, error) {
	var n int
	err := s.db.QueryRow(`SELECT count(*) FROM jobs WHERE kind = ?`, kind).Scan(&n)
	return n > 0, err
}

// Jobs lists the latest jobs, newest first.
func (s *Store) Jobs(limit int) ([]Job, error) {
	rows, err := s.db.Query(`SELECT id, kind, coalesce(unique_key, ''), state, attempts, created_by, run_at, created_at,
  started_at, finished_at, result FROM jobs ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Job
	for rows.Next() {
		var j Job
		var runAt, created, started, finished sql.NullString
		if err := rows.Scan(&j.ID, &j.Kind, &j.UniqueKey, &j.State, &j.Attempts, &j.CreatedBy, &runAt, &created,
			&started, &finished, &j.Result); err != nil {
			return nil, err
		}
		j.RunAt, j.CreatedAt, j.StartedAt, j.FinishedAt = parse(runAt), parse(created), parse(started), parse(finished)
		out = append(out, j)
	}
	return out, rows.Err()
}

// Pending says whether a job is queued or running (the panel refreshes while one is).
func (s *Store) Pending() (bool, error) {
	var n int
	err := s.db.QueryRow(`SELECT count(*) FROM jobs WHERE state IN ('queued', 'running')`).Scan(&n)
	return n > 0, err
}

// WorkerSeen records that the worker is alive.
func (s *Store) WorkerSeen(now time.Time) error {
	_, err := s.db.Exec(`INSERT INTO meta (key, value) VALUES ('worker_seen_at', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, fmtTime(now))
	return err
}

// WorkerLastSeen is when the worker last said it was alive (zero = never).
func (s *Store) WorkerLastSeen() (time.Time, error) {
	v, err := s.meta("worker_seen_at")
	if err != nil || v == "" {
		return time.Time{}, err
	}
	return time.Parse(ts, v)
}
