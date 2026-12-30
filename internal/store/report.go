package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"math"
	"regexp"
	"strings"
	"time"

	"gitlab.gutocarvalho.net/open/base/goweb/report"
	"gitlab.gutocarvalho.net/open/vigia/rastreia/internal/watch"
)

// Reporting to a central platform (goweb/report, its decision 0013; vigia_central in
// rastreia.yaml). When on, Record queues each critical finding it stored, as stored (after
// the merge with what was there), in the same transaction; the worker's Reporter sends the
// queue. Alerts are a separate path (notify): queueing never sends an alert.
//
// It plugs in through init (the store's hooks); nothing else in the store calls it. Removing
// reporting deletes this file with the other report.go files and the rep line in Store.

func init() {
	// the queue table, after the store's own (migrations only append)
	optionalSQLite = append(optionalSQLite, report.Schema)
	optionalPG = append(optionalPG, report.PostgresMigrations...)
	recordHooks = append(recordHooks, queueRecord)
}

// reporting is the store's reporting state (Store.rep).
type reporting struct {
	on         bool
	roundEvery int // the schedule a round reports (SetRoundSchedule); 0 = no round
	kick       func()
}

// Report is the queue on this database.
func (s *Store) Report() *report.Store { return &report.Store{DB: s.db.DB} }

// EnableReporting makes Record queue findings; kick (may be nil) wakes the sender after a
// commit that queued something.
func (s *Store) EnableReporting(kick func()) { s.rep.on, s.rep.kick = true, kick }

func (s *Store) kicked() {
	if s.rep.on && s.rep.kick != nil {
		s.rep.kick()
	}
}

// queueRecord is Record's part (its hook): the run's findings (critical, or from their product's min_score) and the run as the
// platform's round, in its transaction; the sender is woken after the commit when something
// may have been queued.
func queueRecord(s *Store, tx rtx, r *watch.RunResult) (func(), error) {
	ids := make([]string, 0, len(r.Critical))
	for _, f := range r.Critical {
		ids = append(ids, f.ID)
	}
	if err := s.queueFindings(tx, ids); err != nil {
		return nil, err
	}
	queued, err := s.queueRound(tx, roundRun{At: r.At, OK: r.OK, Errors: len(r.Errors), Sources: r.Sources,
		Matched: r.Matched, Critical: r.Criticals(), New: len(r.Marked)})
	if err != nil {
		return nil, err
	}
	if len(ids) > 0 || queued {
		return s.kicked, nil
	}
	return nil, nil
}

// queryer is a transaction or the database, with ? rebound.
type queryer interface {
	QueryRow(query string, args ...any) *sql.Row
}

type txq struct{ t rtx }

func (q txq) QueryRow(query string, args ...any) *sql.Row {
	return q.t.Tx.QueryRow(q.t.d.q(query), args...)
}

// findingItem is the queue item for finding id, read from the findings table. A database
// error is returned; a row the platform would refuse (a shape out of its limits) is cut to
// fit, and one that cannot be sent at all comes back with ok false: it is skipped and logged,
// never a reason to roll back the run (Record runs after the alerts went out, and a rolled
// back run would alert again).
func findingItem(q queryer, id string) (it report.Item, ok bool, err error) {
	var f report.RastreiaFinding
	var kevAdded, published, updated, first, last sql.NullString
	var fixed, urls, sources string
	err = q.QueryRow(`SELECT product, summary, score, severity, kev, kev_added, published, updated, fixed, unfixed,
  urls, sources, first_seen, last_seen FROM findings WHERE id = ?`, id).Scan(&f.Product, &f.Summary, &f.Score, &f.Severity,
		&f.KEV, &kevAdded, &published, &updated, &fixed, &f.Unfixed, &urls, &sources, &first, &last)
	if err != nil {
		return report.Item{}, false, fmt.Errorf("finding %s: %v", id, err)
	}
	f.KEVAdded, f.Published, f.Updated, f.FirstSeen, f.LastSeen = parse(kevAdded), parse(published), parse(updated), parse(first), parse(last)
	for _, l := range []struct {
		raw string
		to  *[]string
	}{{fixed, &f.Fixed}, {urls, &f.URLs}, {sources, &f.Sources}} {
		if err := json.Unmarshal([]byte(l.raw), l.to); err != nil {
			log.Printf("report: finding %s skipped: %v", id, err)
			return report.Item{}, false, nil
		}
	}
	if !findingID.MatchString(id) || fitFinding(&f) != nil {
		log.Printf("report: finding %s skipped: not in the platform's shape", id)
		return report.Item{}, false, nil
	}
	data, err := json.Marshal(f)
	if err != nil {
		log.Printf("report: finding %s skipped: %v", id, err)
		return report.Item{}, false, nil
	}
	it = report.Item{Kind: report.KindRastreiaFinding, Key: id, At: f.LastSeen, Data: data}
	if err := it.Check(); err != nil {
		log.Printf("report: finding %s skipped: %v", id, err)
		return report.Item{}, false, nil
	}
	return it, true, nil
}

// The platform's limits for a finding (vigia-one's checkRastreiaFinding): what is past them
// is cut here, so the platform never refuses (and drops) one of ours.
var (
	findingID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$`)
	sourceRe  = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,15}$`)
)

func fitFinding(f *report.RastreiaFinding) error {
	f.Product = cut(strings.ToValidUTF8(f.Product, ""), 200)
	if f.Product == "" || f.LastSeen.IsZero() {
		return fmt.Errorf("no product or last_seen")
	}
	f.Summary = cut(strings.ToValidUTF8(f.Summary, ""), 4000)
	f.Severity = cut(strings.ToValidUTF8(f.Severity, ""), 16)
	if math.IsNaN(f.Score) || f.Score < 0 {
		f.Score = 0
	}
	f.Score = min(f.Score, 10)
	var fixed []string
	for _, v := range f.Fixed {
		if v = cut(strings.ToValidUTF8(v, ""), 100); v != "" && len(fixed) < 50 {
			fixed = append(fixed, v)
		}
	}
	f.Fixed = fixed
	var urls []string
	for _, u := range f.URLs {
		if len(u) <= 2000 && (strings.HasPrefix(u, "https://") || strings.HasPrefix(u, "http://")) && len(urls) < 20 {
			urls = append(urls, u)
		}
	}
	f.URLs = urls
	var srcs []string
	for _, x := range f.Sources {
		if sourceRe.MatchString(x) && len(srcs) < 8 {
			srcs = append(srcs, x)
		}
	}
	f.Sources = srcs
	return nil
}

// cut keeps at most n bytes of s, on a rune boundary.
func cut(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && s[n]&0xC0 == 0x80 {
		n--
	}
	return s[:n]
}

// queueFindings queues the findings ids through tx (Record's transaction).
func (s *Store) queueFindings(tx rtx, ids []string) error {
	if !s.rep.on {
		return nil
	}
	for _, id := range ids {
		it, ok, err := findingItem(txq{tx}, id)
		if err != nil {
			return err
		}
		if !ok {
			continue
		}
		if err := s.Report().Enqueue(context.Background(), tx.Tx, it); err != nil {
			return fmt.Errorf("queue %s: %v", id, err)
		}
	}
	return nil
}

// sourceName is a source as the platform takes it (nvd, kev, ghsa, debian).
var sourceName = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,15}$`)

// SetRoundSchedule sets the schedule the next rounds report (the worker, before each check);
// 0 sends no round.
func (s *Store) SetRoundSchedule(everyHours int) { s.rep.roundEvery = everyHours }

// queueRound queues the check being recorded as the platform's round, in the same
// transaction: every recorded check sends one, news or not, so the platform can tell a
// rastreia that stopped from one with nothing new; a check that fails before recording sends
// nothing, and the platform sees the silence. Errors go as a count: their text can name hosts.
func (s *Store) queueRound(tx rtx, r roundRun) (bool, error) {
	if !s.rep.on || s.rep.roundEvery < 1 || s.rep.roundEvery > 24 {
		return false, nil
	}
	rd := report.RastreiaRound{At: r.At.UTC().Truncate(time.Second), EveryHours: s.rep.roundEvery, OK: r.OK,
		Errors: min(r.Errors, 10_000), Matched: r.Matched, Critical: r.Critical, New: min(r.New, r.Critical)}
	for _, src := range r.Sources {
		if sourceName.MatchString(src) && len(rd.Sources) < 8 {
			rd.Sources = append(rd.Sources, src)
		}
	}
	data, err := json.Marshal(rd)
	if err != nil {
		return false, err
	}
	it := report.Item{Kind: report.KindRastreiaRound, Key: report.RastreiaRoundKey, At: rd.At, Data: data}
	if err := it.Check(); err != nil {
		log.Printf("report: round skipped: %v", err)
		return false, nil
	}
	if err := s.Report().Enqueue(context.Background(), tx.Tx, it); err != nil {
		return false, fmt.Errorf("queue round: %v", err)
	}
	return true, nil
}

// roundRun is what a round says of the check being recorded.
type roundRun struct {
	At                             time.Time
	OK                             bool
	Errors, Matched, Critical, New int
	Sources                        []string
}

// ReportAll queues every stored finding (the first time an installation reports, or after
// the platform lost its data). Nothing is alerted.
func (s *Store) ReportAll(ctx context.Context) (int, error) {
	rows, err := s.db.Query(`SELECT id FROM findings ORDER BY id`)
	if err != nil {
		return 0, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return 0, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	on := s.rep.on
	s.rep.on = true
	err = s.queueFindings(tx, ids)
	s.rep.on = on
	if err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	s.kicked()
	return len(ids), nil
}
