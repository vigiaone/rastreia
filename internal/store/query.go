package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"
	"time"
)

// Row is one finding as the panel shows it.
type Row struct {
	ID, Product, Summary, Severity, Reason string
	Score                                  float64
	KEV, Unfixed, Imported                 bool
	Published, KEVAdded, When              time.Time // When = alert time, or first seen if never sent
	Fixed, Debian, URLs, Sources           []string
}

// Open is true when some line has no fix yet (a source said so, or Debian has none).
func (r Row) Open() bool {
	if r.Unfixed {
		return true
	}
	for _, d := range r.Debian {
		if strings.HasSuffix(d, " not yet") {
			return true
		}
	}
	return false
}

// Partial is true when the finding is Open but some line already has a fix: a vendor version,
// or a Debian release with a fixed package. The panel then says "partial fix", not "no fix".
func (r Row) Partial() bool {
	if !r.Open() {
		return false
	}
	if len(r.Fixed) > 0 {
		return true
	}
	for _, d := range r.Debian {
		if !strings.HasSuffix(d, " not yet") {
			return true
		}
	}
	return false
}

// Filter narrows the list. Since is required; the rest are optional.
type Filter struct {
	Since    time.Time
	Product  string
	Query    string
	OnlyKEV  bool
	OnlyOpen bool
}

// when is the panel's date: the alert, or first seen when it was never sent.
const when = `coalesce(notified_at, first_seen)`

// Findings lists the findings in the window, newest first.
func (s *Store) Findings(f Filter) ([]Row, error) {
	q := `SELECT id, product, summary, severity, reason, score, kev, unfixed, imported, published, kev_added, ` + when + `,
  fixed, debian, urls, sources FROM findings WHERE ` + when + ` >= ?`
	args := []any{fmtTime(f.Since)}
	if f.Product != "" {
		q += ` AND product = ?`
		args = append(args, f.Product)
	}
	if f.OnlyKEV {
		q += ` AND kev`
	}
	if f.Query != "" {
		q += ` AND (instr(lower(id), lower(?)) > 0 OR instr(lower(summary), lower(?)) > 0 OR instr(lower(aliases), lower(?)) > 0 OR instr(lower(product), lower(?)) > 0)`
		args = append(args, f.Query, f.Query, f.Query, f.Query)
	}
	q += ` ORDER BY ` + when + ` DESC, score DESC, id LIMIT 1000`
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Row
	for rows.Next() {
		var r Row
		var pub, kevAdded, at sql.NullString
		var fixed, debian, urls, srcs string
		if err := rows.Scan(&r.ID, &r.Product, &r.Summary, &r.Severity, &r.Reason, &r.Score, &r.KEV, &r.Unfixed,
			&r.Imported, &pub, &kevAdded, &at, &fixed, &debian, &urls, &srcs); err != nil {
			return nil, err
		}
		r.Published, r.KEVAdded, r.When = parse(pub), parse(kevAdded), parse(at)
		for _, p := range []struct {
			raw string
			dst *[]string
		}{{fixed, &r.Fixed}, {debian, &r.Debian}, {urls, &r.URLs}, {srcs, &r.Sources}} {
			_ = json.Unmarshal([]byte(p.raw), p.dst)
		}
		if f.OnlyOpen && !r.Open() {
			continue
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ProductCount is one product and how many findings it had in the window.
type ProductCount struct {
	Name  string
	Count int
}

// Products lists every watched product (the last run's list, plus any product that
// only appears in findings) with its count in the window, most hit first.
func (s *Store) Products(since time.Time) ([]ProductCount, error) {
	rows, err := s.db.Query(`
SELECT name, coalesce(n, 0) FROM (
  SELECT name, position FROM products
  UNION SELECT DISTINCT product, 1000000 FROM findings WHERE product NOT IN (SELECT name FROM products)
) p LEFT JOIN (
  SELECT product, count(*) AS n FROM findings WHERE `+when+` >= ? GROUP BY product
) c ON c.product = p.name
ORDER BY coalesce(n, 0) DESC, lower(name)`, fmtTime(since))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ProductCount
	for rows.Next() {
		var p ProductCount
		if err := rows.Scan(&p.Name, &p.Count); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// Run is one check from the run log.
type Run struct {
	At       time.Time
	OK       bool
	Errors   []string
	Sources  []string
	Matched  int
	Critical int
	New      int
}

// RecentRuns is the latest limit checks, newest first, with their counts.
func (s *Store) RecentRuns(limit int) ([]Run, error) {
	rows, err := s.db.Query(`SELECT at, ok, errors, sources, matched, critical, new FROM runs ORDER BY at DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Run
	for rows.Next() {
		var r Run
		var at sql.NullString
		var errs, srcs sql.NullString
		var matched, critical, fresh sql.NullInt64
		if err := rows.Scan(&at, &r.OK, &errs, &srcs, &matched, &critical, &fresh); err != nil {
			return nil, err
		}
		r.At = parse(at)
		_ = json.Unmarshal([]byte(errs.String), &r.Errors)
		_ = json.Unmarshal([]byte(srcs.String), &r.Sources)
		r.Matched, r.Critical, r.New = int(matched.Int64), int(critical.Int64), int(fresh.Int64)
		out = append(out, r)
	}
	return out, rows.Err()
}

// Runs lists the checks since a time, newest first.
func (s *Store) Runs(since time.Time) ([]Run, error) {
	rows, err := s.db.Query(`SELECT at, ok, errors, sources FROM runs WHERE at >= ? ORDER BY at DESC`, fmtTime(since))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Run
	for rows.Next() {
		var r Run
		var at sql.NullString
		var errs, srcs string
		if err := rows.Scan(&at, &r.OK, &errs, &srcs); err != nil {
			return nil, err
		}
		r.At = parse(at)
		_ = json.Unmarshal([]byte(errs), &r.Errors)
		_ = json.Unmarshal([]byte(srcs), &r.Sources)
		out = append(out, r)
	}
	return out, rows.Err()
}

// Ping says whether the database answers.
func (s *Store) Ping(ctx context.Context) error { return s.db.PingContext(ctx) }

// LastCheck is the newest run (zero At = none yet).
func (s *Store) LastCheck() (Run, error) {
	runs, err := s.db.Query(`SELECT at, ok FROM runs ORDER BY at DESC LIMIT 1`)
	if err != nil {
		return Run{}, err
	}
	defer runs.Close()
	var r Run
	if runs.Next() {
		var at sql.NullString
		if err := runs.Scan(&at, &r.OK); err != nil {
			return r, err
		}
		r.At = parse(at)
	}
	return r, runs.Err()
}

// PendingRow is one CVE NVD has not analysed yet, as the panel lists it.
type PendingRow struct {
	ID, Summary, Severity, Status string
	Products                      []string
	Score                         float64
	Published, FirstSeen          time.Time
}

// URL is the CVE's NVD page (the id is checked when it is read: CVE-YYYY-NNNN).
func (r PendingRow) URL() string { return "https://nvd.nist.gov/vuln/detail/" + r.ID }

// StatusKey is the page text key for NVD's status.
func (r PendingRow) StatusKey() string {
	return "nvd_" + strings.ReplaceAll(strings.ToLower(r.Status), " ", "_")
}

// PendingCVEs lists one page of the CVEs NVD has not analysed yet, highest score first, and
// how many there are in all. product and query narrow it like the main list.
func (s *Store) PendingCVEs(product, query string, limit, offset int) ([]PendingRow, int, error) {
	where, args := ` WHERE 1 = 1`, []any{}
	if product != "" {
		name, _ := json.Marshal(product)
		where += ` AND instr(products, ?) > 0`
		args = append(args, string(name))
	}
	if query != "" {
		where += ` AND (instr(lower(id), lower(?)) > 0 OR instr(lower(summary), lower(?)) > 0 OR instr(lower(products), lower(?)) > 0)`
		args = append(args, query, query, query)
	}
	var total int
	if err := s.db.QueryRow(`SELECT count(*) FROM pending`+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	// where is only constant fragments; every value is a bound argument
	rows, err := s.db.Query(`SELECT id, summary, severity, status, products, score, published, first_seen FROM pending`+where+ // #nosec G202
		` ORDER BY score DESC, coalesce(published, first_seen) DESC, id LIMIT ? OFFSET ?`, append(args, limit, offset)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var out []PendingRow
	for rows.Next() {
		var r PendingRow
		var prods string
		var pub, first sql.NullString
		if err := rows.Scan(&r.ID, &r.Summary, &r.Severity, &r.Status, &prods, &r.Score, &pub, &first); err != nil {
			return nil, 0, err
		}
		_ = json.Unmarshal([]byte(prods), &r.Products)
		r.Published, r.FirstSeen = parse(pub), parse(first)
		out = append(out, r)
	}
	return out, total, rows.Err()
}

// PendingGroup is one product in the "not analysed yet" block: how many CVEs, how many
// scored 9+, and its top ones.
type PendingGroup struct {
	Product     string
	Total, High int
	Rows        []PendingRow
}

// pendingWhere narrows the pending CVEs by a search, as PendingCVEs does.
func pendingWhere(query string) (string, []any) {
	if query == "" {
		return ``, nil
	}
	return ` WHERE (instr(lower(p.id), lower(?)) > 0 OR instr(lower(p.summary), lower(?)) > 0 OR instr(lower(p.products), lower(?)) > 0)`,
		[]any{query, query, query}
}

const pendingGroupsHead = `
WITH x AS (
  SELECT j.value AS product, p.id, p.summary, p.severity, p.status, p.products, p.score, p.published, p.first_seen,
    row_number() OVER (PARTITION BY j.value ORDER BY p.score DESC, coalesce(p.published, p.first_seen) DESC, p.id) AS rn,
    count(*) OVER (PARTITION BY j.value) AS n,
    sum(CASE WHEN p.score >= 9.0 THEN 1 ELSE 0 END) OVER (PARTITION BY j.value) AS hi
  FROM pending p, `

// eachProduct opens pending.products (a JSON list) into rows j(value), per database.
const (
	eachProductSQLite   = `json_each(p.products) j`
	eachProductPostgres = `jsonb_array_elements_text(p.products::jsonb) AS j(value)`
)

const pendingGroupsTail = `
)
SELECT product, n, hi, id, summary, severity, status, products, score, published, first_seen FROM x
WHERE rn <= ? ORDER BY product, rn`

// PendingGroups is every product with CVEs not analysed yet, with its counts and its top
// rows (highest score first), in one query: a CVE naming two products is in both.
func (s *Store) PendingGroups(query string, top int) ([]PendingGroup, error) {
	where, args := pendingWhere(query)
	each := eachProductSQLite
	if s.IsPostgres() {
		each = eachProductPostgres
	}
	q := pendingGroupsHead + each + where + pendingGroupsTail // #nosec G202 -- constant fragments only; values are bound
	rows, err := s.db.Query(q, append(args, max(top, 1))...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PendingGroup
	for rows.Next() {
		var g string
		var n, hi int
		var r PendingRow
		var prods string
		var pub, first sql.NullString
		if err := rows.Scan(&g, &n, &hi, &r.ID, &r.Summary, &r.Severity, &r.Status, &prods, &r.Score, &pub, &first); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(prods), &r.Products)
		r.Published, r.FirstSeen = parse(pub), parse(first)
		if len(out) == 0 || out[len(out)-1].Product != g {
			out = append(out, PendingGroup{Product: g, Total: n, High: hi})
		}
		if top > 0 {
			out[len(out)-1].Rows = append(out[len(out)-1].Rows, r)
		}
	}
	return out, rows.Err()
}
