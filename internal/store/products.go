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

// Products have two origins. "file" ones come from config.toml: the checker rewrites
// them on every run and the panel only shows them. "web" ones are made on the panel,
// kept here with who changed them and when, and merged into each run.

// productColumns are the columns web products need, with the full statement that adds
// each one to an older database (literal SQL, no string building).
var productColumns = []struct{ name, add string }{
	{"note", `ALTER TABLE products ADD COLUMN note TEXT NOT NULL DEFAULT ''`},
	{"paused", `ALTER TABLE products ADD COLUMN paused INTEGER NOT NULL DEFAULT 0`},
	// 0 = new web product: its first run records, does not alert
	{"seeded", `ALTER TABLE products ADD COLUMN seeded INTEGER NOT NULL DEFAULT 1`},
	{"created_by", `ALTER TABLE products ADD COLUMN created_by TEXT NOT NULL DEFAULT ''`},
	{"created_at", `ALTER TABLE products ADD COLUMN created_at TEXT`},
	{"updated_by", `ALTER TABLE products ADD COLUMN updated_by TEXT NOT NULL DEFAULT ''`},
	{"updated_at", `ALTER TABLE products ADD COLUMN updated_at TEXT`},
}

// migrateProducts adds the columns web products need (older databases lack them).
func migrateProducts(db *sql.DB) error {
	have := map[string]bool{}
	rows, err := db.Query(`SELECT name FROM pragma_table_info('products')`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			rows.Close()
			return err
		}
		have[n] = true
	}
	rows.Close()
	for _, c := range productColumns {
		if !have[c.name] {
			if _, err := db.Exec(c.add); err != nil {
				return fmt.Errorf("products.%s: %v", c.name, err)
			}
		}
	}
	return nil
}

// Product is one watched product as the panel shows it.
type Product struct {
	watch.Product
	Origin    string // file | web
	Note      string
	Paused    bool
	Seeded    bool
	CreatedBy string
	CreatedAt time.Time
	UpdatedBy string
	UpdatedAt time.Time
	Count     int // critical findings in the window asked for
}

type detail struct {
	CPEs           []string `json:"cpes"`
	Keywords       []string `json:"keywords"`
	GitHubRepos    []string `json:"github_repos"`
	KEV            []string `json:"kev"`
	Include        []string `json:"include"`
	Exclude        []string `json:"exclude"`
	DebianPackages []string `json:"debian_packages"`
}

func detailOf(p *watch.Product) string {
	return js(detail{p.CPEs, p.Keywords, p.GitHubRepos, p.KEV, p.Include, p.Exclude, p.DebianPackages})
}

func (d detail) product(name string) watch.Product {
	return watch.Product{Name: name, CPEs: d.CPEs, Keywords: d.Keywords, GitHubRepos: d.GitHubRepos, KEV: d.KEV,
		Include: d.Include, Exclude: d.Exclude, DebianPackages: d.DebianPackages}
}

// ErrNameTaken: a product with that name already exists (in the file or on the web).
var ErrNameTaken = errors.New("a product with this name already exists")

// ErrNotWeb: the product does not exist or comes from config.toml (not editable here).
var ErrNotWeb = errors.New("no such product made on the web")

// ProductList lists every product (file first, in file order, then web by name) with
// its count of findings since a time.
func (s *Store) ProductList(since time.Time) ([]Product, error) {
	rows, err := s.db.Query(`
SELECT p.name, p.origin, p.detail, p.note, p.paused, p.seeded, p.created_by, p.created_at, p.updated_by, p.updated_at,
  (SELECT count(*) FROM findings f WHERE f.product = p.name AND `+when+` >= ?)
FROM products p ORDER BY p.origin = 'file', CASE WHEN p.origin = 'file' THEN p.position ELSE 0 END, lower(p.name)`, fmtTime(since))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Product
	for rows.Next() {
		var p Product
		var name, raw string
		var created, updated sql.NullString
		if err := rows.Scan(&name, &p.Origin, &raw, &p.Note, &p.Paused, &p.Seeded, &p.CreatedBy, &created, &p.UpdatedBy, &updated, &p.Count); err != nil {
			return nil, err
		}
		var d detail
		_ = json.Unmarshal([]byte(raw), &d)
		p.Product = d.product(name)
		p.CreatedAt, p.UpdatedAt = parse(created), parse(updated)
		out = append(out, p)
	}
	return out, rows.Err()
}

// GetProduct returns one product by name.
func (s *Store) GetProduct(name string) (Product, error) {
	all, err := s.ProductList(time.Now().AddDate(-1, 0, 0))
	if err != nil {
		return Product{}, err
	}
	for _, p := range all {
		if p.Name == name {
			return p, nil
		}
	}
	return Product{}, ErrNotWeb
}

// CreateProduct adds a web product. Its first run records what exists without alerting.
func (s *Store) CreateProduct(p *watch.Product, note, by string, at time.Time) error {
	res, err := s.db.Exec(`INSERT INTO products (name, position, origin, detail, note, paused, seeded, created_by, created_at, updated_by, updated_at)
VALUES (?, 0, 'web', ?, ?, 0, 0, ?, ?, ?, ?) ON CONFLICT(name) DO NOTHING`,
		strings.TrimSpace(p.Name), detailOf(p), note, by, fmtTime(at), by, fmtTime(at))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNameTaken
	}
	return nil
}

// UpdateProduct changes a web product (not its name).
func (s *Store) UpdateProduct(p *watch.Product, note, by string, at time.Time) error {
	return s.changeWeb(p.Name, `UPDATE products SET detail = ?, note = ?, updated_by = ?, updated_at = ? WHERE name = ? AND origin = 'web'`,
		detailOf(p), note, by, fmtTime(at), p.Name)
}

// SetPaused stops or resumes a web product in the runs.
func (s *Store) SetPaused(name string, paused bool, by string, at time.Time) error {
	return s.changeWeb(name, `UPDATE products SET paused = ?, updated_by = ?, updated_at = ? WHERE name = ? AND origin = 'web'`,
		paused, by, fmtTime(at), name)
}

// DeleteProduct removes a web product. Its findings stay (they are history).
func (s *Store) DeleteProduct(name string) error {
	return s.changeWeb(name, `DELETE FROM products WHERE name = ? AND origin = 'web'`, name)
}

func (s *Store) changeWeb(name, q string, args ...any) error {
	res, err := s.db.Exec(q, args...)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotWeb
	}
	return nil
}

// WebProducts are the active web products for a run. A product never run before comes
// back with Silent set: that run records its findings as seen instead of alerting.
func (s *Store) WebProducts() ([]*watch.Product, error) {
	rows, err := s.db.Query(`SELECT name, detail, seeded FROM products WHERE origin = 'web' AND paused = 0 ORDER BY lower(name)`)
	if err != nil && strings.Contains(err.Error(), "no such column") {
		return nil, nil // a database from before web products, opened read-only (dry run): none yet
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*watch.Product
	for rows.Next() {
		var name, raw string
		var seeded bool
		if err := rows.Scan(&name, &raw, &seeded); err != nil {
			return nil, err
		}
		var d detail
		if err := json.Unmarshal([]byte(raw), &d); err != nil {
			return nil, fmt.Errorf("product %q: %v", name, err)
		}
		p := d.product(name)
		p.Silent = !seeded
		out = append(out, &p)
	}
	return out, rows.Err()
}
