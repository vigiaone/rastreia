package store

import (
	"database/sql"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"gitlab.gutocarvalho.net/open/base/goweb/sqlitekit"
)

// ImportSQLite copies every table of a SQLite database (rastreia's and goweb's: findings, runs,
// products, the schedule, queue, credentials, channels...) into this PostgreSQL store, in one
// transaction. It refuses a target that already holds data, so it runs once, on a fresh
// database; the SQLite file is only read. Columns are matched by name and converted to the
// PostgreSQL type (0/1 to BOOLEAN, text times to TIMESTAMPTZ); identity sequences are moved
// past the copied ids. It writes one line per table: rows read and rows now in PostgreSQL.
func (s *Store) ImportSQLite(src string, out io.Writer) error {
	if !s.IsPostgres() {
		return errors.New("the target must be PostgreSQL (CVE_WATCH_DB=postgres://...)")
	}
	from, err := sqlitekit.Open(src, true)
	if err != nil {
		return fmt.Errorf("%s: %v", src, err)
	}
	defer from.Close()
	have, err := sqliteTables(from)
	if err != nil {
		return err
	}
	if len(have) == 0 {
		return fmt.Errorf("%s: no tables (wrong file?)", src)
	}
	tables, err := pgTables(s.db.DB)
	if err != nil {
		return err
	}
	for _, t := range tables {
		var n int
		if err := s.db.DB.QueryRow(`SELECT count(*) FROM ` + quoteIdent(t.name)).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return fmt.Errorf("the target already has data (%s: %d rows): import only into a fresh database", t.name, n)
		}
	}
	tx, err := s.db.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	type count struct {
		name      string
		read, got int
	}
	var counts []count
	for _, t := range tables {
		if !slices.Contains(have, t.name) {
			continue
		}
		srcCols, err := sqliteColumns(from, t.name)
		if err != nil {
			return err
		}
		var cols []pgColumn
		for _, c := range t.cols {
			if slices.Contains(srcCols, c.name) {
				cols = append(cols, c)
			}
		}
		n, err := copyTable(from, tx, t, cols)
		if err != nil {
			return fmt.Errorf("%s: %v", t.name, err)
		}
		for _, c := range t.cols {
			if c.identity {
				// the next id comes after the copied ones
				// identifiers come from PostgreSQL's own catalog, quoted; values are bound
				q := fmt.Sprintf(`SELECT setval(pg_get_serial_sequence($1, $2), coalesce(max(%s), 0) + 1, false) FROM %s`, // #nosec G201
					quoteIdent(c.name), quoteIdent(t.name))
				if _, err := tx.Exec(q, t.name, c.name); err != nil {
					return fmt.Errorf("%s.%s sequence: %v", t.name, c.name, err)
				}
			}
		}
		var got int
		if err := tx.QueryRow(`SELECT count(*) FROM ` + quoteIdent(t.name)).Scan(&got); err != nil {
			return err
		}
		if got != n {
			return fmt.Errorf("%s: read %d rows, PostgreSQL has %d", t.name, n, got)
		}
		counts = append(counts, count{t.name, n, got})
	}
	for _, name := range have {
		if !slices.ContainsFunc(tables, func(t pgTable) bool { return t.name == name }) {
			fmt.Fprintf(out, "%-24s not in PostgreSQL: skipped\n", name)
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	for _, c := range counts {
		fmt.Fprintf(out, "%-24s %6d read  %6d in PostgreSQL\n", c.name, c.read, c.got)
	}
	return nil
}

type pgColumn struct {
	name, typ string
	identity  bool
}

type pgTable struct {
	name string
	cols []pgColumn
}

// pgTables are the store's tables in PostgreSQL (not the migrations' bookkeeping), in name order.
func pgTables(db *sql.DB) ([]pgTable, error) {
	rows, err := db.Query(`
SELECT table_name, column_name, data_type, is_identity = 'YES'
FROM information_schema.columns
WHERE table_schema = current_schema() AND table_name <> 'schema_migrations'
ORDER BY table_name, ordinal_position`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []pgTable
	for rows.Next() {
		var t string
		var c pgColumn
		if err := rows.Scan(&t, &c.name, &c.typ, &c.identity); err != nil {
			return nil, err
		}
		if len(out) == 0 || out[len(out)-1].name != t {
			out = append(out, pgTable{name: t})
		}
		out[len(out)-1].cols = append(out[len(out)-1].cols, c)
	}
	return out, rows.Err()
}

func sqliteTables(db *sql.DB) ([]string, error) {
	rows, err := db.Query(`SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

func sqliteColumns(db *sql.DB, table string) ([]string, error) {
	rows, err := db.Query(`SELECT name FROM pragma_table_info(?)`, table)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// copyTable reads every row of a SQLite table (in rowid order) and inserts it, converted.
func copyTable(from *sql.DB, tx *sql.Tx, t pgTable, cols []pgColumn) (int, error) {
	names := make([]string, len(cols))
	marks := make([]string, len(cols))
	identity := false
	for i, c := range cols {
		names[i] = quoteIdent(c.name)
		marks[i] = fmt.Sprintf("$%d", i+1)
		identity = identity || c.identity
	}
	ins := `INSERT INTO ` + quoteIdent(t.name) + ` (` + strings.Join(names, ", ") + `)` // #nosec G202 -- identifiers from the catalogs, quoted; values are bound
	if identity {
		ins += ` OVERRIDING SYSTEM VALUE`
	}
	ins += ` VALUES (` + strings.Join(marks, ", ") + `)`
	stmt, err := tx.Prepare(ins)
	if err != nil {
		return 0, err
	}
	defer stmt.Close()
	// identifiers come from the two catalogs, quoted; nothing from outside reaches this query
	rows, err := from.Query(`SELECT ` + strings.Join(names, ", ") + ` FROM ` + quoteIdent(t.name) + ` ORDER BY rowid`) // #nosec G202 // nosemgrep: go.lang.security.audit.sqli.gosql-sqli.gosql-sqli
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	n := 0
	vals := make([]any, len(cols))
	ptrs := make([]any, len(cols))
	for i := range vals {
		ptrs[i] = &vals[i]
	}
	for rows.Next() {
		if err := rows.Scan(ptrs...); err != nil {
			return n, err
		}
		args := make([]any, len(cols))
		for i, c := range cols {
			v, err := convert(vals[i], c.typ)
			if err != nil {
				return n, fmt.Errorf("row %d, %s: %v", n+1, c.name, err)
			}
			args[i] = v
		}
		if _, err := stmt.Exec(args...); err != nil {
			return n, fmt.Errorf("row %d: %v", n+1, err)
		}
		n++
	}
	return n, rows.Err()
}

// convert turns a SQLite value into what the PostgreSQL column takes.
func convert(v any, typ string) (any, error) {
	if b, ok := v.([]byte); ok && typ != "bytea" {
		v = string(b)
	}
	if v == nil {
		return nil, nil
	}
	switch typ {
	case "boolean":
		switch x := v.(type) {
		case int64:
			return x != 0, nil
		case bool:
			return x, nil
		case string:
			return x == "1" || strings.EqualFold(x, "true"), nil
		}
		return nil, fmt.Errorf("not a boolean: %v", v)
	case "timestamp with time zone":
		if s, ok := v.(string); ok && strings.TrimSpace(s) == "" {
			return nil, nil
		}
	}
	return v, nil
}

func quoteIdent(s string) string { return `"` + strings.ReplaceAll(s, `"`, `""`) + `"` }
