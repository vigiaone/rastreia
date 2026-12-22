package store

import (
	"slices"
	"testing"

	"gitlab.gutocarvalho.net/open/vigia/rastreia/internal/store/storetest"
)

// TestStoreNames pins the names existing databases already hold (decision 0015): rastreia's
// tables, and on PostgreSQL the migration rastreia-1 is recorded under. Renaming any of them
// would leave a production database looking empty; that is a migration, never a rename.
func TestStoreNames(t *testing.T) {
	st, err := Open(storetest.Target(t), false)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	var tables []string
	if st.IsPostgres() {
		ts, err := pgTables(st.db.DB)
		if err != nil {
			t.Fatal(err)
		}
		for _, x := range ts {
			tables = append(tables, x.name)
		}
		var n int
		if err := st.db.DB.QueryRow(`SELECT count(*) FROM schema_migrations WHERE name = 'rastreia-1'`).Scan(&n); err != nil || n != 1 {
			t.Fatalf("migration rastreia-1: %d %v", n, err)
		}
	} else if tables, err = sqliteTables(st.db.DB); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"meta", "findings", "runs", "pending", "products"} {
		if !slices.Contains(tables, want) {
			t.Errorf("table %s missing in %v", want, tables)
		}
	}
}
