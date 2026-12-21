// Package storetest picks the database of a store test: a SQLite file, or a throwaway
// PostgreSQL database when GOWEB_TEST_BACKEND=postgres (goweb's pgtest; CI runs both).
package storetest

import (
	"os"
	"path/filepath"
	"testing"

	"gitlab.gutocarvalho.net/open/base/goweb/pgkit/pgtest"
)

// Postgres is true when the tests run on PostgreSQL.
func Postgres() bool { return os.Getenv(pgtest.BackendEnv) == "postgres" }

// Target is what store.Open takes for this test: a fresh PostgreSQL DSN or a SQLite path.
func Target(t testing.TB) string {
	t.Helper()
	if Postgres() {
		if os.Getenv(pgtest.Env) == "" {
			t.Fatalf("%s=postgres needs %s", pgtest.BackendEnv, pgtest.Env)
		}
		return pgtest.DSN(t)
	}
	return filepath.Join(t.TempDir(), "t.db")
}
